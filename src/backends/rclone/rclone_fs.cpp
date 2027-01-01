#include "rclone_fs.h"
#include "../webdav/webdav_fs.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <fcntl.h>
#include <signal.h>
#include <unistd.h>

#if defined(__linux__)
#include <sys/prctl.h>
#endif

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <thread>

namespace unionfs_backends {
namespace rclone_backend {

namespace {

bool has_control_chars(const std::string &s) noexcept {
    for (unsigned char c : s) {
        if (c < 0x20u || c == 0x7Fu) return true;
    }
    return false;
}

std::string percent_decode(const std::string &s) {
    auto hex_val = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '%' && i + 2 < s.size()) {
            const int hi = hex_val(s[i + 1]);
            const int lo = hex_val(s[i + 2]);
            if (hi >= 0 && lo >= 0) {
                out.push_back(static_cast<char>((hi << 4) | lo));
                i += 2;
                continue;
            }
        }
        out.push_back(s[i]);
    }
    return out;
}

std::string base64_encode(const std::string &in) {
    static constexpr char kTab[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(((in.size() + 2u) / 3u) * 4u);
    size_t i = 0;
    while (i + 3u <= in.size()) {
        const uint32_t v =
            (static_cast<uint32_t>(static_cast<unsigned char>(in[i])) << 16) |
            (static_cast<uint32_t>(static_cast<unsigned char>(in[i + 1])) << 8) |
            static_cast<uint32_t>(static_cast<unsigned char>(in[i + 2]));
        out.push_back(kTab[(v >> 18) & 0x3Fu]);
        out.push_back(kTab[(v >> 12) & 0x3Fu]);
        out.push_back(kTab[(v >> 6) & 0x3Fu]);
        out.push_back(kTab[v & 0x3Fu]);
        i += 3u;
    }
    const size_t rem = in.size() - i;
    if (rem == 1u) {
        const uint32_t v = static_cast<uint32_t>(static_cast<unsigned char>(in[i])) << 16;
        out.push_back(kTab[(v >> 18) & 0x3Fu]);
        out.push_back(kTab[(v >> 12) & 0x3Fu]);
        out.push_back('=');
        out.push_back('=');
    } else if (rem == 2u) {
        const uint32_t v =
            (static_cast<uint32_t>(static_cast<unsigned char>(in[i])) << 16) |
            (static_cast<uint32_t>(static_cast<unsigned char>(in[i + 1])) << 8);
        out.push_back(kTab[(v >> 18) & 0x3Fu]);
        out.push_back(kTab[(v >> 12) & 0x3Fu]);
        out.push_back(kTab[(v >> 6) & 0x3Fu]);
        out.push_back('=');
    }
    return out;
}

std::string random_hex_token(size_t num_bytes) {
    std::vector<uint8_t> raw(num_bytes, 0);
    int fd = ::open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        size_t got = 0;
        while (got < num_bytes) {
            const ssize_t n = ::read(fd, raw.data() + got, num_bytes - got);
            if (n <= 0) break;
            got += static_cast<size_t>(n);
        }
        ::close(fd);
    } else {
        const uint64_t seed = static_cast<uint64_t>(
            std::chrono::steady_clock::now().time_since_epoch().count()) ^
            static_cast<uint64_t>(::getpid());
        for (size_t i = 0; i < num_bytes; ++i) {
            raw[i] = static_cast<uint8_t>((seed >> ((i % 8u) * 8u)) ^ (i * 131u));
        }
    }
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(num_bytes * 2u);
    for (uint8_t b : raw) {
        out.push_back(kHex[(b >> 4) & 0xFu]);
        out.push_back(kHex[b & 0xFu]);
    }
    return out;
}

uint16_t allocate_ephemeral_loopback_port() {
    const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return 0;
    struct sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (::bind(fd, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)) != 0) {
        ::close(fd);
        return 0;
    }
    socklen_t len = sizeof(addr);
    uint16_t port = 0;
    if (::getsockname(fd, reinterpret_cast<struct sockaddr *>(&addr), &len) == 0) {
        port = ntohs(addr.sin_port);
    }
    ::close(fd);
    return port;
}

bool try_tcp_connect_loopback(uint16_t port) {
    const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return false;
    struct sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(port);
    const bool ok = (::connect(fd, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)) == 0);
    ::close(fd);
    return ok;
}

} // namespace

bool is_rclone_uri(const std::string &spec_utf8) noexcept {
    if (spec_utf8.size() < 9u) return false;
    static constexpr char kPfx[] = "rclone://";
    for (size_t i = 0; i < 9u; ++i) {
        char c = spec_utf8[i];
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
        if (c != kPfx[i]) return false;
    }
    return true;
}

bool parse_rclone_uri(const std::string &spec_utf8,
                      RcloneUriSpec *out,
                      std::string *error_out) {
    if (!out) return false;
    *out = {};
    if (error_out) error_out->clear();

    if (!is_rclone_uri(spec_utf8)) {
        if (error_out) *error_out = "URI must start with rclone://";
        return false;
    }
    if (has_control_chars(spec_utf8)) {
        if (error_out) *error_out = "rclone URI contains invalid control characters";
        return false;
    }

    std::string body = spec_utf8.substr(9u);
    std::string query;
    const size_t qpos = body.find('?');
    if (qpos != std::string::npos) {
        query = body.substr(qpos + 1u);
        body.resize(qpos);
    }

    if (body.empty()) {
        if (error_out) *error_out = "rclone URI missing remote name";
        return false;
    }

    // Parse optional query params (e.g. ?config=/path/to/rclone.conf)
    if (!query.empty()) {
        size_t start = 0;
        while (start < query.size()) {
            size_t amp = query.find('&', start);
            if (amp == std::string::npos) amp = query.size();
            const std::string pair = query.substr(start, amp - start);
            const size_t eq = pair.find('=');
            if (eq != std::string::npos) {
                const std::string k = pair.substr(0, eq);
                const std::string v = percent_decode(pair.substr(eq + 1u));
                if (k == "config" && !v.empty()) {
                    if (has_control_chars(v)) {
                        if (error_out) *error_out = "invalid rclone config path";
                        return false;
                    }
                    out->config_path = v;
                }
            }
            start = (amp == query.size()) ? amp : amp + 1u;
        }
    }

    if (out->config_path.empty()) {
        if (const char *env_cfg = std::getenv("PLYFS_RCLONE_CONFIG")) {
            if (*env_cfg != '\0') out->config_path = env_cfg;
        }
    }
    if (const char *env_bin = std::getenv("PLYFS_RCLONE_BIN")) {
        if (*env_bin != '\0') out->rclone_bin = env_bin;
    }
    if (out->rclone_bin.empty()) {
        out->rclone_bin = "rclone";
    }

    // Support on-the-fly rclone backend syntax: `rclone://:local:/path/to/dir`
    if (body[0] == ':') {
        const size_t second_colon = body.find(':', 1u);
        if (second_colon == std::string::npos || second_colon == 1u) {
            if (error_out) *error_out = "invalid on-the-fly rclone backend syntax (expected :backend:path)";
            return false;
        }
        out->remote_target = percent_decode(body);
        out->is_on_the_fly_backend = true;
        return true;
    }

    // Standard named remote syntax: `rclone://<remote>[/<subpath>]` -> `<remote>:<subpath>`
    const size_t slash = body.find('/');
    const std::string remote = (slash == std::string::npos) ? body : body.substr(0, slash);
    const std::string subpath = (slash == std::string::npos) ? std::string() : percent_decode(body.substr(slash + 1u));

    if (remote.empty()) {
        if (error_out) *error_out = "rclone URI missing remote name";
        return false;
    }
    for (unsigned char c : remote) {
        const bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                        (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.';
        if (!ok) {
            if (error_out) *error_out = "rclone remote name contains invalid character";
            return false;
        }
    }
    out->remote_target = remote + ":" + subpath;
    return true;
}

RcloneFs::RcloneFs(const std::string &uri_utf8,
                   bool /*read_only*/,
                   const HttpRangeOptions *http_opts)
    : uri_utf8_(uri_utf8) {
    std::string parse_err;
    if (!parse_rclone_uri(uri_utf8, &spec_, &parse_err)) {
        last_error_ = parse_err.empty() ? "invalid rclone URI" : parse_err;
        return;
    }

    const uint16_t port = allocate_ephemeral_loopback_port();
    if (port == 0) {
        last_error_ = "failed to allocate ephemeral loopback port for rclone bridge";
        return;
    }

    const std::string user = "plyfs_" + random_hex_token(8);
    const std::string pass = random_hex_token(16);
    const std::string addr_arg = "127.0.0.1:" + std::to_string(port);

    std::vector<std::string> argv_storage;
    argv_storage.push_back(spec_.rclone_bin);
    argv_storage.push_back("serve");
    argv_storage.push_back("webdav");
    argv_storage.push_back(spec_.remote_target);
    argv_storage.push_back("--addr");
    argv_storage.push_back(addr_arg);
    argv_storage.push_back("--read-only");
    argv_storage.push_back("--vfs-cache-mode");
    argv_storage.push_back("off");
    argv_storage.push_back("--buffer-size");
    argv_storage.push_back("0");
    argv_storage.push_back("--user");
    argv_storage.push_back(user);
    argv_storage.push_back("--pass");
    argv_storage.push_back(pass);
    if (!spec_.config_path.empty()) {
        argv_storage.push_back("--config");
        argv_storage.push_back(spec_.config_path);
    } else if (spec_.is_on_the_fly_backend) {
        argv_storage.push_back("--config");
        argv_storage.push_back("/dev/null");
    }

    int err_pipe[2]{-1, -1};
    if (::pipe(err_pipe) != 0) {
        last_error_ = "pipe() failed before spawning rclone";
        return;
    }

    const pid_t pid = ::fork();
    if (pid < 0) {
        ::close(err_pipe[0]);
        ::close(err_pipe[1]);
        last_error_ = "fork() failed while spawning rclone";
        return;
    }

    if (pid == 0) {
        // Child process: bind death signal to parent, redirect stdio, exec rclone directly (no shell).
#if defined(__linux__)
        ::prctl(PR_SET_PDEATHSIG, SIGTERM);
#endif
        ::close(err_pipe[0]);
        const int devnull = ::open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            ::dup2(devnull, STDIN_FILENO);
            ::dup2(devnull, STDOUT_FILENO);
            ::close(devnull);
        }
        ::dup2(err_pipe[1], STDERR_FILENO);
        ::close(err_pipe[1]);

        std::vector<char *> c_argv;
        c_argv.reserve(argv_storage.size() + 1u);
        for (auto &arg : argv_storage) {
            c_argv.push_back(const_cast<char *>(arg.c_str()));
        }
        c_argv.push_back(nullptr);
        ::execvp(c_argv[0], c_argv.data());
        _exit(127);
    }

    ::close(err_pipe[1]);
    child_pid_ = static_cast<int64_t>(pid);

    // Wait for loopback WebDAV listener to become ready (up to 5s), fail fast if child exits.
    bool ready = false;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    while (std::chrono::steady_clock::now() < deadline) {
        int status = 0;
        const pid_t wp = ::waitpid(pid, &status, WNOHANG);
        if (wp == pid) {
            child_pid_ = -1;
            break;
        }
        if (try_tcp_connect_loopback(port)) {
            ready = true;
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(25));
    }

    std::string child_stderr;
    if (!ready) {
        const int flags = ::fcntl(err_pipe[0], F_GETFL, 0);
        if (flags >= 0) ::fcntl(err_pipe[0], F_SETFL, flags | O_NONBLOCK);
        char buf[512];
        const ssize_t n = ::read(err_pipe[0], buf, sizeof(buf) - 1u);
        if (n > 0) {
            buf[n] = '\0';
            child_stderr.assign(buf, static_cast<size_t>(n));
        }
        ::close(err_pipe[0]);
        stop_child();
        last_error_ = "rclone serve webdav failed to start";
        if (!child_stderr.empty()) {
            last_error_ += ": " + child_stderr;
        }
        return;
    }
    ::close(err_pipe[0]);

    // Configure inner WebDavFs with zero disk cache (HttpCacheMode::None) and per-session Basic Auth.
    HttpRangeOptions effective_opts = http_opts ? *http_opts : HttpRangeOptions{};
    effective_opts.cache_mode = HttpCacheMode::None;
    effective_opts.fallback_download = false;
    effective_opts.proxy_url = L"direct";
    effective_opts.custom_headers.emplace_back(
        "Authorization", "Basic " + base64_encode(user + ":" + pass));

    const std::string loopback_url = "http://127.0.0.1:" + std::to_string(port) + "/";
    inner_ = std::make_unique<webdav_backend::WebDavFs>(loopback_url, /*read_only=*/true, &effective_opts);
    if (!inner_->is_loaded()) {
        last_error_ = inner_->last_error().empty()
                          ? "rclone loopback WebDAV handshake failed"
                          : inner_->last_error();
        inner_.reset();
        stop_child();
        return;
    }
    loaded_ = true;
}

RcloneFs::~RcloneFs() {
    inner_.reset();
    stop_child();
}

void RcloneFs::stop_child() noexcept {
    if (child_pid_ <= 0) return;
    const pid_t pid = static_cast<pid_t>(child_pid_);
    ::kill(pid, SIGTERM);
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
    while (std::chrono::steady_clock::now() < deadline) {
        int status = 0;
        const pid_t wp = ::waitpid(pid, &status, WNOHANG);
        if (wp == pid || wp < 0) {
            child_pid_ = -1;
            return;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    ::kill(pid, SIGKILL);
    int status = 0;
    (void)::waitpid(pid, &status, 0);
    child_pid_ = -1;
}

std::string RcloneFs::last_error() const {
    std::lock_guard<std::mutex> lk(err_mu_);
    return last_error_;
}

int RcloneFs::stat(const char *path, plyfs::PosixStat *out) {
    return inner_ ? inner_->stat(path, out) : EIO;
}

int RcloneFs::open(const char *path, bool writeable, void **fh_out) {
    if (writeable) return EROFS;
    return inner_ ? inner_->open(path, false, fh_out) : EIO;
}

int RcloneFs::create(const char *, uint32_t, void **) {
    return EROFS;
}

int RcloneFs::read(void *fh, void *buf, size_t size, uint64_t offset, size_t *bytes_read) {
    return inner_ ? inner_->read(fh, buf, size, offset, bytes_read) : EIO;
}

int RcloneFs::write(void *, const void *, size_t, uint64_t, size_t *) {
    return EROFS;
}

int RcloneFs::close(void *fh) {
    return inner_ ? inner_->close(fh) : 0;
}

int RcloneFs::readdir(const char *path, std::vector<plyfs::PosixDirEntry> *out) {
    return inner_ ? inner_->readdir(path, out) : EIO;
}

int RcloneFs::mkdir(const char *, uint32_t) {
    return EROFS;
}

int RcloneFs::unlink(const char *) {
    return EROFS;
}

int RcloneFs::rmdir(const char *) {
    return EROFS;
}

int RcloneFs::rename(const char *, const char *) {
    return EROFS;
}

} // namespace rclone_backend
} // namespace unionfs_backends
