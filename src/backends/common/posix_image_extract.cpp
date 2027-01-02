#include "posix_image_extract.h"

#include "block_image_port.h"
#include "http_range_port.h"
#include "posix_image_factory.h"
#include "vfsbridge/posix_backend_adapter.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <memory>
#include <mutex>
#include <string>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <sys/stat.h>
#include <unistd.h>
#endif
#include <vector>

namespace unionfs_backends {
namespace {

std::wstring utf8_to_wstring_local(const std::string &s) {
#ifdef _WIN32
    if (s.empty()) return {};
    const int need = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (need <= 0) return {};
    std::wstring ws(static_cast<size_t>(need), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), ws.data(), need);
    return ws;
#else
    std::wstring ws;
    size_t i = 0;
    while (i < s.size()) {
        const unsigned char b0 = static_cast<unsigned char>(s[i]);
        uint32_t cp = b0;
        size_t adv = 1;
        if (b0 < 0x80u) {
            cp = b0;
        } else if ((b0 & 0xE0u) == 0xC0u && i + 1 < s.size()) {
            cp = ((b0 & 0x1Fu) << 6) | (static_cast<unsigned char>(s[i + 1]) & 0x3Fu);
            adv = 2;
        } else if ((b0 & 0xF0u) == 0xE0u && i + 2 < s.size()) {
            cp = ((b0 & 0x0Fu) << 12) | ((static_cast<unsigned char>(s[i + 1]) & 0x3Fu) << 6) |
                 (static_cast<unsigned char>(s[i + 2]) & 0x3Fu);
            adv = 3;
        } else if ((b0 & 0xF8u) == 0xF0u && i + 3 < s.size()) {
            cp = ((b0 & 0x07u) << 18) | ((static_cast<unsigned char>(s[i + 1]) & 0x3Fu) << 12) |
                 ((static_cast<unsigned char>(s[i + 2]) & 0x3Fu) << 6) |
                 (static_cast<unsigned char>(s[i + 3]) & 0x3Fu);
            adv = 4;
        }
        ws.push_back(static_cast<wchar_t>(cp));
        i += adv;
    }
    return ws;
#endif
}

std::string to_lower_ascii(std::string s) {
    for (char &c : s) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return s;
}

bool is_http_spec_utf8(const std::string &spec) {
    const std::string low = to_lower_ascii(spec);
    return low.rfind("http://", 0) == 0 || low.rfind("https://", 0) == 0;
}

void split_spec_fragments(const std::string &spec,
                          std::string *base_out,
                          uint32_t *part_out,
                          uint32_t *img_out) {
    std::string base = spec;
    const size_t hash_pos = spec.find('#');
    if (hash_pos != std::string::npos) {
        base = spec.substr(0, hash_pos);
        const std::string frag = to_lower_ascii(spec.substr(hash_pos + 1));
        size_t pos = 0;
        while (pos < frag.size()) {
            size_t next = frag.find_first_of("&#,", pos);
            const std::string tok = (next == std::string::npos)
                ? frag.substr(pos)
                : frag.substr(pos, next - pos);
            if (tok.rfind("part=", 0) == 0 && part_out) {
                const unsigned long v = std::strtoul(tok.c_str() + 5, nullptr, 10);
                if (v > 0 && v <= 0xFFFFFFFFUL) *part_out = static_cast<uint32_t>(v);
            } else if (tok.rfind("img=", 0) == 0 && img_out) {
                const unsigned long v = std::strtoul(tok.c_str() + 4, nullptr, 10);
                if (v > 0 && v <= 0xFFFFFFFFUL) *img_out = static_cast<uint32_t>(v);
            }
            if (next == std::string::npos) break;
            pos = next + 1;
        }
    }
    if (base_out) *base_out = std::move(base);
}

// Pure-MIT inline SHA-256 (FIPS 180-4)
class Sha256 {
public:
    Sha256() { reset(); }

    void reset() {
        h_ = {0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au,
              0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u};
        total_bytes_ = 0;
        buf_len_ = 0;
    }

    void update(const uint8_t *data, size_t len) {
        total_bytes_ += len;
        size_t i = 0;
        if (buf_len_ > 0) {
            const size_t need = 64u - buf_len_;
            const size_t take = std::min(need, len);
            std::memcpy(buf_.data() + buf_len_, data, take);
            buf_len_ += take;
            i += take;
            if (buf_len_ == 64u) {
                compress(buf_.data());
                buf_len_ = 0;
            }
        }
        while (i + 64u <= len) {
            compress(data + i);
            i += 64u;
        }
        if (i < len) {
            buf_len_ = len - i;
            std::memcpy(buf_.data(), data + i, buf_len_);
        }
    }

    std::string final_hex() {
        const uint64_t total_bits = total_bytes_ * 8ULL;
        uint8_t pad = 0x80u;
        update(&pad, 1);
        uint8_t zero = 0;
        while (buf_len_ != 56u) {
            update(&zero, 1);
        }
        uint8_t len_be[8]{};
        for (int i = 0; i < 8; ++i) {
            len_be[7 - i] = static_cast<uint8_t>((total_bits >> (i * 8)) & 0xFFu);
        }
        update(len_be, 8);
        static constexpr char kHex[] = "0123456789abcdef";
        std::string out;
        out.reserve(64);
        for (uint32_t w : h_) {
            for (int shift = 28; shift >= 0; shift -= 4) {
                out.push_back(kHex[(w >> shift) & 0xFu]);
            }
        }
        return out;
    }

private:
    static inline uint32_t rotr(uint32_t x, uint32_t n) noexcept {
        return (x >> n) | (x << (32u - n));
    }

    void compress(const uint8_t block[64]) {
        static constexpr uint32_t k[64] = {
            0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
            0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
            0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
            0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
            0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
            0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
            0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
            0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
        };
        uint32_t w[64]{};
        for (int i = 0; i < 16; ++i) {
            w[i] = (static_cast<uint32_t>(block[i * 4 + 0]) << 24) |
                   (static_cast<uint32_t>(block[i * 4 + 1]) << 16) |
                   (static_cast<uint32_t>(block[i * 4 + 2]) << 8) |
                   (static_cast<uint32_t>(block[i * 4 + 3]));
        }
        for (int i = 16; i < 64; ++i) {
            const uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
            const uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = h_[0], b = h_[1], c = h_[2], d = h_[3];
        uint32_t e = h_[4], f = h_[5], g = h_[6], h = h_[7];
        for (int i = 0; i < 64; ++i) {
            const uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            const uint32_t ch = (e & f) ^ ((~e) & g);
            const uint32_t t1 = h + S1 + ch + k[i] + w[i];
            const uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            const uint32_t t2 = S0 + maj;
            h = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
        }
        h_[0] += a; h_[1] += b; h_[2] += c; h_[3] += d;
        h_[4] += e; h_[5] += f; h_[6] += g; h_[7] += h;
    }

    std::array<uint32_t, 8> h_{};
    std::array<uint8_t, 64> buf_{};
    uint64_t total_bytes_ = 0;
    size_t buf_len_ = 0;
};

/// Adapts an open read-only file inside an outer PosixFsOps (e.g. ISO/UDF) into a BlockImagePort
/// so nested containers (e.g. sources/install.wim) can be parsed with zero full-file copy.
class PosixFileBlockPort final : public BlockImagePort {
public:
    PosixFileBlockPort(plyfs::PosixFsOps *owner_fs, void *fh, uint64_t file_size)
        : fs_(owner_fs), fh_(fh), size_(file_size) {}

    ~PosixFileBlockPort() override {
        if (fs_ && fh_) {
            fs_->close(fh_);
            fh_ = nullptr;
        }
    }

    bool is_open() const noexcept override { return fs_ != nullptr && fh_ != nullptr; }
    bool is_readonly() const noexcept override { return true; }
    uint64_t size() const noexcept override { return size_; }

    bool pread(void *buf, size_t len, uint64_t offset) override {
        if (!is_open()) return false;
        if (len == 0) return true;
        if (offset > size_ || len > size_ - offset) return false;
        std::lock_guard<std::mutex> lk(mu_);
        uint8_t *dst = static_cast<uint8_t *>(buf);
        size_t done = 0;
        while (done < len) {
            size_t got = 0;
            const int rc = fs_->read(fh_, dst + done, len - done, offset + done, &got);
            if (rc != 0 || got == 0) return false;
            done += got;
        }
        return true;
    }

    bool pwrite(const void *, size_t, uint64_t) override { return false; }
    bool flush() override { return true; }

private:
    plyfs::PosixFsOps *fs_ = nullptr;
    void *fh_ = nullptr;
    uint64_t size_ = 0;
    std::mutex mu_;
};

std::string strip_iso_version_suffix(const std::string &name) {
    const size_t semi = name.rfind(';');
    if (semi == std::string::npos) return name;
    return name.substr(0, semi);
}

bool resolve_case_insensitive(plyfs::PosixFsOps &fs,
                              const std::string &norm_path,
                              std::string *resolved_out) {
    plyfs::PosixStat st{};
    if (fs.stat(norm_path.c_str(), &st) == 0 && !st.is_dir) {
        if (resolved_out) *resolved_out = norm_path;
        return true;
    }
    // Walk component-by-component with case-insensitive matching
    std::vector<std::string> parts;
    size_t i = 0;
    while (i < norm_path.size()) {
        while (i < norm_path.size() && norm_path[i] == '/') ++i;
        if (i >= norm_path.size()) break;
        size_t j = norm_path.find('/', i);
        if (j == std::string::npos) j = norm_path.size();
        parts.push_back(norm_path.substr(i, j - i));
        i = j;
    }
    if (parts.empty()) return false;

    std::string cur = "/";
    for (size_t idx = 0; idx < parts.size(); ++idx) {
        const std::string want_low = to_lower_ascii(parts[idx]);
        std::vector<plyfs::PosixDirEntry> entries;
        if (fs.readdir(cur.c_str(), &entries) != 0) return false;
        std::string matched;
        for (const auto &e : entries) {
            if (e.name == "." || e.name == "..") continue;
            const std::string cand_low = to_lower_ascii(e.name);
            const std::string cand_no_ver = to_lower_ascii(strip_iso_version_suffix(e.name));
            if (cand_low == want_low || cand_no_ver == want_low) {
                matched = e.name;
                break;
            }
        }
        if (matched.empty()) return false;
        if (cur == "/") cur = "/" + matched;
        else cur += "/" + matched;
    }
    if (fs.stat(cur.c_str(), &st) == 0 && !st.is_dir) {
        if (resolved_out) *resolved_out = cur;
        return true;
    }
    return false;
}

bool ensure_parent_dirs(const std::string &file_path, std::string *err_out) {
#ifdef _WIN32
    const size_t slash = file_path.find_last_of("/\\");
    if (slash == std::string::npos || slash == 0) return true;
    const std::string dir = file_path.substr(0, slash);
    std::string cur;
    size_t i = 0;
    if (dir.size() >= 2 && std::isalpha(static_cast<unsigned char>(dir[0])) && dir[1] == ':') {
        cur = dir.substr(0, 2);
        i = 2;
        if (i < dir.size() && (dir[i] == '/' || dir[i] == '\\')) {
            cur.push_back('\\');
            ++i;
        }
    } else if (dir[0] == '/' || dir[0] == '\\') {
        cur = "\\";
        i = 1;
    }
    while (i < dir.size()) {
        size_t j = dir.find_first_of("/\\", i);
        if (j == std::string::npos) j = dir.size();
        if (j > i) {
            if (!cur.empty() && cur.back() != '\\' && cur.back() != '/') cur.push_back('\\');
            cur.append(dir, i, j - i);
            const std::wstring wcur = utf8_to_wstring_local(cur);
            if (!CreateDirectoryW(wcur.c_str(), nullptr)) {
                const DWORD gle = GetLastError();
                if (gle != ERROR_ALREADY_EXISTS) {
                    if (err_out) {
                        *err_out = "CreateDirectoryW '" + cur + "' failed (gle=" + std::to_string(gle) + ")";
                    }
                    return false;
                }
            }
        }
        i = j + 1;
    }
    return true;
#else
    const size_t slash = file_path.rfind('/');
    if (slash == std::string::npos || slash == 0) return true;
    const std::string dir = file_path.substr(0, slash);
    std::string cur;
    size_t i = 0;
    if (dir[0] == '/') {
        cur = "/";
        i = 1;
    }
    while (i < dir.size()) {
        size_t j = dir.find('/', i);
        if (j == std::string::npos) j = dir.size();
        if (j > i) {
            if (!cur.empty() && cur.back() != '/') cur.push_back('/');
            cur.append(dir, i, j - i);
            if (::mkdir(cur.c_str(), 0755) != 0 && errno != EEXIST) {
                if (err_out) {
                    *err_out = "mkdir '" + cur + "' failed: " + std::strerror(errno);
                }
                return false;
            }
        }
        i = j + 1;
    }
    return true;
#endif
}

unsigned long current_pid_ul() noexcept {
#ifdef _WIN32
    return static_cast<unsigned long>(GetCurrentProcessId());
#else
    return static_cast<unsigned long>(::getpid());
#endif
}

FILE *open_wb_utf8(const std::string &path) {
#ifdef _WIN32
    return _wfopen(utf8_to_wstring_local(path).c_str(), L"wb");
#else
    return std::fopen(path.c_str(), "wb");
#endif
}

void remove_file_utf8(const std::string &path) {
#ifdef _WIN32
    DeleteFileW(utf8_to_wstring_local(path).c_str());
#else
    ::unlink(path.c_str());
#endif
}

bool atomic_replace_utf8(const std::string &src_path, const std::string &dst_path, std::string *err_out) {
#ifdef _WIN32
    const std::wstring wsrc = utf8_to_wstring_local(src_path);
    const std::wstring wdst = utf8_to_wstring_local(dst_path);
    if (!MoveFileExW(wsrc.c_str(), wdst.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        const DWORD gle = GetLastError();
        if (err_out) {
            *err_out = "MoveFileExW to '" + dst_path + "' failed (gle=" + std::to_string(gle) + ")";
        }
        return false;
    }
    return true;
#else
    if (::rename(src_path.c_str(), dst_path.c_str()) != 0) {
        if (err_out) {
            *err_out = "atomic rename to '" + dst_path + "' failed: " + std::strerror(errno);
        }
        return false;
    }
    return true;
#endif
}

} // namespace

bool normalize_extract_inner_path(const std::string &raw,
                                  std::string *norm_out,
                                  std::string *error_out) {
    if (raw.empty()) {
        if (error_out) *error_out = "inner path cannot be empty";
        return false;
    }
    if (raw.find('\0') != std::string::npos) {
        if (error_out) *error_out = "inner path contains NUL byte";
        return false;
    }
    if (raw.size() >= 2 && std::isalpha(static_cast<unsigned char>(raw[0])) && raw[1] == ':') {
        if (error_out) *error_out = "inner path must not contain a drive letter";
        return false;
    }
    std::string s = raw;
    for (char &c : s) {
        if (c == '\\') c = '/';
    }
    std::vector<std::string> comps;
    size_t i = 0;
    while (i < s.size()) {
        while (i < s.size() && s[i] == '/') ++i;
        if (i >= s.size()) break;
        size_t j = s.find('/', i);
        if (j == std::string::npos) j = s.size();
        const std::string comp = s.substr(i, j - i);
        if (comp == "..") {
            if (error_out) *error_out = "path traversal ('..') is forbidden in inner path";
            return false;
        }
        if (comp != ".") {
            comps.push_back(comp);
        }
        i = j;
    }
    if (comps.empty()) {
        if (error_out) *error_out = "inner path resolves to root directory";
        return false;
    }
    std::string out;
    for (const auto &c : comps) {
        out.push_back('/');
        out += c;
    }
    if (norm_out) *norm_out = std::move(out);
    return true;
}

PosixExtractResult extract_from_posix_image(const PosixExtractRequest &req) {
    const auto t0 = std::chrono::steady_clock::now();
    PosixExtractResult res;

    if (req.source_spec.empty()) {
        res.error = "source_spec is empty";
        return res;
    }
    if (req.items.empty()) {
        res.error = "no files requested for extraction";
        return res;
    }

    // Validate all requested inner paths upfront (fail-closed)
    std::vector<std::string> norm_inner_paths;
    norm_inner_paths.reserve(req.items.size());
    for (const auto &it : req.items) {
        std::string norm;
        std::string perr;
        if (!normalize_extract_inner_path(it.inner_path, &norm, &perr)) {
            res.error = "invalid inner_path '" + it.inner_path + "': " + perr;
            return res;
        }
        if (it.output_path.empty()) {
            res.error = "output_path is empty for '" + it.inner_path + "'";
            return res;
        }
        norm_inner_paths.push_back(std::move(norm));
    }

    std::string norm_nested_path;
    uint32_t nested_wim_img = req.wim_img_idx > 0 ? req.wim_img_idx : 1u;
    if (!req.nested_image_path.empty()) {
        std::string nested_base;
        uint32_t nested_part_unused = 0;
        split_spec_fragments(req.nested_image_path, &nested_base, &nested_part_unused, &nested_wim_img);
        std::string nerr;
        if (!normalize_extract_inner_path(nested_base, &norm_nested_path, &nerr)) {
            res.error = "invalid nested_image_path '" + req.nested_image_path + "': " + nerr;
            return res;
        }
    }

    std::string base_spec;
    uint32_t outer_part = 0;
    uint32_t outer_wim_img = req.wim_img_idx > 0 ? req.wim_img_idx : 1u;
    split_spec_fragments(req.source_spec, &base_spec, &outer_part, &outer_wim_img);

    const bool is_http = is_http_spec_utf8(base_spec);
    res.is_remote = is_http;
    if (is_http && !req.allow_remote) {
        res.error = "remote http(s):// source requires --allow-remote";
        return res;
    }

    // Open outer filesystem; for HTTP(S), construct HttpRangeBlockImagePort directly so we capture
    // exact range_requests / network_bytes_downloaded / L1+L2 cache stats.
    HttpRangeBlockImagePort *http_port_obs = nullptr;
    std::unique_ptr<plyfs::PosixFsOps> outer_fs;
    std::string open_err;

    if (is_http) {
        HttpRangeOptions hopts = HttpRangeBlockImagePort::default_options_from_env();
        if (req.http_block_size >= 4096u) {
            hopts.block_size = req.http_block_size;
        }
        hopts.readahead_blocks = 0u; // Precise on-demand extraction (no speculative bloat)
        if (!req.cache_dir.empty()) {
            hopts.cache_mode = HttpCacheMode::Sparse;
            hopts.cache_dir = utf8_to_wstring_local(req.cache_dir);
        }
        auto http_port = std::make_unique<HttpRangeBlockImagePort>(
            utf8_to_wstring_local(base_spec), hopts);
        if (!http_port->is_open()) {
            res.error = "HTTP Range open failed: " + http_port->last_error();
            return res;
        }
        http_port_obs = http_port.get();
        outer_fs = open_posix_image_fs_from_port(
            std::move(http_port),
            req.format_hint,
            /*readonly=*/true,
            outer_part,
            outer_wim_img,
            &res.outer_format,
            &open_err);
    } else {
        outer_fs = open_posix_image_fs(
            req.source_spec,
            req.format_hint,
            /*readonly=*/true,
            &res.outer_format,
            &open_err,
            nullptr);
    }

    if (!outer_fs) {
        res.error = "failed to open source '" + req.source_spec + "': " +
                    (open_err.empty() ? "unrecognized format" : open_err);
        return res;
    }

    // Optional nested container (e.g. ISO-9660/UDF -> sources/install.wim)
    std::unique_ptr<plyfs::PosixFsOps> nested_fs;
    plyfs::PosixFsOps *target_fs = outer_fs.get();

    if (!norm_nested_path.empty()) {
        std::string resolved_nested;
        if (!resolve_case_insensitive(*outer_fs, norm_nested_path, &resolved_nested)) {
            res.error = "nested image not found in outer container: " + norm_nested_path;
            return res;
        }
        plyfs::PosixStat nst{};
        if (outer_fs->stat(resolved_nested.c_str(), &nst) != 0 || nst.is_dir || nst.size == 0) {
            res.error = "nested image is not a valid non-empty file: " + resolved_nested;
            return res;
        }
        void *nfh = nullptr;
        const int orc = outer_fs->open(resolved_nested.c_str(), /*writeable=*/false, &nfh);
        if (orc != 0 || !nfh) {
            res.error = "failed to open nested image '" + resolved_nested +
                        "' (errno=" + std::to_string(orc) + ")";
            return res;
        }
        auto nested_port = std::make_unique<PosixFileBlockPort>(outer_fs.get(), nfh, nst.size);
        std::string nopen_err;
        nested_fs = open_posix_image_fs_from_port(
            std::move(nested_port),
            req.nested_format_hint,
            /*readonly=*/true,
            /*part_index_1based=*/0,
            nested_wim_img,
            &res.inner_format,
            &nopen_err);
        if (!nested_fs) {
            res.error = "failed to open nested filesystem '" + resolved_nested + "': " +
                        (nopen_err.empty() ? "unrecognized format" : nopen_err);
            return res;
        }
        target_fs = nested_fs.get();
    }

    // Extract each requested file atomically and compute SHA-256
    std::vector<uint8_t> buf(65536u);
    for (size_t idx = 0; idx < req.items.size(); ++idx) {
        const auto &item = req.items[idx];
        const std::string &want_path = norm_inner_paths[idx];

        std::string resolved;
        if (!resolve_case_insensitive(*target_fs, want_path, &resolved)) {
            res.error = "file not found in image: " + want_path;
            return res;
        }

        void *fh = nullptr;
        const int orc = target_fs->open(resolved.c_str(), /*writeable=*/false, &fh);
        if (orc != 0 || !fh) {
            res.error = "open '" + resolved + "' failed (errno=" + std::to_string(orc) + ")";
            return res;
        }

        std::string dir_err;
        if (!ensure_parent_dirs(item.output_path, &dir_err)) {
            target_fs->close(fh);
            res.error = dir_err;
            return res;
        }

        const std::string tmp_path = item.output_path + ".plyfs_tmp." + std::to_string(current_pid_ul());
        FILE *out_fp = open_wb_utf8(tmp_path);
        if (!out_fp) {
            target_fs->close(fh);
            res.error = "failed to create temp output '" + tmp_path + "': " + std::strerror(errno);
            return res;
        }

        Sha256 sha;
        uint64_t off = 0;
        bool io_ok = true;
        for (;;) {
            size_t got = 0;
            const int rrc = target_fs->read(fh, buf.data(), buf.size(), off, &got);
            if (rrc != 0) {
                res.error = "read '" + resolved + "' failed (errno=" + std::to_string(rrc) + ")";
                io_ok = false;
                break;
            }
            if (got == 0) break;
            if (std::fwrite(buf.data(), 1, got, out_fp) != got) {
                res.error = "write '" + tmp_path + "' failed: " + std::strerror(errno);
                io_ok = false;
                break;
            }
            sha.update(buf.data(), got);
            off += static_cast<uint64_t>(got);
        }

        const int close_rc = std::fclose(out_fp);
        target_fs->close(fh);
        if (!io_ok || close_rc != 0) {
            remove_file_utf8(tmp_path);
            if (res.error.empty()) res.error = "failed to flush temp output '" + tmp_path + "'";
            return res;
        }
        std::string ren_err;
        if (!atomic_replace_utf8(tmp_path, item.output_path, &ren_err)) {
            remove_file_utf8(tmp_path);
            res.error = ren_err;
            return res;
        }

        PosixExtractItemResult item_res;
        item_res.inner_path = want_path;
        item_res.resolved_path = resolved;
        item_res.output_path = item.output_path;
        item_res.bytes_written = off;
        item_res.sha256_hex = sha.final_hex();
        res.total_bytes_written += off;
        res.files.push_back(std::move(item_res));
    }

    // Collect HTTP Range telemetry BEFORE outer_fs (which owns http_port_obs) is destroyed
    if (http_port_obs) {
        const HttpRangeStats st = http_port_obs->stats();
        res.range_requests = st.range_requests;
        res.network_bytes_downloaded = st.network_bytes_downloaded;
        res.cache_hits = st.cache_hits;
        res.l1_cache_hits = st.l1_cache_hits;
        res.l2_cache_hits = st.l2_cache_hits;
    }

    // Destroy nested_fs before outer_fs so PosixFileBlockPort closes its handle safely
    nested_fs.reset();
    outer_fs.reset();

    const auto t1 = std::chrono::steady_clock::now();
    res.elapsed_ms = std::chrono::duration<double, std::milli>(t1 - t0).count();
    res.ok = true;
    return res;
}

} // namespace unionfs_backends
