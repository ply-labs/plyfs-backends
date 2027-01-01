#include "common/posix_image_factory.h"
#include "torrent/torrent_fs.h"
#include "vfsbridge/posix_backend_adapter.h"

#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <thread>
#include <vector>

namespace {

int g_failures = 0;

void expect_true(bool cond, const char *expr, int line) {
    if (!cond) {
        std::fprintf(stderr, "FAIL line %d: %s\n", line, expr);
        ++g_failures;
    }
}

#define EXPECT_TRUE(x) expect_true((x), #x, __LINE__)

std::string bstr(const std::string &s) {
    return std::to_string(s.size()) + ":" + s;
}

std::string bint(int64_t v) {
    return "i" + std::to_string(v) + "e";
}

// Tiny loopback HTTP/1.1 Range (206 Partial Content) server for live BEP-19 WebSeed E2E
class LoopbackRangeServer {
public:
    explicit LoopbackRangeServer(std::vector<uint8_t> payload)
        : payload_(std::move(payload)) {
#if defined(_WIN32)
        WSADATA wsa{};
        (void)WSAStartup(MAKEWORD(2, 2), &wsa);
        listen_fd_ = ::socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (listen_fd_ == INVALID_SOCKET) return;
        const char one = 1;
        ::setsockopt(listen_fd_, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
#else
        listen_fd_ = ::socket(AF_INET, SOCK_STREAM, 0);
        if (listen_fd_ < 0) return;
        int one = 1;
        ::setsockopt(listen_fd_, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
#endif
        struct sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;
        if (::bind(listen_fd_, reinterpret_cast<struct sockaddr *>(&addr), static_cast<int>(sizeof(addr))) != 0 ||
            ::listen(listen_fd_, 8) != 0) {
            close_sock(listen_fd_);
            listen_fd_ = kInvalidSock;
            return;
        }
#if defined(_WIN32)
        int len = static_cast<int>(sizeof(addr));
#else
        socklen_t len = sizeof(addr);
#endif
        if (::getsockname(listen_fd_, reinterpret_cast<struct sockaddr *>(&addr), &len) == 0) {
            port_ = ntohs(addr.sin_port);
        }
        th_ = std::thread(&LoopbackRangeServer::serve, this);
    }

    ~LoopbackRangeServer() {
        stop_.store(true);
        if (listen_fd_ != kInvalidSock) {
#if defined(_WIN32)
            ::shutdown(listen_fd_, SD_BOTH);
#else
            ::shutdown(listen_fd_, SHUT_RDWR);
#endif
            close_sock(listen_fd_);
            listen_fd_ = kInvalidSock;
        }
        if (th_.joinable()) th_.join();
    }

    uint16_t port() const noexcept { return port_; }

private:
#if defined(_WIN32)
    using SockType = SOCKET;
    static constexpr SockType kInvalidSock = INVALID_SOCKET;
    static void close_sock(SockType s) { ::closesocket(s); }
#else
    using SockType = int;
    static constexpr SockType kInvalidSock = -1;
    static void close_sock(SockType s) { ::close(s); }
#endif

    void serve() {
        while (!stop_.load()) {
            const SockType cfd = ::accept(listen_fd_, nullptr, nullptr);
            if (cfd == kInvalidSock) break;
            char req[4096]{};
            const auto n = ::recv(cfd, req, static_cast<int>(sizeof(req) - 1u), 0);
            if (n > 0) {
                const std::string s(req, static_cast<size_t>(n));
                const bool is_head = (s.rfind("HEAD ", 0) == 0);
                uint64_t start = 0;
                uint64_t end = payload_.empty() ? 0 : (payload_.size() - 1u);
                bool has_range = false;
                const size_t rpos = s.find("Range: bytes=");
                if (rpos != std::string::npos) {
                    const char *p = s.c_str() + rpos + 13;
                    unsigned long long a = 0, b = 0;
                    if (std::sscanf(p, "%llu-%llu", &a, &b) == 2) {
                        start = a;
                        end = std::min<uint64_t>(b, payload_.size() - 1u);
                        has_range = true;
                    }
                }
                const uint64_t clen = (start <= end && !payload_.empty()) ? (end - start + 1u) : 0u;
                std::string hdr;
                if (has_range) {
                    hdr = "HTTP/1.1 206 Partial Content\r\n"
                          "Accept-Ranges: bytes\r\n"
                          "Content-Range: bytes " + std::to_string(start) + "-" +
                          std::to_string(end) + "/" + std::to_string(payload_.size()) + "\r\n"
                          "Content-Length: " + std::to_string(clen) + "\r\n"
                          "Connection: close\r\n\r\n";
                } else {
                    hdr = "HTTP/1.1 200 OK\r\n"
                          "Accept-Ranges: bytes\r\n"
                          "Content-Length: " + std::to_string(payload_.size()) + "\r\n"
                          "Connection: close\r\n\r\n";
                }
                (void)::send(cfd, hdr.data(), static_cast<int>(hdr.size()), 0);
                if (!is_head && clen > 0) {
                    (void)::send(cfd,
                                 reinterpret_cast<const char *>(payload_.data() + start),
                                 static_cast<int>(clen),
                                 0);
                }
            }
            close_sock(cfd);
        }
    }

    std::vector<uint8_t> payload_;
    SockType listen_fd_ = kInvalidSock;
    uint16_t port_ = 0;
    std::atomic<bool> stop_{false};
    std::thread th_;
};

void test_bep52_v2_metadata_parser() {
    using namespace unionfs_backends::torrent_backend;
    const std::string fake_root(32, 'A');
    const std::string raw =
        "d" + bstr("info") + "d" +
        bstr("file tree") + "d" +
            bstr("models") + "d" +
                bstr("qwen.gguf") + "d" +
                    bstr("") + "d" +
                        bstr("length") + bint(1048576) +
                        bstr("pieces root") + bstr(fake_root) +
                    "e" +
                "e" +
            "e" +
        "e" +
        bstr("meta version") + bint(2) +
        bstr("name") + bstr("llm-pack") +
        bstr("piece length") + bint(65536) +
        "ee";

    TorrentMetadata meta{};
    std::string err;
    EXPECT_TRUE(parse_torrent_metadata(
        reinterpret_cast<const uint8_t *>(raw.data()), raw.size(), &meta, &err));
    EXPECT_TRUE(meta.meta_version == 2);
    EXPECT_TRUE(meta.piece_length == 65536);
    EXPECT_TRUE(meta.files.size() == 1);
    if (!meta.files.empty()) {
        EXPECT_TRUE(meta.files[0].rel_path == "models/qwen.gguf");
        EXPECT_TRUE(meta.files[0].length == 1048576);
        EXPECT_TRUE(meta.files[0].is_v2_entry);
        EXPECT_TRUE(meta.files[0].pieces_root_hex.size() == 64);
    }
}

void test_ring_cache_eviction() {
    using namespace unionfs_backends::torrent_backend;
    PieceRingCache ring(128u * 1024u); // 2 pieces max at 64 KiB each
    ring.put(0, std::vector<uint8_t>(65536, 0x11));
    ring.put(1, std::vector<uint8_t>(65536, 0x22));
    EXPECT_TRUE(ring.cached_pieces() == 2);
    EXPECT_TRUE(ring.current_bytes() == 131072);
    EXPECT_TRUE(ring.evictions() == 0);

    // Inserting piece 2 must evict piece 0 and keep current_bytes <= 128 KiB
    ring.put(2, std::vector<uint8_t>(65536, 0x33));
    EXPECT_TRUE(ring.cached_pieces() == 2);
    EXPECT_TRUE(ring.current_bytes() <= 131072);
    EXPECT_TRUE(ring.evictions() == 1);
    std::vector<uint8_t> tmp;
    EXPECT_TRUE(!ring.get(0, &tmp));
    EXPECT_TRUE(ring.get(2, &tmp) && tmp.size() == 65536 && tmp[0] == 0x33);
}

void test_live_bep19_webseed_e2e() {
    using namespace unionfs_backends::torrent_backend;
    namespace fs_ns = std::filesystem;

    // 192 KiB payload (3 x 64 KiB pieces)
    const size_t kSize = 192u * 1024u;
    std::vector<uint8_t> payload(kSize);
    for (size_t i = 0; i < kSize; ++i) {
        payload[i] = static_cast<uint8_t>((i * 73u + 11u) & 0xFFu);
    }

    LoopbackRangeServer server(payload);
    EXPECT_TRUE(server.port() != 0);
    if (server.port() == 0) return;

    const std::string webseed_url = "http://127.0.0.1:" + std::to_string(server.port()) + "/";
    const std::string torrent_bytes =
        "d" +
        bstr("info") + "d" +
            bstr("files") + "l" +
                "d" + bstr("length") + bint(static_cast<int64_t>(kSize)) +
                      bstr("path") + "l" + bstr("media") + bstr("clip.bin") + "e" +
                "e" +
            "e" +
            bstr("name") + bstr("demo-pack") +
            bstr("piece length") + bint(65536) +
            bstr("pieces") + bstr(std::string(60, '\x55')) +
        "e" +
        bstr("url-list") + bstr(webseed_url) +
        "e";

    const auto stamp = static_cast<unsigned long long>(
        std::chrono::steady_clock::now().time_since_epoch().count());
    const fs_ns::path tpath =
        fs_ns::temp_directory_path() / ("plyfs_test_sample_" + std::to_string(stamp) + ".torrent");
    {
        std::ofstream ofs(tpath, std::ios::binary);
        ofs.write(torrent_bytes.data(), static_cast<std::streamsize>(torrent_bytes.size()));
    }

    TorrentFsOptions topts;
    topts.ring_cache_bytes = 128u * 1024u; // Strict 2-piece RAM cap (< 192 KiB total)
    topts.http_opts.proxy_url = L"direct";
    TorrentFs fs(tpath.string(), topts);
    EXPECT_TRUE(fs.is_loaded());
    if (fs.is_loaded()) {
        std::vector<plyfs::PosixDirEntry> root_entries;
        EXPECT_TRUE(fs.readdir("/", &root_entries) == 0);
        EXPECT_TRUE(root_entries.size() == 1 && root_entries[0].name == "media" && root_entries[0].is_dir);

        plyfs::PosixStat st{};
        EXPECT_TRUE(fs.stat("/media/clip.bin", &st) == 0);
        EXPECT_TRUE(!st.is_dir && st.size == kSize);

        void *fh = nullptr;
        EXPECT_TRUE(fs.open("/media/clip.bin", false, &fh) == 0);
        EXPECT_TRUE(fh != nullptr);
        if (fh) {
            uint8_t buf[8192]{};
            size_t got = 0;

            // Head read (piece 0)
            EXPECT_TRUE(fs.read(fh, buf, 4096, 0, &got) == 0);
            EXPECT_TRUE(got == 4096 && std::memcmp(buf, payload.data(), 4096) == 0);

            // Cross-piece boundary read spanning piece 0 -> piece 1
            EXPECT_TRUE(fs.read(fh, buf, 8192, 65536 - 4096, &got) == 0);
            EXPECT_TRUE(got == 8192 && std::memcmp(buf, payload.data() + 65536 - 4096, 8192) == 0);

            // Tail read (piece 2) -> triggers ring eviction, RAM stays <= 128 KiB
            EXPECT_TRUE(fs.read(fh, buf, 200, kSize - 100, &got) == 0);
            EXPECT_TRUE(got == 100 && std::memcmp(buf, payload.data() + kSize - 100, 100) == 0);
            EXPECT_TRUE(fs.ring_cache().current_bytes() <= 128u * 1024u);
            EXPECT_TRUE(fs.ring_cache().evictions() >= 1);

            EXPECT_TRUE(fs.close(fh) == 0);
        }

        // Write ops fail closed
        void *wfh = nullptr;
        EXPECT_TRUE(fs.open("/media/clip.bin", true, &wfh) == EROFS);
        EXPECT_TRUE(fs.mkdir("/x", 0755) == EROFS);
    }

    // Also verify factory dispatch via open_posix_image_fs("*.torrent")
    EXPECT_TRUE(unionfs_backends::is_supported_posix_image_format("torrent"));
    std::string detected;
    std::string ferr;
    unionfs_backends::HttpRangeOptions hopts;
    hopts.proxy_url = L"direct";
    auto factory_fs = unionfs_backends::open_posix_image_fs(
        tpath.string(), "torrent", /*readonly=*/true, &detected, &ferr, &hopts);
    EXPECT_TRUE(factory_fs != nullptr && detected == "torrent");

    std::error_code ec;
    fs_ns::remove(tpath, ec);
}

} // namespace

int main() {
    test_bep52_v2_metadata_parser();
    test_ring_cache_eviction();
    test_live_bep19_webseed_e2e();

    if (g_failures != 0) {
        std::fprintf(stderr, "test_torrent_backend: %d failure(s)\n", g_failures);
        return 1;
    }
    std::printf("test_torrent_backend: ALL PASS\n");
    return 0;
}
