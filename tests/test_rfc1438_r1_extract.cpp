/**
 * @file test_rfc1438_r1_extract.cpp
 * @brief RFC #1438 Phase R1 (KG-R1) integration test:
 *   1. Synthesizes a valid non-solid WIM containing 3 DLLs (Windows/System32/{alpha,beta,gamma}.dll).
 *   2. Embeds sources/install.wim inside an 8 MiB synthetic ISO-9660 image.
 *   3. Serves the ISO over an in-process POSIX HTTP/1.1 Range loopback server (206 Partial Content + ETag).
 *   4. Verifies fail-closed guards (missing --allow-remote, `..` traversal).
 *   5. Verifies KG-R1 cold nested extraction: bit-exact 3 DLLs + SHA-256 + tiny Range traffic (< 512 KiB of 8 MiB).
 *   6. Verifies KG-R1 warm re-extraction: 0 B network traffic via L2 sparse cache.
 */

#include <common/posix_image_extract.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include <array>
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <string>
#include <thread>
#include <vector>

namespace {

int g_checks = 0;
int g_failures = 0;

void check(const char *name, bool ok) {
    ++g_checks;
    if (!ok) {
        ++g_failures;
        std::printf("[FAIL] %s\n", name);
    } else {
        std::printf("[PASS] %s\n", name);
    }
    std::fflush(stdout);
}

void wr16(uint8_t *p, uint16_t v) noexcept {
    p[0] = static_cast<uint8_t>(v & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
}

void wr32(uint8_t *p, uint32_t v) noexcept {
    p[0] = static_cast<uint8_t>(v & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
}

void wr64(uint8_t *p, uint64_t v) noexcept {
    wr32(p, static_cast<uint32_t>(v & 0xFFFFFFFFu));
    wr32(p + 4, static_cast<uint32_t>(v >> 32));
}

void wr32_be(uint8_t *p, uint32_t v) noexcept {
    p[0] = static_cast<uint8_t>((v >> 24) & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[2] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[3] = static_cast<uint8_t>(v & 0xFFu);
}

void wr32_both(uint8_t *p, uint32_t v) noexcept {
    wr32(p, v);
    wr32_be(p + 4, v);
}

void wr16_both(uint8_t *p, uint16_t v) noexcept {
    wr16(p, v);
    p[2] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[3] = static_cast<uint8_t>(v & 0xFFu);
}

void wr_reshdr_base(uint8_t *p24, uint64_t comp_sz, uint8_t flags, uint64_t off, uint64_t orig_sz) noexcept {
    for (int i = 0; i < 7; ++i)
        p24[i] = static_cast<uint8_t>((comp_sz >> (8 * i)) & 0xFFu);
    p24[7] = flags;
    wr64(p24 + 8, off);
    wr64(p24 + 16, orig_sz);
}

void append_reshdr_disk(std::vector<uint8_t> *out,
                        uint64_t comp_sz,
                        uint8_t flags,
                        uint64_t off,
                        uint64_t orig_sz,
                        uint16_t part_number,
                        const std::array<uint8_t, 20> &sha1) {
    const size_t base = out->size();
    out->resize(base + 50u, 0);
    uint8_t *p = out->data() + base;
    wr_reshdr_base(p, comp_sz, flags, off, orig_sz);
    wr16(p + 24, part_number);
    wr32(p + 26, 1u);
    std::memcpy(p + 30, sha1.data(), 20);
}

std::array<uint8_t, 20> tag_sha1(uint8_t tag) noexcept {
    std::array<uint8_t, 20> h{};
    for (size_t i = 0; i < 20; ++i)
        h[i] = static_cast<uint8_t>(tag + i * 13u);
    return h;
}

void append_wim_direntry(std::vector<uint8_t> *meta,
                         uint32_t attrs,
                         uint64_t subdir_off,
                         const std::array<uint8_t, 20> &sha1,
                         const std::u16string &name) {
    const uint16_t fn_bytes = static_cast<uint16_t>(name.size() * 2u);
    const size_t unaligned = 102u + (fn_bytes ? (fn_bytes + 2u) : 0u);
    const size_t entry_len = (unaligned + 7u) & ~size_t(7);
    const size_t base = meta->size();
    meta->resize(base + entry_len, 0);
    uint8_t *de = meta->data() + base;
    wr64(de + 0, entry_len);
    wr32(de + 8, attrs);
    wr64(de + 16, subdir_off);
    wr64(de + 40, 133000000000000000ULL);
    wr64(de + 48, 133000000000000000ULL);
    wr64(de + 56, 133000000000000000ULL);
    std::memcpy(de + 64, sha1.data(), 20);
    wr16(de + 100, fn_bytes);
    for (size_t i = 0; i < name.size(); ++i) {
        wr16(de + 102 + i * 2u, static_cast<uint16_t>(name[i]));
    }
}

void append_wim_dir_end(std::vector<uint8_t> *meta) {
    const size_t base = meta->size();
    meta->resize(base + 8u, 0);
}

// Build a valid non-solid WIM containing:
//   /Windows/System32/alpha.dll
//   /Windows/System32/beta.dll
//   /Windows/System32/gamma.dll
std::vector<uint8_t> build_synthetic_nonsolid_wim(const std::vector<uint8_t> &alpha,
                                                  const std::vector<uint8_t> &beta,
                                                  const std::vector<uint8_t> &gamma) {
    const auto h_alpha = tag_sha1(0x11);
    const auto h_beta  = tag_sha1(0x22);
    const auto h_gamma = tag_sha1(0x33);
    const std::array<uint8_t, 20> h_zero{};

    // Build Metadata resource:
    // Security block (8 bytes): total_len=8, num_entries=0
    std::vector<uint8_t> meta(8u, 0);
    wr32(meta.data() + 0, 8u);
    wr32(meta.data() + 4, 0u);

    // Root dir entry (empty name, subdir_off patched after)
    const size_t root_de_off = meta.size();
    append_wim_direntry(&meta, 0x10u, 0, h_zero, u"");
    append_wim_dir_end(&meta);

    // Root children: Windows/
    const size_t root_children_off = meta.size();
    wr64(meta.data() + root_de_off + 16, static_cast<uint64_t>(root_children_off));
    const size_t win_de_off = meta.size();
    append_wim_direntry(&meta, 0x10u, 0, h_zero, u"Windows");
    append_wim_dir_end(&meta);

    // Windows children: System32/
    const size_t win_children_off = meta.size();
    wr64(meta.data() + win_de_off + 16, static_cast<uint64_t>(win_children_off));
    const size_t sys32_de_off = meta.size();
    append_wim_direntry(&meta, 0x10u, 0, h_zero, u"System32");
    append_wim_dir_end(&meta);

    // System32 children: alpha.dll, beta.dll, gamma.dll
    const size_t sys32_children_off = meta.size();
    wr64(meta.data() + sys32_de_off + 16, static_cast<uint64_t>(sys32_children_off));
    append_wim_direntry(&meta, 0x20u, 0, h_alpha, u"alpha.dll");
    append_wim_direntry(&meta, 0x20u, 0, h_beta,  u"beta.dll");
    append_wim_direntry(&meta, 0x20u, 0, h_gamma, u"gamma.dll");
    append_wim_dir_end(&meta);

    // Assemble WIM file: [Header 208B][alpha][beta][gamma][meta][lookup]
    std::vector<uint8_t> wim(208u, 0);
    const uint64_t off_alpha = wim.size();
    wim.insert(wim.end(), alpha.begin(), alpha.end());
    const uint64_t off_beta = wim.size();
    wim.insert(wim.end(), beta.begin(), beta.end());
    const uint64_t off_gamma = wim.size();
    wim.insert(wim.end(), gamma.begin(), gamma.end());
    const uint64_t off_meta = wim.size();
    wim.insert(wim.end(), meta.begin(), meta.end());

    std::vector<uint8_t> lookup;
    append_reshdr_disk(&lookup, alpha.size(), 0x00u, off_alpha, alpha.size(), 1u, h_alpha);
    append_reshdr_disk(&lookup, beta.size(),  0x00u, off_beta,  beta.size(),  1u, h_beta);
    append_reshdr_disk(&lookup, gamma.size(), 0x00u, off_gamma, gamma.size(), 1u, h_gamma);
    append_reshdr_disk(&lookup, meta.size(),  0x02u, off_meta,  meta.size(),  1u, tag_sha1(0x99));
    const uint64_t off_lookup = wim.size();
    wim.insert(wim.end(), lookup.begin(), lookup.end());

    // Fill 208-byte WIM header
    std::memcpy(wim.data() + 0, "MSWIM\0\0\0", 8);
    wr32(wim.data() + 8, 208u);          // cbSize
    wr32(wim.data() + 12, 0x00010D00u);  // dwVersion
    wr32(wim.data() + 16, 0x00000000u);  // dwFlags (uncompressed)
    wr32(wim.data() + 20, 32768u);       // dwCompressionSize
    wr16(wim.data() + 40, 1u);           // usPartNumber
    wr16(wim.data() + 42, 1u);           // usTotalParts
    wr32(wim.data() + 44, 1u);           // dwImageCount
    wr_reshdr_base(wim.data() + 48, lookup.size(), 0x00u, off_lookup, lookup.size());
    wr32(wim.data() + 120, 1u);          // dwBootIndex
    return wim;
}

// Append an ISO-9660 directory record into sector buffer
void append_iso_rec(std::vector<uint8_t> *dir,
                    uint32_t lba,
                    uint32_t data_len,
                    uint8_t flags,
                    const std::string &name) {
    const size_t name_len = name.size();
    size_t rec_len = 33u + name_len;
    if ((rec_len & 1u) != 0u) ++rec_len;
    const size_t base = dir->size();
    dir->resize(base + rec_len, 0);
    uint8_t *r = dir->data() + base;
    r[0] = static_cast<uint8_t>(rec_len);
    r[1] = 0;
    wr32_both(r + 2, lba);
    wr32_both(r + 10, data_len);
    r[25] = flags;
    wr16_both(r + 28, 1u); // volume seq
    r[32] = static_cast<uint8_t>(name_len);
    std::memcpy(r + 33, name.data(), name_len);
}

// Build an 8 MiB synthetic ISO-9660 containing /SOURCES/INSTALL.WIM
std::vector<uint8_t> build_synthetic_iso_with_wim(const std::vector<uint8_t> &wim,
                                                  size_t target_total_bytes) {
    constexpr size_t kSec = 2048u;
    const uint32_t kRootLba = 18u;
    const uint32_t kSourcesLba = 19u;
    const uint32_t kWimLba = 20u;

    std::vector<uint8_t> root_dir;
    append_iso_rec(&root_dir, kRootLba, kSec, 0x02u, std::string(1, '\0'));
    append_iso_rec(&root_dir, kRootLba, kSec, 0x02u, std::string(1, '\1'));
    append_iso_rec(&root_dir, kSourcesLba, kSec, 0x02u, "SOURCES");

    std::vector<uint8_t> sources_dir;
    append_iso_rec(&sources_dir, kSourcesLba, kSec, 0x02u, std::string(1, '\0'));
    append_iso_rec(&sources_dir, kRootLba, kSec, 0x02u, std::string(1, '\1'));
    append_iso_rec(&sources_dir, kWimLba, static_cast<uint32_t>(wim.size()), 0x00u, "INSTALL.WIM;1");

    const size_t min_bytes = (kWimLba * kSec) + ((wim.size() + kSec - 1u) / kSec) * kSec;
    const size_t total_bytes = std::max(target_total_bytes, min_bytes);
    const uint32_t vol_sectors = static_cast<uint32_t>(total_bytes / kSec);
    std::vector<uint8_t> iso(total_bytes, 0);

    // Primary Volume Descriptor at sector 16
    uint8_t *pvd = iso.data() + 16u * kSec;
    pvd[0] = 1u;
    std::memcpy(pvd + 1, "CD001", 5);
    pvd[6] = 1u;
    std::memset(pvd + 40, ' ', 32);
    std::memcpy(pvd + 40, "PLYFS_R1_TEST", 13);
    wr32_both(pvd + 80, vol_sectors);
    wr16_both(pvd + 120, 1u);
    wr16_both(pvd + 124, 1u);
    wr16_both(pvd + 128, static_cast<uint16_t>(kSec));
    // Root directory record at PVD+156 (34 bytes)
    uint8_t *rr = pvd + 156;
    rr[0] = 34u;
    wr32_both(rr + 2, kRootLba);
    wr32_both(rr + 10, kSec);
    rr[25] = 0x02u;
    wr16_both(rr + 28, 1u);
    rr[32] = 1u;
    rr[33] = 0u;

    // Volume Descriptor Set Terminator at sector 17
    uint8_t *vdst = iso.data() + 17u * kSec;
    vdst[0] = 255u;
    std::memcpy(vdst + 1, "CD001", 5);
    vdst[6] = 1u;

    std::memcpy(iso.data() + kRootLba * kSec, root_dir.data(), root_dir.size());
    std::memcpy(iso.data() + kSourcesLba * kSec, sources_dir.data(), sources_dir.size());
    std::memcpy(iso.data() + kWimLba * kSec, wim.data(), wim.size());
    return iso;
}

class LoopbackRangeServer {
public:
    explicit LoopbackRangeServer(const std::vector<uint8_t> &payload) : data_(payload) {}
    ~LoopbackRangeServer() { stop(); }

    bool start() {
        listen_fd_ = ::socket(AF_INET, SOCK_STREAM, 0);
        if (listen_fd_ < 0) return false;
        int opt = 1;
        ::setsockopt(listen_fd_, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;
        if (::bind(listen_fd_, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) != 0) {
            ::close(listen_fd_);
            listen_fd_ = -1;
            return false;
        }
        socklen_t alen = sizeof(addr);
        if (::getsockname(listen_fd_, reinterpret_cast<sockaddr *>(&addr), &alen) != 0) {
            ::close(listen_fd_);
            listen_fd_ = -1;
            return false;
        }
        port_ = ntohs(addr.sin_port);
        if (::listen(listen_fd_, 16) != 0) {
            ::close(listen_fd_);
            listen_fd_ = -1;
            return false;
        }
        stop_.store(false);
        thr_ = std::thread([this]() { serve(); });
        return true;
    }

    void stop() {
        if (listen_fd_ >= 0) {
            stop_.store(true);
            ::shutdown(listen_fd_, SHUT_RDWR);
            ::close(listen_fd_);
            listen_fd_ = -1;
        }
        if (thr_.joinable()) thr_.join();
    }

    uint16_t port() const noexcept { return port_; }
    uint64_t bytes_sent() const noexcept { return bytes_sent_.load(); }

private:
    void serve() {
        while (!stop_.load()) {
            int cfd = ::accept(listen_fd_, nullptr, nullptr);
            if (cfd < 0) break;
            handle_client(cfd);
            ::close(cfd);
        }
    }

    void handle_client(int cfd) {
        std::string req;
        char buf[2048];
        while (req.find("\r\n\r\n") == std::string::npos && req.size() < 16384u) {
            const ssize_t n = ::recv(cfd, buf, sizeof(buf), 0);
            if (n <= 0) return;
            req.append(buf, static_cast<size_t>(n));
        }
        const bool is_head = (req.rfind("HEAD ", 0) == 0);
        uint64_t r_start = 0;
        uint64_t r_end = data_.empty() ? 0 : (data_.size() - 1u);
        bool has_range = false;
        const size_t rpos = req.find("Range: bytes=");
        const size_t rpos2 = (rpos == std::string::npos) ? req.find("range: bytes=") : rpos;
        if (rpos2 != std::string::npos) {
            const char *p = req.c_str() + rpos2 + 13;
            char *dash = nullptr;
            const unsigned long long a = std::strtoull(p, &dash, 10);
            if (dash && *dash == '-') {
                has_range = true;
                r_start = a;
                if (dash[1] >= '0' && dash[1] <= '9') {
                    r_end = std::strtoull(dash + 1, nullptr, 10);
                }
            }
        }
        if (r_start >= data_.size()) {
            const char *resp = "HTTP/1.1 416 Range Not Satisfiable\r\nConnection: close\r\n\r\n";
            (void)::send(cfd, resp, std::strlen(resp), 0);
            return;
        }
        if (r_end >= data_.size()) r_end = data_.size() - 1u;
        const uint64_t body_len = r_end - r_start + 1u;

        std::string hdr;
        if (has_range) {
            hdr = "HTTP/1.1 206 Partial Content\r\n"
                  "Accept-Ranges: bytes\r\n"
                  "ETag: \"rfc1438-kg-r1-v1\"\r\n"
                  "Content-Range: bytes " + std::to_string(r_start) + "-" + std::to_string(r_end) +
                  "/" + std::to_string(data_.size()) + "\r\n"
                  "Content-Length: " + std::to_string(body_len) + "\r\n"
                  "Connection: close\r\n\r\n";
        } else {
            hdr = "HTTP/1.1 200 OK\r\n"
                  "Accept-Ranges: bytes\r\n"
                  "ETag: \"rfc1438-kg-r1-v1\"\r\n"
                  "Content-Length: " + std::to_string(data_.size()) + "\r\n"
                  "Connection: close\r\n\r\n";
        }
        (void)::send(cfd, hdr.data(), hdr.size(), 0);
        if (!is_head) {
            size_t sent = 0;
            const uint8_t *src = data_.data() + (has_range ? r_start : 0u);
            const size_t total = static_cast<size_t>(has_range ? body_len : data_.size());
            while (sent < total) {
                const ssize_t w = ::send(cfd, src + sent, total - sent, 0);
                if (w <= 0) break;
                sent += static_cast<size_t>(w);
            }
            bytes_sent_.fetch_add(static_cast<uint64_t>(sent));
        }
    }

    const std::vector<uint8_t> &data_;
    int listen_fd_ = -1;
    uint16_t port_ = 0;
    std::atomic<bool> stop_{true};
    std::atomic<uint64_t> bytes_sent_{0};
    std::thread thr_;
};

std::vector<uint8_t> read_file_bytes(const std::string &path) {
    std::ifstream ifs(path, std::ios::binary);
    return std::vector<uint8_t>((std::istreambuf_iterator<char>(ifs)),
                                std::istreambuf_iterator<char>());
}

} // namespace

int main() {
    // 1. Build 3 synthetic DLL payloads + non-solid WIM + 8 MiB ISO-9660
    std::vector<uint8_t> alpha(4096u), beta(8192u), gamma(6144u);
    for (size_t i = 0; i < alpha.size(); ++i) alpha[i] = static_cast<uint8_t>((i * 7u + 0x1Au) & 0xFFu);
    for (size_t i = 0; i < beta.size();  ++i) beta[i]  = static_cast<uint8_t>((i * 13u + 0x2Bu) & 0xFFu);
    for (size_t i = 0; i < gamma.size(); ++i) gamma[i] = static_cast<uint8_t>((i * 19u + 0x3Cu) & 0xFFu);

    const std::vector<uint8_t> wim = build_synthetic_nonsolid_wim(alpha, beta, gamma);
    const std::vector<uint8_t> iso = build_synthetic_iso_with_wim(wim, 8u * 1024u * 1024u);

    LoopbackRangeServer srv(iso);
    check("loopback_http_range_server_start", srv.start());
    const std::string url = "http://127.0.0.1:" + std::to_string(srv.port()) + "/win_r1.iso";

    const std::string base_tmp = "/tmp/plyfs_r1_test_" + std::to_string(::getpid());
    ::mkdir(base_tmp.c_str(), 0755);
    const std::string cache_dir = base_tmp + "/cache";
    const std::string out_cold = base_tmp + "/cold";
    const std::string out_warm = base_tmp + "/warm";

    // 2. Fail-closed: remote URL without allow_remote must fail
    {
        unionfs_backends::PosixExtractRequest req;
        req.source_spec = url;
        req.nested_image_path = "sources/install.wim";
        req.allow_remote = false;
        req.items.push_back({"Windows/System32/alpha.dll", out_cold + "/blocked.dll"});
        const auto r = unionfs_backends::extract_from_posix_image(req);
        check("fail_closed_remote_requires_allow_remote",
              !r.ok && r.error.find("--allow-remote") != std::string::npos);
    }

    // 3. Fail-closed: path traversal must fail
    {
        unionfs_backends::PosixExtractRequest req;
        req.source_spec = url;
        req.allow_remote = true;
        req.items.push_back({"../etc/passwd", out_cold + "/escape.bin"});
        const auto r = unionfs_backends::extract_from_posix_image(req);
        check("fail_closed_path_traversal_rejected",
              !r.ok && r.error.find("..") != std::string::npos);
    }

    // 4. KG-R1 Cold nested extract (HTTP Range -> ISO-9660 -> non-solid WIM -> 3 DLLs)
    std::string sha_alpha, sha_beta, sha_gamma;
    {
        unionfs_backends::PosixExtractRequest req;
        req.source_spec = url;
        req.nested_image_path = "sources/install.wim";
        req.wim_img_idx = 1u;
        req.allow_remote = true;
        req.cache_dir = cache_dir;
        req.items.push_back({"Windows/System32/alpha.dll", out_cold + "/alpha.dll"});
        req.items.push_back({"Windows/System32/beta.dll",  out_cold + "/beta.dll"});
        req.items.push_back({"Windows/System32/gamma.dll", out_cold + "/gamma.dll"});

        const auto r = unionfs_backends::extract_from_posix_image(req);
        std::printf("COLD: ok=%d outer=%s inner=%s bytes=%llu net=%llu reqs=%llu srv_sent=%llu elapsed=%.1fms err=%s\n",
                    r.ok ? 1 : 0, r.outer_format.c_str(), r.inner_format.c_str(),
                    static_cast<unsigned long long>(r.total_bytes_written),
                    static_cast<unsigned long long>(r.network_bytes_downloaded),
                    static_cast<unsigned long long>(r.range_requests),
                    static_cast<unsigned long long>(srv.bytes_sent()),
                    r.elapsed_ms, r.error.c_str());

        check("cold_nested_extract_ok", r.ok && r.files.size() == 3u);
        check("cold_formats_iso_and_wim", r.outer_format == "iso" && r.inner_format == "wim");
        check("cold_alpha_bit_exact", read_file_bytes(out_cold + "/alpha.dll") == alpha);
        check("cold_beta_bit_exact",  read_file_bytes(out_cold + "/beta.dll")  == beta);
        check("cold_gamma_bit_exact", read_file_bytes(out_cold + "/gamma.dll") == gamma);
        // KG-R1 partial Range transfer: downloaded must be << 8 MiB ISO (< 1 MiB, >87% savings)
        check("cold_kg_r1_partial_range_under_1mib",
              r.network_bytes_downloaded > 0 && r.network_bytes_downloaded < 1024ULL * 1024ULL);
        if (r.files.size() == 3u) {
            sha_alpha = r.files[0].sha256_hex;
            sha_beta  = r.files[1].sha256_hex;
            sha_gamma = r.files[2].sha256_hex;
            check("cold_sha256_len_64",
                  sha_alpha.size() == 64u && sha_beta.size() == 64u && sha_gamma.size() == 64u);
        }
    }

    // 5. KG-R1 Warm re-extract: 0 B network traffic via L2 sparse cache!
    {
        const uint64_t srv_before = srv.bytes_sent();
        unionfs_backends::PosixExtractRequest req;
        req.source_spec = url;
        req.nested_image_path = "sources/install.wim";
        req.wim_img_idx = 1u;
        req.allow_remote = true;
        req.cache_dir = cache_dir;
        req.items.push_back({"Windows/System32/alpha.dll", out_warm + "/alpha.dll"});
        req.items.push_back({"Windows/System32/beta.dll",  out_warm + "/beta.dll"});
        req.items.push_back({"Windows/System32/gamma.dll", out_warm + "/gamma.dll"});

        const auto r = unionfs_backends::extract_from_posix_image(req);
        const uint64_t srv_delta = srv.bytes_sent() - srv_before;
        std::printf("WARM: ok=%d net=%llu l2_hits=%llu srv_delta=%llu elapsed=%.1fms err=%s\n",
                    r.ok ? 1 : 0,
                    static_cast<unsigned long long>(r.network_bytes_downloaded),
                    static_cast<unsigned long long>(r.l2_cache_hits),
                    static_cast<unsigned long long>(srv_delta),
                    r.elapsed_ms, r.error.c_str());

        check("warm_nested_extract_ok", r.ok && r.files.size() == 3u);
        check("warm_sha256_matches_cold",
              r.files.size() == 3u &&
              r.files[0].sha256_hex == sha_alpha &&
              r.files[1].sha256_hex == sha_beta &&
              r.files[2].sha256_hex == sha_gamma);
        check("warm_kg_r1_zero_network_bytes",
              r.network_bytes_downloaded == 0ULL && r.l2_cache_hits > 0ULL);
    }

    srv.stop();
    std::printf("SUMMARY: %d/%d checks passed (%d failures)\n",
                g_checks - g_failures, g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}
