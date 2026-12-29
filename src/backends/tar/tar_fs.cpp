#include "tar_fs.h"

#include <zlib.h>
#ifndef _WIN32
#include <dlfcn.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <limits>
#include <sstream>

namespace tar_backend {
namespace {

constexpr size_t kTarBlockSize = 512u;
constexpr uint64_t kMemSpillThreshold = 32ULL * 1024ULL * 1024ULL; // 32 MiB -> spill to unlinked tmpfile
constexpr uint64_t kMaxDecompressedBytes = 2ULL * 1024ULL * 1024ULL * 1024ULL; // 2 GiB safety cap

// --- Minimal runtime dlopen wrappers for zstd / lzma / bz2 ---

struct ZstdInBuffer {
    const void *src;
    size_t size;
    size_t pos;
};
struct ZstdOutBuffer {
    void *dst;
    size_t size;
    size_t pos;
};

struct ZstdApi {
    void *handle = nullptr;
    void *(*createDStream)() = nullptr;
    size_t (*freeDStream)(void *) = nullptr;
    size_t (*initDStream)(void *) = nullptr;
    size_t (*decompressStream)(void *, ZstdOutBuffer *, ZstdInBuffer *) = nullptr;
    unsigned (*isError)(size_t) = nullptr;
    bool loaded = false;

    static const ZstdApi &get() {
        static ZstdApi api = []() {
            ZstdApi a;
#ifndef _WIN32
            const char *names[] = {"libzstd.so.1", "libzstd.so", "libzstd.dylib"};
            for (const char *n : names) {
                a.handle = ::dlopen(n, RTLD_LAZY | RTLD_LOCAL);
                if (a.handle) break;
            }
            if (a.handle) {
                a.createDStream = reinterpret_cast<void *(*)()>(::dlsym(a.handle, "ZSTD_createDStream"));
                a.freeDStream = reinterpret_cast<size_t (*)(void *)>(::dlsym(a.handle, "ZSTD_freeDStream"));
                a.initDStream = reinterpret_cast<size_t (*)(void *)>(::dlsym(a.handle, "ZSTD_initDStream"));
                a.decompressStream = reinterpret_cast<size_t (*)(void *, ZstdOutBuffer *, ZstdInBuffer *)>(
                    ::dlsym(a.handle, "ZSTD_decompressStream"));
                a.isError = reinterpret_cast<unsigned (*)(size_t)>(::dlsym(a.handle, "ZSTD_isError"));
                a.loaded = a.createDStream && a.freeDStream && a.initDStream && a.decompressStream && a.isError;
            }
#endif
            return a;
        }();
        return api;
    }
};

struct LzmaStreamAbi {
    const uint8_t *next_in = nullptr;
    size_t avail_in = 0;
    uint64_t total_in = 0;
    uint8_t *next_out = nullptr;
    size_t avail_out = 0;
    uint64_t total_out = 0;
    const void *allocator = nullptr;
    void *internal = nullptr;
    void *reserved_ptr1 = nullptr;
    void *reserved_ptr2 = nullptr;
    void *reserved_ptr3 = nullptr;
    void *reserved_ptr4 = nullptr;
    uint64_t seek_pos = 0;
    uint64_t reserved_int2 = 0;
    size_t reserved_int3 = 0;
    size_t reserved_int4 = 0;
    uint32_t reserved_enum1 = 0;
    uint32_t reserved_enum2 = 0;
};

struct LzmaApi {
    void *handle = nullptr;
    uint32_t (*stream_decoder)(LzmaStreamAbi *, uint64_t, uint32_t) = nullptr;
    uint32_t (*code)(LzmaStreamAbi *, uint32_t) = nullptr;
    void (*end)(LzmaStreamAbi *) = nullptr;
    bool loaded = false;

    static const LzmaApi &get() {
        static LzmaApi api = []() {
            LzmaApi a;
#ifndef _WIN32
            const char *names[] = {"liblzma.so.5", "liblzma.so", "liblzma.dylib"};
            for (const char *n : names) {
                a.handle = ::dlopen(n, RTLD_LAZY | RTLD_LOCAL);
                if (a.handle) break;
            }
            if (a.handle) {
                a.stream_decoder = reinterpret_cast<uint32_t (*)(LzmaStreamAbi *, uint64_t, uint32_t)>(
                    ::dlsym(a.handle, "lzma_stream_decoder"));
                a.code = reinterpret_cast<uint32_t (*)(LzmaStreamAbi *, uint32_t)>(
                    ::dlsym(a.handle, "lzma_code"));
                a.end = reinterpret_cast<void (*)(LzmaStreamAbi *)>(::dlsym(a.handle, "lzma_end"));
                a.loaded = a.stream_decoder && a.code && a.end;
            }
#endif
            return a;
        }();
        return api;
    }
};

struct BzStreamAbi {
    char *next_in = nullptr;
    unsigned int avail_in = 0;
    unsigned int total_in_lo32 = 0;
    unsigned int total_in_hi32 = 0;
    char *next_out = nullptr;
    unsigned int avail_out = 0;
    unsigned int total_out_lo32 = 0;
    unsigned int total_out_hi32 = 0;
    void *state = nullptr;
    void *(*bzalloc)(void *, int, int) = nullptr;
    void (*bzfree)(void *, void *) = nullptr;
    void *opaque = nullptr;
};

struct Bz2Api {
    void *handle = nullptr;
    int (*decompressInit)(BzStreamAbi *, int, int) = nullptr;
    int (*decompress)(BzStreamAbi *) = nullptr;
    int (*decompressEnd)(BzStreamAbi *) = nullptr;
    bool loaded = false;

    static const Bz2Api &get() {
        static Bz2Api api = []() {
            Bz2Api a;
#ifndef _WIN32
            const char *names[] = {"libbz2.so.1", "libbz2.so.1.0", "libbz2.so", "libbz2.dylib"};
            for (const char *n : names) {
                a.handle = ::dlopen(n, RTLD_LAZY | RTLD_LOCAL);
                if (a.handle) break;
            }
            if (a.handle) {
                a.decompressInit = reinterpret_cast<int (*)(BzStreamAbi *, int, int)>(
                    ::dlsym(a.handle, "BZ2_bzDecompressInit"));
                a.decompress = reinterpret_cast<int (*)(BzStreamAbi *)>(
                    ::dlsym(a.handle, "BZ2_bzDecompress"));
                a.decompressEnd = reinterpret_cast<int (*)(BzStreamAbi *)>(
                    ::dlsym(a.handle, "BZ2_bzDecompressEnd"));
                a.loaded = a.decompressInit && a.decompress && a.decompressEnd;
            }
#endif
            return a;
        }();
        return api;
    }
};

// --- TAR header helpers ---

bool is_zero_block(const uint8_t *blk) noexcept {
    for (size_t i = 0; i < kTarBlockSize; ++i) {
        if (blk[i] != 0) return false;
    }
    return true;
}

uint64_t parse_tar_number(const uint8_t *p, size_t len) noexcept {
    if (len == 0) return 0;
    // GNU base-256 encoding (MSB set)
    if ((p[0] & 0x80u) != 0) {
        uint64_t v = static_cast<uint64_t>(p[0] & 0x7Fu);
        for (size_t i = 1; i < len; ++i) {
            v = (v << 8) | static_cast<uint64_t>(p[i]);
        }
        return v;
    }
    // Standard ASCII octal
    size_t i = 0;
    while (i < len && (p[i] == ' ' || p[i] == '\0')) ++i;
    uint64_t v = 0;
    while (i < len && p[i] >= '0' && p[i] <= '7') {
        v = (v << 3) | static_cast<uint64_t>(p[i] - '0');
        ++i;
    }
    return v;
}

bool verify_tar_header(const uint8_t *blk) noexcept {
    if (is_zero_block(blk)) return false;
    // Check checksum field has at least one octal digit
    bool has_digit = false;
    for (size_t i = 148; i < 156; ++i) {
        if (blk[i] >= '0' && blk[i] <= '7') {
            has_digit = true;
            break;
        }
    }
    if (!has_digit) return false;

    const uint64_t stored = parse_tar_number(blk + 148, 8);
    uint64_t unsigned_sum = 0;
    int64_t signed_sum = 0;
    for (size_t i = 0; i < kTarBlockSize; ++i) {
        const uint8_t b = (i >= 148 && i < 156) ? static_cast<uint8_t>(' ') : blk[i];
        unsigned_sum += b;
        signed_sum += static_cast<int8_t>(b);
    }
    if (stored != unsigned_sum && static_cast<int64_t>(stored) != signed_sum) {
        return false;
    }
    // Accept standard ustar/GNU magic or plausible old-V7 tar entry
    if (std::memcmp(blk + 257, "ustar", 5) == 0) {
        return true;
    }
    // Old V7 tar: name[0] printable and typeflag valid
    const uint8_t tf = blk[156];
    const bool ok_tf = (tf == 0 || tf == '0' || tf == '1' || tf == '2' || tf == '5' ||
                        tf == 'L' || tf == 'K' || tf == 'x' || tf == 'g');
    return ok_tf && blk[0] >= 0x20 && blk[0] < 0x7F;
}

std::string read_cstr(const uint8_t *p, size_t max_len) {
    size_t n = 0;
    while (n < max_len && p[n] != '\0') ++n;
    return std::string(reinterpret_cast<const char *>(p), n);
}

std::string normalize_tar_path(const std::string &raw) {
    std::vector<std::string> parts;
    size_t i = 0;
    const size_t n = raw.size();
    while (i < n) {
        while (i < n && (raw[i] == '/' || raw[i] == '\\')) ++i;
        size_t j = i;
        while (j < n && raw[j] != '/' && raw[j] != '\\') ++j;
        if (j > i) {
            std::string seg = raw.substr(i, j - i);
            if (seg == ".") {
                // skip
            } else if (seg == "..") {
                if (!parts.empty()) parts.pop_back();
            } else {
                parts.push_back(std::move(seg));
            }
        }
        i = j;
    }
    std::string out;
    for (size_t k = 0; k < parts.size(); ++k) {
        if (k > 0) out.push_back('/');
        out.append(parts[k]);
    }
    return out;
}

const char *detect_compression_magic(const uint8_t *head, size_t n) noexcept {
    if (n >= 2 && head[0] == 0x1Fu && head[1] == 0x8Bu) return "gzip";
    if (n >= 4 && head[0] == 0x28u && head[1] == 0xB5u && head[2] == 0x2Fu && head[3] == 0xFDu) return "zstd";
    if (n >= 6 && head[0] == 0xFDu && head[1] == 0x37u && head[2] == 0x7Au &&
        head[3] == 0x58u && head[4] == 0x5Au && head[5] == 0x00u) return "xz";
    if (n >= 3 && head[0] == 'B' && head[1] == 'Z' && head[2] == 'h') return "bzip2";
    return "none";
}

bool peek_decompressed_512(unionfs_backends::BlockImagePort &port,
                           const char *kind,
                           uint8_t out512[kTarBlockSize]) noexcept {
    const uint64_t max_peek = (std::strcmp(kind, "bzip2") == 0) ? 1048576u : 262144u;
    const size_t in_len = static_cast<size_t>(std::min<uint64_t>(port.size(), max_peek));
    if (in_len == 0) return false;
    std::vector<uint8_t> in_buf(in_len);
    if (!port.pread(in_buf.data(), in_len, 0)) return false;

    if (std::strcmp(kind, "gzip") == 0) {
        z_stream zs{};
        if (::inflateInit2(&zs, 16 + MAX_WBITS) != Z_OK) return false;
        zs.next_in = in_buf.data();
        zs.avail_in = static_cast<uInt>(in_buf.size());
        zs.next_out = out512;
        zs.avail_out = kTarBlockSize;
        const int rc = ::inflate(&zs, Z_SYNC_FLUSH);
        const size_t got = kTarBlockSize - zs.avail_out;
        ::inflateEnd(&zs);
        return (rc == Z_OK || rc == Z_STREAM_END) && got == kTarBlockSize;
    }
    if (std::strcmp(kind, "zstd") == 0) {
        const auto &api = ZstdApi::get();
        if (!api.loaded) return false;
        void *dstream = api.createDStream();
        if (!dstream) return false;
        api.initDStream(dstream);
        ZstdInBuffer zin{in_buf.data(), in_buf.size(), 0};
        ZstdOutBuffer zout{out512, kTarBlockSize, 0};
        while (zout.pos < kTarBlockSize && zin.pos < zin.size) {
            const size_t rc = api.decompressStream(dstream, &zout, &zin);
            if (api.isError(rc)) {
                api.freeDStream(dstream);
                return false;
            }
            if (rc == 0) break;
        }
        api.freeDStream(dstream);
        return zout.pos == kTarBlockSize;
    }
    if (std::strcmp(kind, "xz") == 0) {
        const auto &api = LzmaApi::get();
        if (!api.loaded) return false;
        LzmaStreamAbi st{};
        if (api.stream_decoder(&st, UINT64_MAX, 0x08u) != 0) return false;
        st.next_in = in_buf.data();
        st.avail_in = in_buf.size();
        st.next_out = out512;
        st.avail_out = kTarBlockSize;
        const uint32_t rc = api.code(&st, 0u);
        const size_t got = kTarBlockSize - st.avail_out;
        api.end(&st);
        return (rc == 0u || rc == 1u) && got == kTarBlockSize;
    }
    if (std::strcmp(kind, "bzip2") == 0) {
        const auto &api = Bz2Api::get();
        if (!api.loaded) return false;
        BzStreamAbi st{};
        if (api.decompressInit(&st, 0, 0) != 0) return false;
        st.next_in = reinterpret_cast<char *>(in_buf.data());
        st.avail_in = static_cast<unsigned int>(in_buf.size());
        st.next_out = reinterpret_cast<char *>(out512);
        st.avail_out = static_cast<unsigned int>(kTarBlockSize);
        const int rc = api.decompress(&st);
        const size_t got = kTarBlockSize - st.avail_out;
        api.decompressEnd(&st);
        return (rc == 0 || rc == 4) && got == kTarBlockSize;
    }
    return false;
}

void parse_pax_records(const std::string &data,
                       std::string *path_out,
                       std::string *linkpath_out,
                       uint64_t *size_out,
                       bool *has_size_out,
                       int64_t *mtime_ns_out,
                       bool *has_mtime_out) {
    size_t pos = 0;
    const size_t n = data.size();
    while (pos < n) {
        const size_t sp = data.find(' ', pos);
        if (sp == std::string::npos) break;
        const size_t rec_len = static_cast<size_t>(std::strtoull(data.substr(pos, sp - pos).c_str(), nullptr, 10));
        if (rec_len == 0 || pos + rec_len > n) break;
        const std::string rec = data.substr(sp + 1, pos + rec_len - (sp + 1));
        pos += rec_len;
        const size_t eq = rec.find('=');
        if (eq == std::string::npos) continue;
        const std::string key = rec.substr(0, eq);
        std::string val = rec.substr(eq + 1);
        if (!val.empty() && val.back() == '\n') val.pop_back();
        if (key == "path" && path_out) {
            *path_out = std::move(val);
        } else if (key == "linkpath" && linkpath_out) {
            *linkpath_out = std::move(val);
        } else if (key == "size" && size_out && has_size_out) {
            *size_out = std::strtoull(val.c_str(), nullptr, 10);
            *has_size_out = true;
        } else if (key == "mtime" && mtime_ns_out && has_mtime_out) {
            const double sec = std::strtod(val.c_str(), nullptr);
            *mtime_ns_out = static_cast<int64_t>(sec * 1000000000.0);
            *has_mtime_out = true;
        }
    }
}

} // namespace

TarFs::TarFs(std::unique_ptr<unionfs_backends::BlockImagePort> port)
    : port_(std::move(port)) {
    if (port_ && port_->is_open()) {
        loaded_ = load();
    }
}

TarFs::~TarFs() {
    if (spill_file_) {
        std::fclose(spill_file_);
        spill_file_ = nullptr;
    }
}

bool TarFs::probe_port(unionfs_backends::BlockImagePort &port) noexcept {
    if (!port.is_open() || port.size() < 16u) return false;
    uint8_t head[kTarBlockSize]{};
    const size_t to_read = static_cast<size_t>(std::min<uint64_t>(kTarBlockSize, port.size()));
    if (!port.pread(head, to_read, 0)) return false;

    const char *kind = detect_compression_magic(head, to_read);
    if (std::strcmp(kind, "none") == 0) {
        return to_read == kTarBlockSize && verify_tar_header(head);
    }
    uint8_t first512[kTarBlockSize]{};
    if (!peek_decompressed_512(port, kind, first512)) return false;
    return verify_tar_header(first512);
}

bool TarFs::decompress_stream(const char *kind) {
    compression_ = kind;
    use_mem_buf_ = true;
    mem_buf_.clear();
    spill_file_ = nullptr;
    spill_size_ = 0;

    auto emit = [&](const uint8_t *data, size_t len) -> bool {
        if (len == 0) return true;
        const uint64_t cur = spill_file_ ? spill_size_ : static_cast<uint64_t>(mem_buf_.size());
        if (cur + len > kMaxDecompressedBytes) {
            last_error_ = "decompressed tar exceeds 2 GiB safety cap";
            return false;
        }
        if (!spill_file_ && cur + len <= kMemSpillThreshold) {
            mem_buf_.insert(mem_buf_.end(), data, data + len);
            return true;
        }
        if (!spill_file_) {
            spill_file_ = std::tmpfile();
            if (!spill_file_) {
                last_error_ = "failed to create temp spill file for compressed tar";
                return false;
            }
            if (!mem_buf_.empty()) {
                if (std::fwrite(mem_buf_.data(), 1, mem_buf_.size(), spill_file_) != mem_buf_.size()) {
                    last_error_ = "failed to write spill file";
                    return false;
                }
                spill_size_ = mem_buf_.size();
                std::vector<uint8_t>().swap(mem_buf_);
            }
            use_mem_buf_ = false;
        }
        if (std::fwrite(data, 1, len, spill_file_) != len) {
            last_error_ = "failed to append spill file";
            return false;
        }
        spill_size_ += len;
        return true;
    };

    const uint64_t total = port_->size();
    constexpr size_t kChunk = 65536u;
    std::vector<uint8_t> in_buf(kChunk);
    std::vector<uint8_t> out_buf(kChunk * 2u);
    uint64_t offset = 0;

    if (std::strcmp(kind, "gzip") == 0) {
        z_stream zs{};
        if (::inflateInit2(&zs, 16 + MAX_WBITS) != Z_OK) {
            last_error_ = "zlib inflateInit2 failed";
            return false;
        }
        bool ok = true;
        while (offset < total && ok) {
            const size_t n = static_cast<size_t>(std::min<uint64_t>(kChunk, total - offset));
            if (!port_->pread(in_buf.data(), n, offset)) {
                ok = false;
                break;
            }
            offset += n;
            zs.next_in = in_buf.data();
            zs.avail_in = static_cast<uInt>(n);
            while (zs.avail_in > 0 && ok) {
                zs.next_out = out_buf.data();
                zs.avail_out = static_cast<uInt>(out_buf.size());
                const int rc = ::inflate(&zs, Z_NO_FLUSH);
                const size_t produced = out_buf.size() - zs.avail_out;
                if (produced > 0 && !emit(out_buf.data(), produced)) {
                    ok = false;
                    break;
                }
                if (rc == Z_STREAM_END) {
                    if (zs.avail_in > 0) {
                        if (::inflateReset(&zs) != Z_OK) {
                            ok = false;
                            break;
                        }
                    } else {
                        break;
                    }
                } else if (rc != Z_OK && rc != Z_BUF_ERROR) {
                    last_error_ = "gzip decompression error";
                    ok = false;
                    break;
                }
            }
        }
        ::inflateEnd(&zs);
        return ok;
    }

    if (std::strcmp(kind, "zstd") == 0) {
        const auto &api = ZstdApi::get();
        if (!api.loaded) {
            last_error_ = "libzstd.so.1 not available for .tar.zst";
            return false;
        }
        void *dstream = api.createDStream();
        if (!dstream) return false;
        api.initDStream(dstream);
        bool ok = true;
        while (offset < total && ok) {
            const size_t n = static_cast<size_t>(std::min<uint64_t>(kChunk, total - offset));
            if (!port_->pread(in_buf.data(), n, offset)) {
                ok = false;
                break;
            }
            offset += n;
            ZstdInBuffer zin{in_buf.data(), n, 0};
            while (zin.pos < zin.size && ok) {
                ZstdOutBuffer zout{out_buf.data(), out_buf.size(), 0};
                const size_t rc = api.decompressStream(dstream, &zout, &zin);
                if (api.isError(rc)) {
                    last_error_ = "zstd decompression error";
                    ok = false;
                    break;
                }
                if (zout.pos > 0 && !emit(out_buf.data(), zout.pos)) {
                    ok = false;
                    break;
                }
            }
        }
        api.freeDStream(dstream);
        return ok;
    }

    if (std::strcmp(kind, "xz") == 0) {
        const auto &api = LzmaApi::get();
        if (!api.loaded) {
            last_error_ = "liblzma.so.5 not available for .tar.xz";
            return false;
        }
        LzmaStreamAbi st{};
        if (api.stream_decoder(&st, UINT64_MAX, 0x08u) != 0u) {
            last_error_ = "lzma_stream_decoder init failed";
            return false;
        }
        bool ok = true;
        bool done = false;
        while (!done && ok) {
            if (st.avail_in == 0 && offset < total) {
                const size_t n = static_cast<size_t>(std::min<uint64_t>(kChunk, total - offset));
                if (!port_->pread(in_buf.data(), n, offset)) {
                    ok = false;
                    break;
                }
                offset += n;
                st.next_in = in_buf.data();
                st.avail_in = n;
            }
            const uint32_t action = (offset >= total && st.avail_in == 0) ? 3u : 0u;
            st.next_out = out_buf.data();
            st.avail_out = out_buf.size();
            const uint32_t rc = api.code(&st, action);
            const size_t produced = out_buf.size() - st.avail_out;
            if (produced > 0 && !emit(out_buf.data(), produced)) {
                ok = false;
                break;
            }
            if (rc == 1u) { // LZMA_STREAM_END
                done = true;
            } else if (rc != 0u) {
                last_error_ = "xz decompression error";
                ok = false;
                break;
            }
        }
        api.end(&st);
        return ok;
    }

    if (std::strcmp(kind, "bzip2") == 0) {
        const auto &api = Bz2Api::get();
        if (!api.loaded) {
            last_error_ = "libbz2.so.1 not available for .tar.bz2";
            return false;
        }
        BzStreamAbi st{};
        if (api.decompressInit(&st, 0, 0) != 0) {
            last_error_ = "BZ2_bzDecompressInit failed";
            return false;
        }
        bool ok = true;
        while (offset < total && ok) {
            const size_t n = static_cast<size_t>(std::min<uint64_t>(kChunk, total - offset));
            if (!port_->pread(in_buf.data(), n, offset)) {
                ok = false;
                break;
            }
            offset += n;
            st.next_in = reinterpret_cast<char *>(in_buf.data());
            st.avail_in = static_cast<unsigned int>(n);
            while (st.avail_in > 0 && ok) {
                st.next_out = reinterpret_cast<char *>(out_buf.data());
                st.avail_out = static_cast<unsigned int>(out_buf.size());
                const int rc = api.decompress(&st);
                const size_t produced = out_buf.size() - st.avail_out;
                if (produced > 0 && !emit(out_buf.data(), produced)) {
                    ok = false;
                    break;
                }
                if (rc == 4) { // BZ_STREAM_END
                    break;
                } else if (rc != 0) {
                    last_error_ = "bzip2 decompression error";
                    ok = false;
                    break;
                }
            }
        }
        api.decompressEnd(&st);
        return ok;
    }

    return false;
}

uint64_t TarFs::tar_stream_size() const noexcept {
    if (spill_file_) return spill_size_;
    if (use_mem_buf_) return static_cast<uint64_t>(mem_buf_.size());
    return port_ ? port_->size() : 0;
}

bool TarFs::read_tar_bytes(void *buf, size_t size, uint64_t offset) const {
    if (size == 0) return true;
    const uint64_t total = tar_stream_size();
    if (offset > total || size > total - offset) return false;
    if (spill_file_) {
#ifndef _WIN32
        const int fd = ::fileno(spill_file_);
        uint8_t *dst = static_cast<uint8_t *>(buf);
        size_t rem = size;
        uint64_t off = offset;
        while (rem > 0) {
            const ssize_t r = ::pread(fd, dst, rem, static_cast<off_t>(off));
            if (r <= 0) return false;
            dst += r;
            off += static_cast<uint64_t>(r);
            rem -= static_cast<size_t>(r);
        }
        return true;
#else
        if (std::fseek(spill_file_, static_cast<long>(offset), SEEK_SET) != 0) return false;
        return std::fread(buf, 1, size, spill_file_) == size;
#endif
    }
    if (use_mem_buf_) {
        std::memcpy(buf, mem_buf_.data() + offset, size);
        return true;
    }
    return port_->pread(buf, size, offset);
}

size_t TarFs::ensure_dir_path(const std::string &rel_dir, int64_t mtime_ns) {
    if (rel_dir.empty()) return 0;
    size_t cur = 0;
    size_t pos = 0;
    while (pos < rel_dir.size()) {
        size_t slash = rel_dir.find('/', pos);
        if (slash == std::string::npos) slash = rel_dir.size();
        const std::string seg = rel_dir.substr(pos, slash - pos);
        pos = slash + 1;
        if (seg.empty()) continue;
        auto it = nodes_[cur].child_index.find(seg);
        if (it != nodes_[cur].child_index.end()) {
            cur = it->second;
            continue;
        }
        const size_t idx = nodes_.size();
        Node d;
        d.ino = static_cast<uint64_t>(idx + 1);
        d.name = seg;
        d.is_dir = true;
        d.mode = S_IFDIR | 0555u;
        d.mtime_ns = mtime_ns;
        nodes_.push_back(std::move(d));
        nodes_[cur].children.push_back(idx);
        nodes_[cur].child_index.emplace(seg, idx);
        cur = idx;
    }
    return cur;
}

bool TarFs::parse_tar_index() {
    nodes_.clear();
    Node root;
    root.ino = 1;
    root.name = "";
    root.is_dir = true;
    root.mode = S_IFDIR | 0555u;
    nodes_.push_back(std::move(root));

    const uint64_t total = tar_stream_size();
    uint64_t off = 0;
    uint8_t blk[kTarBlockSize];
    bool saw_any_header = false;

    std::string next_long_name;
    std::string next_long_link;
    std::string pax_path;
    std::string pax_link;
    uint64_t pax_size = 0;
    bool has_pax_size = false;
    int64_t pax_mtime_ns = 0;
    bool has_pax_mtime = false;

    std::vector<std::pair<size_t, std::string>> pending_hardlinks;

    while (off + kTarBlockSize <= total) {
        if (!read_tar_bytes(blk, kTarBlockSize, off)) break;
        if (is_zero_block(blk)) {
            off += kTarBlockSize;
            continue;
        }
        if (!verify_tar_header(blk)) {
            if (!saw_any_header) {
                last_error_ = "invalid tar header at offset 0";
                return false;
            }
            break;
        }
        saw_any_header = true;

        const uint64_t data_off = off + kTarBlockSize;
        uint64_t entry_size = parse_tar_number(blk + 124, 12);
        const uint32_t raw_mode = static_cast<uint32_t>(parse_tar_number(blk + 100, 8));
        int64_t mtime_ns = static_cast<int64_t>(parse_tar_number(blk + 136, 12)) * 1000000000LL;
        const char typeflag = static_cast<char>(blk[156]);

        const uint64_t padded_size = ((entry_size + kTarBlockSize - 1u) / kTarBlockSize) * kTarBlockSize;
        if (data_off > total || entry_size > total - data_off) {
            break;
        }

        if (typeflag == 'L' || typeflag == 'K') {
            if (entry_size > 0 && entry_size <= 65536u) {
                std::string s(static_cast<size_t>(entry_size), '\0');
                if (read_tar_bytes(&s[0], s.size(), data_off)) {
                    while (!s.empty() && s.back() == '\0') s.pop_back();
                    if (typeflag == 'L') next_long_name = std::move(s);
                    else next_long_link = std::move(s);
                }
            }
            off = data_off + padded_size;
            continue;
        }

        if (typeflag == 'x' || typeflag == 'g') {
            if (entry_size > 0 && entry_size <= 262144u) {
                std::string s(static_cast<size_t>(entry_size), '\0');
                if (read_tar_bytes(&s[0], s.size(), data_off)) {
                    if (typeflag == 'x') {
                        parse_pax_records(s, &pax_path, &pax_link, &pax_size, &has_pax_size,
                                          &pax_mtime_ns, &has_pax_mtime);
                    }
                }
            }
            off = data_off + padded_size;
            continue;
        }

        std::string raw_name;
        if (!pax_path.empty()) {
            raw_name = std::move(pax_path);
        } else if (!next_long_name.empty()) {
            raw_name = std::move(next_long_name);
        } else {
            const std::string name_field = read_cstr(blk, 100);
            const std::string prefix_field = (std::memcmp(blk + 257, "ustar", 5) == 0)
                                                 ? read_cstr(blk + 345, 155)
                                                 : std::string();
            raw_name = prefix_field.empty() ? name_field : (prefix_field + "/" + name_field);
        }

        std::string link_name;
        if (!pax_link.empty()) {
            link_name = std::move(pax_link);
        } else if (!next_long_link.empty()) {
            link_name = std::move(next_long_link);
        } else {
            link_name = read_cstr(blk + 157, 100);
        }

        if (has_pax_size) entry_size = pax_size;
        if (has_pax_mtime) mtime_ns = pax_mtime_ns;

        // Reset per-entry overrides
        next_long_name.clear();
        next_long_link.clear();
        pax_path.clear();
        pax_link.clear();
        has_pax_size = false;
        has_pax_mtime = false;

        const bool trailing_slash = (!raw_name.empty() && raw_name.back() == '/');
        const std::string norm = normalize_tar_path(raw_name);
        if (!norm.empty()) {
            const size_t slash = norm.rfind('/');
            const std::string parent_path = (slash == std::string::npos) ? "" : norm.substr(0, slash);
            const std::string base_name = (slash == std::string::npos) ? norm : norm.substr(slash + 1);
            const size_t parent_idx = ensure_dir_path(parent_path, mtime_ns);

            const bool is_dir = (typeflag == '5' || trailing_slash);
            const bool is_symlink = (typeflag == '2');
            const bool is_hardlink = (typeflag == '1');
            const bool is_reg = (typeflag == '0' || typeflag == '\0' || is_hardlink);

            if (is_dir || is_symlink || is_reg) {
                auto it = nodes_[parent_idx].child_index.find(base_name);
                size_t idx = 0;
                if (it != nodes_[parent_idx].child_index.end()) {
                    idx = it->second;
                } else {
                    idx = nodes_.size();
                    Node node;
                    node.ino = static_cast<uint64_t>(idx + 1);
                    node.name = base_name;
                    nodes_.push_back(std::move(node));
                    nodes_[parent_idx].children.push_back(idx);
                    nodes_[parent_idx].child_index.emplace(base_name, idx);
                }
                Node &nd = nodes_[idx];
                nd.is_dir = is_dir;
                nd.is_symlink = is_symlink;
                nd.mtime_ns = mtime_ns;
                if (is_dir) {
                    nd.mode = S_IFDIR | ((raw_mode & 0777u) ? (raw_mode & 0555u) : 0555u);
                } else if (is_symlink) {
                    nd.mode = S_IFLNK | 0777u;
                    nd.link_target = link_name;
                    nd.size = link_name.size();
                } else {
                    nd.mode = S_IFREG | ((raw_mode & 0777u) ? (raw_mode & 0555u) : 0444u);
                    nd.size = entry_size;
                    nd.data_offset = data_off;
                    if (is_hardlink) {
                        pending_hardlinks.emplace_back(idx, normalize_tar_path(link_name));
                    }
                }
            }
        }

        off = data_off + padded_size;
    }

    // Resolve hardlinks to target file data_offset & size
    for (const auto &hl : pending_hardlinks) {
        size_t target_idx = 0;
        if (resolve_node(hl.second.c_str(), &target_idx) && !nodes_[target_idx].is_dir) {
            nodes_[hl.first].data_offset = nodes_[target_idx].data_offset;
            nodes_[hl.first].size = nodes_[target_idx].size;
        }
    }

    return saw_any_header;
}

bool TarFs::load() {
    uint8_t head[kTarBlockSize]{};
    const size_t to_read = static_cast<size_t>(std::min<uint64_t>(kTarBlockSize, port_->size()));
    if (to_read < 16u || !port_->pread(head, to_read, 0)) return false;

    const char *kind = detect_compression_magic(head, to_read);
    if (std::strcmp(kind, "none") != 0) {
        if (!decompress_stream(kind)) return false;
    }
    return parse_tar_index();
}

bool TarFs::resolve_node(const char *path, size_t *idx_out) const {
    if (!path || !idx_out || nodes_.empty()) return false;
    const std::string norm = normalize_tar_path(path);
    if (norm.empty()) {
        *idx_out = 0;
        return true;
    }
    size_t cur = 0;
    size_t pos = 0;
    while (pos < norm.size()) {
        size_t slash = norm.find('/', pos);
        if (slash == std::string::npos) slash = norm.size();
        const std::string seg = norm.substr(pos, slash - pos);
        pos = slash + 1;
        if (seg.empty()) continue;
        auto it = nodes_[cur].child_index.find(seg);
        if (it == nodes_[cur].child_index.end()) return false;
        cur = it->second;
    }
    *idx_out = cur;
    return true;
}

int TarFs::stat(const char *path, plyfs::PosixStat *out) {
    if (!loaded_) return -EIO;
    if (!out) return -EINVAL;
    size_t idx = 0;
    if (!resolve_node(path, &idx)) return -ENOENT;
    const Node &nd = nodes_[idx];
    *out = plyfs::PosixStat{};
    out->ino = nd.ino;
    out->mode = nd.mode;
    out->is_dir = nd.is_dir;
    out->is_symlink = nd.is_symlink;
    out->size = nd.size;
    out->nlink = nd.is_dir ? 2u : 1u;
    out->mtime_ns = nd.mtime_ns;
    out->atime_ns = nd.mtime_ns;
    out->ctime_ns = nd.mtime_ns;
    return 0;
}

int TarFs::open(const char *path, bool writeable, void **fh_out) {
    if (!loaded_) return -EIO;
    if (writeable) return -EROFS;
    if (!fh_out) return -EINVAL;
    size_t idx = 0;
    if (!resolve_node(path, &idx)) return -ENOENT;
    if (nodes_[idx].is_dir) return -EISDIR;
    auto *h = new OpenHandle{idx};
    *fh_out = h;
    return 0;
}

int TarFs::create(const char *, uint32_t, void **) { return -EROFS; }

int TarFs::read(void *fh, void *buf, size_t size, uint64_t offset, size_t *bytes_read) {
    if (bytes_read) *bytes_read = 0;
    if (!loaded_ || !fh) return -EBADF;
    auto *h = static_cast<OpenHandle *>(fh);
    const Node &nd = nodes_[h->node_idx];
    if (offset >= nd.size || size == 0) return 0;
    const size_t to_read = static_cast<size_t>(std::min<uint64_t>(size, nd.size - offset));
    std::lock_guard<std::mutex> lk(mu_);
    if (!read_tar_bytes(buf, to_read, nd.data_offset + offset)) return -EIO;
    if (bytes_read) *bytes_read = to_read;
    return 0;
}

int TarFs::write(void *, const void *, size_t, uint64_t, size_t *) { return -EROFS; }

int TarFs::close(void *fh) {
    delete static_cast<OpenHandle *>(fh);
    return 0;
}

int TarFs::readdir(const char *path, std::vector<plyfs::PosixDirEntry> *out) {
    if (!loaded_) return -EIO;
    if (!out) return -EINVAL;
    out->clear();
    size_t idx = 0;
    if (!resolve_node(path, &idx)) return -ENOENT;
    if (!nodes_[idx].is_dir) return -ENOTDIR;
    out->reserve(nodes_[idx].children.size());
    for (size_t cidx : nodes_[idx].children) {
        const Node &c = nodes_[cidx];
        plyfs::PosixDirEntry e{};
        e.name = c.name;
        e.ino = c.ino;
        e.mode = c.mode;
        e.is_dir = c.is_dir;
        e.size = c.size;
        e.mtime_ns = c.mtime_ns;
        out->push_back(std::move(e));
    }
    return 0;
}

int TarFs::readlink(const char *path, std::string *target_out) {
    if (!loaded_ || !target_out) return -EINVAL;
    size_t idx = 0;
    if (!resolve_node(path, &idx)) return -ENOENT;
    if (!nodes_[idx].is_symlink) return -EINVAL;
    *target_out = nodes_[idx].link_target;
    return 0;
}

int TarFs::mkdir(const char *, uint32_t) { return -EROFS; }
int TarFs::unlink(const char *) { return -EROFS; }
int TarFs::rmdir(const char *) { return -EROFS; }
int TarFs::rename(const char *, const char *) { return -EROFS; }
int TarFs::truncate(const char *, uint64_t) { return -EROFS; }

} // namespace tar_backend
