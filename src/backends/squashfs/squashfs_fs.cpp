#include "squashfs_fs.h"

#include <zlib.h>
#ifndef _WIN32
#include <dlfcn.h>
#include <sys/stat.h>
#endif

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>

namespace squashfs_backend {
namespace {

constexpr uint32_t kSquashfsMagic = 0x73717368u; // "hsqs"
constexpr size_t kMetadataBlockSize = 8192u;
constexpr uint32_t kInvalidFragment = 0xFFFFFFFFu;
constexpr uint64_t kInvalidTable = 0xFFFFFFFFFFFFFFFFULL;
constexpr size_t kMaxDataCacheBytes = 32u * 1024u * 1024u;
constexpr size_t kMaxMetaCacheBlocks = 256u;

constexpr uint16_t kCompGzip = 1u;
constexpr uint16_t kCompLzma = 2u;
constexpr uint16_t kCompLzo = 3u;
constexpr uint16_t kCompXz = 4u;
constexpr uint16_t kCompLz4 = 5u;
constexpr uint16_t kCompZstd = 6u;

constexpr uint16_t kInodeBasicDir = 1u;
constexpr uint16_t kInodeBasicFile = 2u;
constexpr uint16_t kInodeBasicSymlink = 3u;
constexpr uint16_t kInodeExtDir = 8u;
constexpr uint16_t kInodeExtFile = 9u;
constexpr uint16_t kInodeExtSymlink = 10u;

inline uint16_t rd16(const uint8_t *p) noexcept {
    return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}

inline uint32_t rd32(const uint8_t *p) noexcept {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

inline uint64_t rd64(const uint8_t *p) noexcept {
    return static_cast<uint64_t>(rd32(p)) | (static_cast<uint64_t>(rd32(p + 4)) << 32);
}

// --- Runtime dlopen wrappers for xz / lz4 / zstd ---

struct XzBlockApi {
    void *handle = nullptr;
    uint32_t (*stream_buffer_decode)(uint64_t *memlimit, uint32_t flags, const void *alloc,
                                     const uint8_t *in, size_t *in_pos, size_t in_size,
                                     uint8_t *out, size_t *out_pos, size_t out_size) = nullptr;
    bool loaded = false;

    static const XzBlockApi &get() {
        static XzBlockApi api = []() {
            XzBlockApi a;
#ifndef _WIN32
            const char *names[] = {"liblzma.so.5", "liblzma.so", "liblzma.dylib"};
            for (const char *n : names) {
                a.handle = ::dlopen(n, RTLD_LAZY | RTLD_LOCAL);
                if (a.handle) break;
            }
            if (a.handle) {
                a.stream_buffer_decode = reinterpret_cast<uint32_t (*)(
                    uint64_t *, uint32_t, const void *, const uint8_t *, size_t *, size_t,
                    uint8_t *, size_t *, size_t)>(::dlsym(a.handle, "lzma_stream_buffer_decode"));
                a.loaded = (a.stream_buffer_decode != nullptr);
            }
#endif
            return a;
        }();
        return api;
    }
};

struct Lz4BlockApi {
    void *handle = nullptr;
    int (*decompress_safe)(const char *src, char *dst, int compressedSize, int dstCapacity) = nullptr;
    bool loaded = false;

    static const Lz4BlockApi &get() {
        static Lz4BlockApi api = []() {
            Lz4BlockApi a;
#ifndef _WIN32
            const char *names[] = {"liblz4.so.1", "liblz4.so", "liblz4.dylib"};
            for (const char *n : names) {
                a.handle = ::dlopen(n, RTLD_LAZY | RTLD_LOCAL);
                if (a.handle) break;
            }
            if (a.handle) {
                a.decompress_safe = reinterpret_cast<int (*)(const char *, char *, int, int)>(
                    ::dlsym(a.handle, "LZ4_decompress_safe"));
                a.loaded = (a.decompress_safe != nullptr);
            }
#endif
            return a;
        }();
        return api;
    }
};

struct ZstdBlockApi {
    void *handle = nullptr;
    size_t (*decompress)(void *dst, size_t dstCap, const void *src, size_t srcSize) = nullptr;
    unsigned (*isError)(size_t) = nullptr;
    bool loaded = false;

    static const ZstdBlockApi &get() {
        static ZstdBlockApi api = []() {
            ZstdBlockApi a;
#ifndef _WIN32
            const char *names[] = {"libzstd.so.1", "libzstd.so", "libzstd.dylib"};
            for (const char *n : names) {
                a.handle = ::dlopen(n, RTLD_LAZY | RTLD_LOCAL);
                if (a.handle) break;
            }
            if (a.handle) {
                a.decompress = reinterpret_cast<size_t (*)(void *, size_t, const void *, size_t)>(
                    ::dlsym(a.handle, "ZSTD_decompress"));
                a.isError = reinterpret_cast<unsigned (*)(size_t)>(::dlsym(a.handle, "ZSTD_isError"));
                a.loaded = (a.decompress != nullptr && a.isError != nullptr);
            }
#endif
            return a;
        }();
        return api;
    }
};

bool is_dir_type(uint16_t t) noexcept {
    return t == kInodeBasicDir || t == kInodeExtDir;
}

bool is_file_type(uint16_t t) noexcept {
    return t == kInodeBasicFile || t == kInodeExtFile;
}

bool is_symlink_type(uint16_t t) noexcept {
    return t == kInodeBasicSymlink || t == kInodeExtSymlink;
}

} // namespace

SquashFs::SquashFs(std::unique_ptr<unionfs_backends::BlockImagePort> port)
    : port_(std::move(port)) {
    if (port_ && port_->is_open()) {
        if (load_superblock() && load_fragment_table()) {
            loaded_ = true;
        }
    }
}

SquashFs::~SquashFs() = default;

bool SquashFs::probe_port(unionfs_backends::BlockImagePort &port) noexcept {
    if (!port.is_open() || port.size() < 96u) return false;
    uint8_t sb[96]{};
    if (!port.pread(sb, sizeof(sb), 0)) return false;
    if (rd32(sb + 0) != kSquashfsMagic) return false;
    const uint16_t major = rd16(sb + 28);
    const uint16_t minor = rd16(sb + 30);
    return major == 4u && minor == 0u;
}

bool SquashFs::load_superblock() {
    if (port_->size() < 96u) return false;
    uint8_t raw[96]{};
    if (!port_->pread(raw, sizeof(raw), 0)) return false;
    if (rd32(raw + 0) != kSquashfsMagic) return false;

    sb_.inodes = rd32(raw + 4);
    sb_.mkfs_time = rd32(raw + 8);
    sb_.block_size = rd32(raw + 12);
    sb_.fragments = rd32(raw + 16);
    sb_.compression = rd16(raw + 20);
    sb_.block_log = rd16(raw + 22);
    sb_.flags = rd16(raw + 24);
    sb_.no_ids = rd16(raw + 26);
    sb_.major = rd16(raw + 28);
    sb_.minor = rd16(raw + 30);
    sb_.root_inode = rd64(raw + 32);
    sb_.bytes_used = rd64(raw + 40);
    sb_.id_table_start = rd64(raw + 48);
    sb_.xattr_id_table_start = rd64(raw + 56);
    sb_.inode_table_start = rd64(raw + 64);
    sb_.directory_table_start = rd64(raw + 72);
    sb_.fragment_table_start = rd64(raw + 80);
    sb_.lookup_table_start = rd64(raw + 88);

    if (sb_.major != 4u || sb_.minor != 0u) {
        last_error_ = "unsupported SquashFS version (only v4.0 supported)";
        return false;
    }
    if (sb_.block_size < 4096u || sb_.block_size > (1u << 20) ||
        (sb_.block_size & (sb_.block_size - 1u)) != 0) {
        last_error_ = "invalid SquashFS block_size";
        return false;
    }
    if (sb_.compression == kCompLzma || sb_.compression == kCompLzo) {
        last_error_ = "unsupported SquashFS compression algorithm (lzma1/lzo)";
        return false;
    }
    return true;
}

bool SquashFs::decompress_block(const uint8_t *src, size_t src_len,
                                std::vector<uint8_t> *dst, size_t max_out) const {
    if (!dst || max_out == 0) return false;
    dst->resize(max_out);

    if (sb_.compression == kCompGzip) {
        uLongf out_len = static_cast<uLongf>(max_out);
        const int rc = ::uncompress(dst->data(), &out_len, src, static_cast<uLong>(src_len));
        if (rc != Z_OK) return false;
        dst->resize(static_cast<size_t>(out_len));
        return true;
    }
    if (sb_.compression == kCompXz) {
        const auto &api = XzBlockApi::get();
        if (!api.loaded) return false;
        uint64_t memlimit = UINT64_MAX;
        size_t in_pos = 0;
        size_t out_pos = 0;
        const uint32_t rc = api.stream_buffer_decode(
            &memlimit, 0u, nullptr, src, &in_pos, src_len, dst->data(), &out_pos, max_out);
        if (rc != 0u) return false;
        dst->resize(out_pos);
        return true;
    }
    if (sb_.compression == kCompLz4) {
        const auto &api = Lz4BlockApi::get();
        if (!api.loaded) return false;
        const int n = api.decompress_safe(
            reinterpret_cast<const char *>(src),
            reinterpret_cast<char *>(dst->data()),
            static_cast<int>(src_len),
            static_cast<int>(max_out));
        if (n < 0) return false;
        dst->resize(static_cast<size_t>(n));
        return true;
    }
    if (sb_.compression == kCompZstd) {
        const auto &api = ZstdBlockApi::get();
        if (!api.loaded) return false;
        const size_t n = api.decompress(dst->data(), max_out, src, src_len);
        if (api.isError(n)) return false;
        dst->resize(n);
        return true;
    }
    return false;
}

bool SquashFs::read_metadata_block(uint64_t phys_offset,
                                   const std::vector<uint8_t> **data_out,
                                   uint64_t *next_phys_out) {
    auto it = meta_cache_.find(phys_offset);
    if (it != meta_cache_.end()) {
        if (data_out) *data_out = &it->second.data;
        if (next_phys_out) *next_phys_out = it->second.next_phys_offset;
        return true;
    }

    uint8_t hdr[2]{};
    if (!port_->pread(hdr, 2, phys_offset)) return false;
    const uint16_t raw = rd16(hdr);
    const size_t disk_len = static_cast<size_t>(raw & 0x7FFFu);
    const bool uncompressed = (raw & 0x8000u) != 0;
    if (disk_len == 0 || disk_len > kMetadataBlockSize) return false;

    std::vector<uint8_t> disk(disk_len);
    if (!port_->pread(disk.data(), disk_len, phys_offset + 2u)) return false;

    MetaBlockCacheEntry entry;
    entry.next_phys_offset = phys_offset + 2u + disk_len;
    if (uncompressed) {
        entry.data = std::move(disk);
    } else {
        if (!decompress_block(disk.data(), disk.size(), &entry.data, kMetadataBlockSize)) {
            return false;
        }
    }

    if (meta_cache_.size() >= kMaxMetaCacheBlocks) {
        meta_cache_.clear();
    }
    auto ins = meta_cache_.emplace(phys_offset, std::move(entry));
    if (data_out) *data_out = &ins.first->second.data;
    if (next_phys_out) *next_phys_out = ins.first->second.next_phys_offset;
    return true;
}

bool SquashFs::read_metadata_bytes(uint64_t table_start, uint64_t &block_off,
                                   uint16_t &byte_off, void *out, size_t len) {
    uint8_t *dst = static_cast<uint8_t *>(out);
    size_t rem = len;
    while (rem > 0) {
        const std::vector<uint8_t> *blk = nullptr;
        uint64_t next_phys = 0;
        const uint64_t phys = table_start + block_off;
        if (!read_metadata_block(phys, &blk, &next_phys)) return false;
        if (byte_off > blk->size()) return false;
        const size_t avail = blk->size() - byte_off;
        const size_t take = std::min(rem, avail);
        if (take > 0) {
            std::memcpy(dst, blk->data() + byte_off, take);
            dst += take;
            rem -= take;
            byte_off = static_cast<uint16_t>(byte_off + take);
        }
        if (byte_off >= blk->size()) {
            block_off = next_phys - table_start;
            byte_off = 0;
        }
    }
    return true;
}

bool SquashFs::load_fragment_table() {
    fragments_.clear();
    if (sb_.fragments == 0 || sb_.fragment_table_start == kInvalidTable) return true;
    constexpr size_t kEntrySize = 16u;
    constexpr size_t kEntriesPerMeta = kMetadataBlockSize / kEntrySize; // 512
    const size_t num_ptrs = (sb_.fragments + kEntriesPerMeta - 1u) / kEntriesPerMeta;
    std::vector<uint8_t> ptr_raw(num_ptrs * 8u);
    if (!port_->pread(ptr_raw.data(), ptr_raw.size(), sb_.fragment_table_start)) return false;

    fragments_.reserve(sb_.fragments);
    for (size_t i = 0; i < num_ptrs; ++i) {
        const uint64_t meta_phys = rd64(ptr_raw.data() + i * 8u);
        const std::vector<uint8_t> *blk = nullptr;
        if (!read_metadata_block(meta_phys, &blk, nullptr)) return false;
        const size_t entries_in_blk = blk->size() / kEntrySize;
        for (size_t j = 0; j < entries_in_blk && fragments_.size() < sb_.fragments; ++j) {
            const uint8_t *p = blk->data() + j * kEntrySize;
            FragmentEntry fe;
            fe.start_block = rd64(p + 0);
            fe.size = rd32(p + 8);
            fragments_.push_back(fe);
        }
    }
    return fragments_.size() == sb_.fragments;
}

bool SquashFs::read_inode(uint64_t inode_ref, ParsedInode *out) {
    if (!out) return false;
    *out = ParsedInode{};
    uint64_t block_off = (inode_ref >> 16) & 0xFFFFFFFFFFFFULL;
    uint16_t byte_off = static_cast<uint16_t>(inode_ref & 0xFFFFu);

    uint8_t common[16]{};
    if (!read_metadata_bytes(sb_.inode_table_start, block_off, byte_off, common, sizeof(common))) {
        return false;
    }
    out->type = rd16(common + 0);
    out->mode = rd16(common + 2);
    out->mtime = rd32(common + 8);
    out->inode_num = rd32(common + 12);

    if (out->type == kInodeBasicDir) {
        uint8_t d[16]{};
        if (!read_metadata_bytes(sb_.inode_table_start, block_off, byte_off, d, sizeof(d))) return false;
        out->dir_start_block = rd32(d + 0);
        out->nlink = rd32(d + 4);
        out->file_size = rd16(d + 8);
        out->dir_offset = rd16(d + 10);
        return true;
    }
    if (out->type == kInodeExtDir) {
        uint8_t d[24]{};
        if (!read_metadata_bytes(sb_.inode_table_start, block_off, byte_off, d, sizeof(d))) return false;
        out->nlink = rd32(d + 0);
        out->file_size = rd32(d + 4);
        out->dir_start_block = rd32(d + 8);
        out->dir_offset = rd16(d + 18);
        return true;
    }
    if (out->type == kInodeBasicFile) {
        uint8_t f[16]{};
        if (!read_metadata_bytes(sb_.inode_table_start, block_off, byte_off, f, sizeof(f))) return false;
        out->file_blocks_start = rd32(f + 0);
        out->frag_index = rd32(f + 4);
        out->frag_offset = rd32(f + 8);
        out->file_size = rd32(f + 12);
        const uint64_t nblocks = (out->frag_index == kInvalidFragment)
                                     ? ((out->file_size + sb_.block_size - 1u) / sb_.block_size)
                                     : (out->file_size / sb_.block_size);
        out->block_sizes.resize(static_cast<size_t>(nblocks));
        if (nblocks > 0) {
            std::vector<uint8_t> raw(static_cast<size_t>(nblocks) * 4u);
            if (!read_metadata_bytes(sb_.inode_table_start, block_off, byte_off, raw.data(), raw.size())) {
                return false;
            }
            for (size_t i = 0; i < nblocks; ++i) {
                out->block_sizes[i] = rd32(raw.data() + i * 4u);
            }
        }
        return true;
    }
    if (out->type == kInodeExtFile) {
        uint8_t f[40]{};
        if (!read_metadata_bytes(sb_.inode_table_start, block_off, byte_off, f, sizeof(f))) return false;
        out->file_blocks_start = rd64(f + 0);
        out->file_size = rd64(f + 8);
        out->nlink = rd32(f + 24);
        out->frag_index = rd32(f + 28);
        out->frag_offset = rd32(f + 32);
        const uint64_t nblocks = (out->frag_index == kInvalidFragment)
                                     ? ((out->file_size + sb_.block_size - 1u) / sb_.block_size)
                                     : (out->file_size / sb_.block_size);
        out->block_sizes.resize(static_cast<size_t>(nblocks));
        if (nblocks > 0) {
            std::vector<uint8_t> raw(static_cast<size_t>(nblocks) * 4u);
            if (!read_metadata_bytes(sb_.inode_table_start, block_off, byte_off, raw.data(), raw.size())) {
                return false;
            }
            for (size_t i = 0; i < nblocks; ++i) {
                out->block_sizes[i] = rd32(raw.data() + i * 4u);
            }
        }
        return true;
    }
    if (out->type == kInodeBasicSymlink || out->type == kInodeExtSymlink) {
        uint8_t s[8]{};
        if (!read_metadata_bytes(sb_.inode_table_start, block_off, byte_off, s, sizeof(s))) return false;
        out->nlink = rd32(s + 0);
        const uint32_t tlen = rd32(s + 4);
        if (tlen > 65536u) return false;
        out->symlink_target.resize(tlen);
        if (tlen > 0 && !read_metadata_bytes(sb_.inode_table_start, block_off, byte_off,
                                             &out->symlink_target[0], tlen)) {
            return false;
        }
        out->file_size = tlen;
        return true;
    }
    return true;
}

bool SquashFs::read_dir_items(const ParsedInode &dir_inode, std::vector<DirItem> *out) {
    if (!out) return false;
    out->clear();
    if (!is_dir_type(dir_inode.type)) return false;
    if (dir_inode.file_size <= 3u) return true;

    const uint64_t total_bytes = dir_inode.file_size - 3u;
    uint64_t block_off = dir_inode.dir_start_block;
    uint16_t byte_off = dir_inode.dir_offset;
    uint64_t consumed = 0;

    while (consumed < total_bytes) {
        uint8_t dh[12]{};
        if (!read_metadata_bytes(sb_.directory_table_start, block_off, byte_off, dh, sizeof(dh))) {
            return false;
        }
        consumed += 12u;
        const uint32_t count = rd32(dh + 0) + 1u;
        const uint32_t start_block = rd32(dh + 4);
        if (count > 256u) return false;

        for (uint32_t i = 0; i < count && consumed < total_bytes; ++i) {
            uint8_t de[8]{};
            if (!read_metadata_bytes(sb_.directory_table_start, block_off, byte_off, de, sizeof(de))) {
                return false;
            }
            consumed += 8u;
            const uint16_t entry_off = rd16(de + 0);
            const uint16_t entry_type = rd16(de + 4);
            const uint16_t name_len = static_cast<uint16_t>(rd16(de + 6) + 1u);
            std::string name(name_len, '\0');
            if (!read_metadata_bytes(sb_.directory_table_start, block_off, byte_off, &name[0], name_len)) {
                return false;
            }
            consumed += name_len;

            DirItem item;
            item.name = std::move(name);
            item.inode_ref = (static_cast<uint64_t>(start_block) << 16) | entry_off;
            item.type = entry_type;
            out->push_back(std::move(item));
        }
    }
    return true;
}

bool SquashFs::resolve_path(const char *path, ParsedInode *out) {
    if (!path || !out) return false;
    ParsedInode cur;
    if (!read_inode(sb_.root_inode, &cur)) return false;

    std::string p(path);
    while (!p.empty() && p.front() == '/') p.erase(p.begin());
    while (!p.empty() && p.back() == '/') p.pop_back();
    if (p.empty() || p == ".") {
        *out = std::move(cur);
        return true;
    }

    size_t pos = 0;
    while (pos < p.size()) {
        size_t slash = p.find('/', pos);
        if (slash == std::string::npos) slash = p.size();
        const std::string seg = p.substr(pos, slash - pos);
        pos = slash + 1;
        if (seg.empty() || seg == ".") continue;
        if (!is_dir_type(cur.type)) return false;

        std::vector<DirItem> items;
        if (!read_dir_items(cur, &items)) return false;
        bool found = false;
        for (const auto &it : items) {
            if (it.name == seg) {
                if (!read_inode(it.inode_ref, &cur)) return false;
                found = true;
                break;
            }
        }
        if (!found) return false;
    }

    *out = std::move(cur);
    return true;
}

bool SquashFs::read_data_block(uint64_t phys_offset, uint32_t raw_size_field,
                               std::vector<uint8_t> *out) {
    const uint32_t disk_size = raw_size_field & 0x00FFFFFFu;
    const bool uncompressed = (raw_size_field & 0x01000000u) != 0;
    if (disk_size == 0) {
        out->assign(sb_.block_size, 0u);
        return true;
    }

    auto it = data_cache_.find(phys_offset);
    if (it != data_cache_.end()) {
        *out = it->second;
        return true;
    }

    std::vector<uint8_t> disk(disk_size);
    if (!port_->pread(disk.data(), disk_size, phys_offset)) return false;

    std::vector<uint8_t> decoded;
    if (uncompressed) {
        decoded = std::move(disk);
    } else {
        if (!decompress_block(disk.data(), disk.size(), &decoded, sb_.block_size)) {
            return false;
        }
    }

    if (data_cache_bytes_ + decoded.size() > kMaxDataCacheBytes) {
        data_cache_.clear();
        data_cache_bytes_ = 0;
    }
    data_cache_bytes_ += decoded.size();
    data_cache_.emplace(phys_offset, decoded);
    *out = std::move(decoded);
    return true;
}

int SquashFs::stat(const char *path, plyfs::PosixStat *out) {
    if (!loaded_) return -EIO;
    if (!out) return -EINVAL;
    std::lock_guard<std::mutex> lk(mu_);
    ParsedInode ino;
    if (!resolve_path(path, &ino)) return -ENOENT;
    *out = plyfs::PosixStat{};
    out->ino = ino.inode_num ? ino.inode_num : 1u;
    out->nlink = ino.nlink ? ino.nlink : 1u;
    out->size = ino.file_size;
    out->mtime_ns = static_cast<int64_t>(ino.mtime) * 1000000000LL;
    out->atime_ns = out->mtime_ns;
    out->ctime_ns = out->mtime_ns;
    if (is_dir_type(ino.type)) {
        out->is_dir = true;
        out->mode = S_IFDIR | ((ino.mode & 0777u) ? (ino.mode & 0555u) : 0555u);
    } else if (is_symlink_type(ino.type)) {
        out->is_symlink = true;
        out->mode = S_IFLNK | 0777u;
    } else if (is_file_type(ino.type)) {
        out->mode = S_IFREG | ((ino.mode & 0777u) ? (ino.mode & 0555u) : 0444u);
    } else {
        out->mode = S_IFREG | 0444u;
    }
    return 0;
}

int SquashFs::open(const char *path, bool writeable, void **fh_out) {
    if (!loaded_) return -EIO;
    if (writeable) return -EROFS;
    if (!fh_out) return -EINVAL;
    std::lock_guard<std::mutex> lk(mu_);
    ParsedInode ino;
    if (!resolve_path(path, &ino)) return -ENOENT;
    if (is_dir_type(ino.type)) return -EISDIR;
    auto *h = new OpenHandle();
    h->inode = std::move(ino);
    h->block_offsets.resize(h->inode.block_sizes.size());
    uint64_t phys = h->inode.file_blocks_start;
    for (size_t i = 0; i < h->inode.block_sizes.size(); ++i) {
        h->block_offsets[i] = phys;
        phys += (h->inode.block_sizes[i] & 0x00FFFFFFu);
    }
    *fh_out = h;
    return 0;
}

int SquashFs::create(const char *, uint32_t, void **) { return -EROFS; }

int SquashFs::read(void *fh, void *buf, size_t size, uint64_t offset, size_t *bytes_read) {
    if (bytes_read) *bytes_read = 0;
    if (!loaded_ || !fh) return -EBADF;
    auto *h = static_cast<OpenHandle *>(fh);
    const ParsedInode &ino = h->inode;
    if (offset >= ino.file_size || size == 0) return 0;

    const size_t total_to_read = static_cast<size_t>(std::min<uint64_t>(size, ino.file_size - offset));
    uint8_t *dst = static_cast<uint8_t *>(buf);
    size_t copied = 0;

    std::lock_guard<std::mutex> lk(mu_);
    while (copied < total_to_read) {
        const uint64_t cur_off = offset + copied;
        const size_t blk_idx = static_cast<size_t>(cur_off / sb_.block_size);
        const size_t in_blk_off = static_cast<size_t>(cur_off % sb_.block_size);

        if (blk_idx < ino.block_sizes.size()) {
            std::vector<uint8_t> blk;
            if (!read_data_block(h->block_offsets[blk_idx], ino.block_sizes[blk_idx], &blk)) {
                return -EIO;
            }
            if (in_blk_off >= blk.size()) {
                // Sparse/short tail padded with zeros
                const size_t take = std::min(total_to_read - copied,
                                             static_cast<size_t>(sb_.block_size - in_blk_off));
                std::memset(dst + copied, 0, take);
                copied += take;
            } else {
                const size_t take = std::min(total_to_read - copied, blk.size() - in_blk_off);
                std::memcpy(dst + copied, blk.data() + in_blk_off, take);
                copied += take;
            }
        } else {
            // Tail fragment
            if (ino.frag_index == kInvalidFragment || ino.frag_index >= fragments_.size()) {
                return -EIO;
            }
            const FragmentEntry &fe = fragments_[ino.frag_index];
            std::vector<uint8_t> frag_blk;
            if (!read_data_block(fe.start_block, fe.size, &frag_blk)) {
                return -EIO;
            }
            const size_t foff = static_cast<size_t>(ino.frag_offset) + in_blk_off;
            if (foff >= frag_blk.size()) return -EIO;
            const size_t take = std::min(total_to_read - copied, frag_blk.size() - foff);
            std::memcpy(dst + copied, frag_blk.data() + foff, take);
            copied += take;
        }
    }

    if (bytes_read) *bytes_read = copied;
    return 0;
}

int SquashFs::write(void *, const void *, size_t, uint64_t, size_t *) { return -EROFS; }

int SquashFs::close(void *fh) {
    delete static_cast<OpenHandle *>(fh);
    return 0;
}

int SquashFs::readdir(const char *path, std::vector<plyfs::PosixDirEntry> *out) {
    if (!loaded_) return -EIO;
    if (!out) return -EINVAL;
    out->clear();
    std::lock_guard<std::mutex> lk(mu_);
    ParsedInode dir;
    if (!resolve_path(path, &dir)) return -ENOENT;
    if (!is_dir_type(dir.type)) return -ENOTDIR;

    std::vector<DirItem> items;
    if (!read_dir_items(dir, &items)) return -EIO;
    out->reserve(items.size());
    for (const auto &it : items) {
        ParsedInode child;
        if (!read_inode(it.inode_ref, &child)) continue;
        plyfs::PosixDirEntry e{};
        e.name = it.name;
        e.ino = child.inode_num;
        e.size = child.file_size;
        e.mtime_ns = static_cast<int64_t>(child.mtime) * 1000000000LL;
        if (is_dir_type(child.type)) {
            e.is_dir = true;
            e.mode = S_IFDIR | ((child.mode & 0777u) ? (child.mode & 0555u) : 0555u);
        } else if (is_symlink_type(child.type)) {
            e.mode = S_IFLNK | 0777u;
        } else {
            e.mode = S_IFREG | ((child.mode & 0777u) ? (child.mode & 0555u) : 0444u);
        }
        out->push_back(std::move(e));
    }
    return 0;
}

int SquashFs::readlink(const char *path, std::string *target_out) {
    if (!loaded_ || !target_out) return -EINVAL;
    std::lock_guard<std::mutex> lk(mu_);
    ParsedInode ino;
    if (!resolve_path(path, &ino)) return -ENOENT;
    if (!is_symlink_type(ino.type)) return -EINVAL;
    *target_out = ino.symlink_target;
    return 0;
}

int SquashFs::mkdir(const char *, uint32_t) { return -EROFS; }
int SquashFs::unlink(const char *) { return -EROFS; }
int SquashFs::rmdir(const char *) { return -EROFS; }
int SquashFs::rename(const char *, const char *) { return -EROFS; }
int SquashFs::truncate(const char *, uint64_t) { return -EROFS; }

} // namespace squashfs_backend
