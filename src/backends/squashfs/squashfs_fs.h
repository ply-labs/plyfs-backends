#pragma once

#include "../common/block_image_port.h"
#include "vfsbridge/posix_backend_adapter.h"

#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace squashfs_backend {

/**
 * Pure-MIT POSIX SquashFS v4.0 read-only filesystem engine built directly on
 * BlockImagePort + PosixFsOps.
 *
 * Supports uncompressed, gzip (zlib), xz (dlopen liblzma.so.5), lz4 (dlopen liblz4.so.1),
 * and zstd (dlopen libzstd.so.1) SquashFS v4.0 images, including fragments, sparse blocks,
 * basic/extended files, directories, and symlinks.
 */
class SquashFs final : public plyfs::PosixFsOps {
public:
    explicit SquashFs(std::unique_ptr<unionfs_backends::BlockImagePort> port);
    ~SquashFs() override;

    SquashFs(const SquashFs &) = delete;
    SquashFs &operator=(const SquashFs &) = delete;

    static bool probe_port(unionfs_backends::BlockImagePort &port) noexcept;

    bool is_loaded() const noexcept { return loaded_; }
    const std::string &last_error() const noexcept { return last_error_; }

    int stat(const char *path, plyfs::PosixStat *out) override;
    int open(const char *path, bool writeable, void **fh_out) override;
    int create(const char *path, uint32_t mode, void **fh_out) override;
    int read(void *fh, void *buf, size_t size, uint64_t offset, size_t *bytes_read) override;
    int write(void *fh, const void *buf, size_t size, uint64_t offset, size_t *bytes_written) override;
    int close(void *fh) override;
    int readdir(const char *path, std::vector<plyfs::PosixDirEntry> *out) override;
    int readlink(const char *path, std::string *target_out) override;
    int mkdir(const char *path, uint32_t mode) override;
    int unlink(const char *path) override;
    int rmdir(const char *path) override;
    int rename(const char *from, const char *to) override;
    int truncate(const char *path, uint64_t size) override;

    bool is_readonly() const override { return true; }
    std::string root_utf8() const override { return "/"; }

private:
    struct Superblock {
        uint32_t inodes = 0;
        uint32_t mkfs_time = 0;
        uint32_t block_size = 0;
        uint32_t fragments = 0;
        uint16_t compression = 0;
        uint16_t block_log = 0;
        uint16_t flags = 0;
        uint16_t no_ids = 0;
        uint16_t major = 0;
        uint16_t minor = 0;
        uint64_t root_inode = 0;
        uint64_t bytes_used = 0;
        uint64_t id_table_start = 0;
        uint64_t xattr_id_table_start = 0;
        uint64_t inode_table_start = 0;
        uint64_t directory_table_start = 0;
        uint64_t fragment_table_start = 0;
        uint64_t lookup_table_start = 0;
    };

    struct FragmentEntry {
        uint64_t start_block = 0;
        uint32_t size = 0; // bit 24 = uncompressed
    };

    struct ParsedInode {
        uint16_t type = 0;
        uint16_t mode = 0;
        uint32_t mtime = 0;
        uint32_t inode_num = 0;
        uint32_t nlink = 1;
        uint64_t file_size = 0;
        // Directory fields:
        uint32_t dir_start_block = 0;
        uint16_t dir_offset = 0;
        // File fields:
        uint64_t file_blocks_start = 0;
        uint32_t frag_index = 0xFFFFFFFFu;
        uint32_t frag_offset = 0;
        std::vector<uint32_t> block_sizes;
        // Symlink fields:
        std::string symlink_target;
    };

    struct DirItem {
        std::string name;
        uint64_t inode_ref = 0;
        uint16_t type = 0;
    };

    struct OpenHandle {
        ParsedInode inode;
        std::vector<uint64_t> block_offsets;
    };

    struct MetaBlockCacheEntry {
        std::vector<uint8_t> data;
        uint64_t next_phys_offset = 0;
    };

    bool load_superblock();
    bool load_fragment_table();
    bool decompress_block(const uint8_t *src, size_t src_len,
                          std::vector<uint8_t> *dst, size_t max_out) const;
    bool read_metadata_block(uint64_t phys_offset,
                             const std::vector<uint8_t> **data_out,
                             uint64_t *next_phys_out);
    bool read_metadata_bytes(uint64_t table_start, uint64_t &block_off,
                             uint16_t &byte_off, void *out, size_t len);
    bool read_inode(uint64_t inode_ref, ParsedInode *out);
    bool read_dir_items(const ParsedInode &dir_inode, std::vector<DirItem> *out);
    bool resolve_path(const char *path, ParsedInode *out);
    bool read_data_block(uint64_t phys_offset, uint32_t raw_size_field,
                         std::vector<uint8_t> *out);

    std::unique_ptr<unionfs_backends::BlockImagePort> port_;
    mutable std::mutex mu_;
    bool loaded_ = false;
    std::string last_error_;
    Superblock sb_{};
    std::vector<FragmentEntry> fragments_;

    // Simple bounded caches (protected by mu_)
    std::unordered_map<uint64_t, MetaBlockCacheEntry> meta_cache_;
    std::unordered_map<uint64_t, std::vector<uint8_t>> data_cache_;
    size_t data_cache_bytes_ = 0;
};

} // namespace squashfs_backend
