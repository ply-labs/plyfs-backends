#pragma once

#include "../common/block_image_port.h"
#include "vfsbridge/posix_backend_adapter.h"

#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace fat_backend {

/**
 * Pure-MIT POSIX FAT12/FAT16/FAT32 (with VFAT LFN) read-only filesystem engine
 * built directly on BlockImagePort + PosixFsOps.
 *
 * Works transparently over raw images, MBR/GPT partitions, VHDX/QCOW2/VMDK/DMG
 * containers, and HTTP Range block ports.
 */
class FatFs final : public plyfs::PosixFsOps {
public:
    explicit FatFs(std::unique_ptr<unionfs_backends::BlockImagePort> port);
    ~FatFs() override;

    FatFs(const FatFs &) = delete;
    FatFs &operator=(const FatFs &) = delete;

    static bool probe_port(unionfs_backends::BlockImagePort &port) noexcept;

    bool is_loaded() const noexcept { return loaded_; }
    const std::string &fat_variant() const noexcept { return variant_; }

    int stat(const char *path, plyfs::PosixStat *out) override;
    int open(const char *path, bool writeable, void **fh_out) override;
    int create(const char *path, uint32_t mode, void **fh_out) override;
    int read(void *fh, void *buf, size_t size, uint64_t offset, size_t *bytes_read) override;
    int write(void *fh, const void *buf, size_t size, uint64_t offset, size_t *bytes_written) override;
    int close(void *fh) override;
    int readdir(const char *path, std::vector<plyfs::PosixDirEntry> *out) override;
    int mkdir(const char *path, uint32_t mode) override;
    int unlink(const char *path) override;
    int rmdir(const char *path) override;
    int rename(const char *from, const char *to) override;
    int truncate(const char *path, uint64_t size) override;

    bool is_readonly() const override { return true; }
    std::string root_utf8() const override { return "/"; }

private:
    enum class FatKind { None, Fat12, Fat16, Fat32 };

    struct DirEntryInfo {
        std::string name;
        bool is_dir = false;
        uint32_t first_cluster = 0;
        uint32_t file_size = 0;
        uint16_t wrt_date = 0;
        uint16_t wrt_time = 0;
        uint64_t ino = 0;
    };

    struct OpenHandle {
        bool is_dir = false;
        uint32_t first_cluster = 0;
        uint32_t file_size = 0;
        std::vector<uint32_t> chain;
    };

    bool load_bpb();
    uint32_t read_fat_entry(uint32_t cluster);
    bool is_eoc(uint32_t val) const noexcept;
    uint64_t cluster_offset(uint32_t cluster) const noexcept;
    std::vector<uint32_t> read_cluster_chain(uint32_t first_cluster, uint32_t max_clusters);
    bool read_directory_entries(bool is_root, uint32_t dir_cluster, std::vector<DirEntryInfo> *out);
    bool resolve_path(const char *path, DirEntryInfo *out, bool *is_root_out);

    std::unique_ptr<unionfs_backends::BlockImagePort> port_;
    mutable std::mutex mu_;
    bool loaded_ = false;
    FatKind kind_ = FatKind::None;
    std::string variant_;

    uint32_t bytes_per_sector_ = 512;
    uint32_t sectors_per_cluster_ = 1;
    uint32_t cluster_bytes_ = 512;
    uint32_t reserved_sectors_ = 0;
    uint32_t num_fats_ = 0;
    uint32_t root_entry_count_ = 0;
    uint32_t fat_sectors_ = 0;
    uint32_t total_sectors_ = 0;
    uint32_t root_dir_sectors_ = 0;
    uint32_t first_data_sector_ = 0;
    uint32_t data_clusters_ = 0;
    uint32_t root_cluster_ = 0;
    uint64_t fat_offset_ = 0;
    uint64_t root_dir_offset_ = 0;
    uint64_t data_offset_ = 0;
};

} // namespace fat_backend
