#pragma once

#include "../common/block_image_port.h"
#include "vfsbridge/posix_backend_adapter.h"

#include <cstdint>
#include <cstdio>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace tar_backend {

/**
 * Pure-MIT POSIX TAR (.tar, .tar.gz/.tgz, .tar.zst/.tzst, .tar.xz/.txz, .tar.bz2/.tbz2)
 * read-only filesystem engine built directly on BlockImagePort + PosixFsOps.
 *
 * - Uncompressed .tar: zero-copy direct pread from BlockImagePort.
 * - Compressed .tar.*: streaming decompression via zlib (built-in) or runtime dlopen
 *   of libzstd.so.1 / liblzma.so.5 / libbz2.so.1 (zero extra build-time deps).
 *   Small decompressed streams stay in memory; larger streams spill to an unlinked tmpfile.
 */
class TarFs final : public plyfs::PosixFsOps {
public:
    explicit TarFs(std::unique_ptr<unionfs_backends::BlockImagePort> port);
    ~TarFs() override;

    TarFs(const TarFs &) = delete;
    TarFs &operator=(const TarFs &) = delete;

    static bool probe_port(unionfs_backends::BlockImagePort &port) noexcept;

    bool is_loaded() const noexcept { return loaded_; }
    const std::string &last_error() const noexcept { return last_error_; }
    const std::string &compression_name() const noexcept { return compression_; }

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
    struct Node {
        uint64_t ino = 0;
        std::string name;
        bool is_dir = false;
        bool is_symlink = false;
        uint32_t mode = 0;
        uint64_t size = 0;
        int64_t mtime_ns = 0;
        uint64_t data_offset = 0;
        std::string link_target;
        std::vector<size_t> children;
        std::unordered_map<std::string, size_t> child_index;
    };

    struct OpenHandle {
        size_t node_idx = 0;
    };

    bool load();
    bool decompress_stream(const char *kind);
    bool read_tar_bytes(void *buf, size_t size, uint64_t offset) const;
    uint64_t tar_stream_size() const noexcept;
    bool parse_tar_index();
    size_t ensure_dir_path(const std::string &rel_dir, int64_t mtime_ns);
    bool resolve_node(const char *path, size_t *idx_out) const;

    std::unique_ptr<unionfs_backends::BlockImagePort> port_;
    mutable std::mutex mu_;
    bool loaded_ = false;
    std::string last_error_;
    std::string compression_ = "none";

    // Decompressed storage for compressed tarballs (only one active):
    bool use_mem_buf_ = false;
    std::vector<uint8_t> mem_buf_;
    FILE *spill_file_ = nullptr;
    uint64_t spill_size_ = 0;

    std::vector<Node> nodes_; // nodes_[0] is root "/"
};

} // namespace tar_backend
