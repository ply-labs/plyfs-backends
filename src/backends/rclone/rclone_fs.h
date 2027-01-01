#pragma once

/**
 * @file rclone_fs.h
 * @brief Pure-MIT rclone remote backend (`rclone://<remote>/<path>` or
 *        `rclone://<:backend:>/<path>`) backed by a supervised loopback
 *        `rclone serve webdav --read-only --vfs-cache-mode off --buffer-size 0`
 *        process bridged through PlyFS's pure-MIT WebDavFs (zero disk hydration).
 */

#include "vfsbridge/posix_backend_adapter.h"
#include "../common/http_range_port.h"

#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace unionfs_backends {

namespace webdav_backend {
class WebDavFs;
}

namespace rclone_backend {

struct RcloneUriSpec {
    /// Target remote specification passed directly to `rclone serve webdav`,
    /// e.g. `"gdrive:Movies/2026"` or `":local:/path/to/dir"`.
    std::string remote_target;
    /// Optional explicit rclone config file (`?config=...` or `PLYFS_RCLONE_CONFIG`).
    std::string config_path;
    /// Optional custom rclone executable path (`PLYFS_RCLONE_BIN`, default `"rclone"` / `"rclone.exe"`).
    std::string rclone_bin;
    /// True if using on-the-fly `:backend:` syntax (defaults to `--config /dev/null`
    /// or `--config NUL` on Windows when `config_path` is empty so host rclone.conf is not required).
    bool is_on_the_fly_backend = false;
};

/// Returns true if `spec_utf8` starts with `rclone://` (case-insensitive).
bool is_rclone_uri(const std::string &spec_utf8) noexcept;

/// Parses `rclone://<remote>/<path>[?config=<path>]` or
/// `rclone://:<backend>:<path>[?config=<path>]` into an `RcloneUriSpec`.
bool parse_rclone_uri(const std::string &spec_utf8,
                      RcloneUriSpec *out,
                      std::string *error_out = nullptr);

class RcloneFs final : public plyfs::PosixFsOps {
public:
    explicit RcloneFs(const std::string &uri_utf8,
                      bool read_only = true,
                      const HttpRangeOptions *http_opts = nullptr);
    ~RcloneFs() override;

    RcloneFs(const RcloneFs &) = delete;
    RcloneFs &operator=(const RcloneFs &) = delete;

    bool is_loaded() const noexcept { return loaded_; }
    std::string last_error() const;
    const std::string &remote_target() const noexcept { return spec_.remote_target; }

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
    bool is_readonly() const override { return true; }
    std::string root_utf8() const override { return uri_utf8_; }

private:
    void stop_child() noexcept;

    std::string uri_utf8_;
    RcloneUriSpec spec_;
    std::unique_ptr<webdav_backend::WebDavFs> inner_;
#if defined(_WIN32)
    void *child_proc_ = nullptr;
    void *child_job_ = nullptr;
#else
    int64_t child_pid_ = -1;
#endif
    bool loaded_ = false;
    mutable std::mutex err_mu_;
    mutable std::string last_error_;
};

} // namespace rclone_backend
} // namespace unionfs_backends
