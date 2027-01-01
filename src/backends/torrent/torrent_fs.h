#pragma once

/**
 * @file torrent_fs.h
 * @brief Pure-MIT BitTorrent read-only virtual filesystem (`*.torrent` /
 *        BEP-3 v1, BEP-52 v2 `file tree`, and BEP-19 `url-list` WebSeed)
 *        with a bounded pure-memory piece ring buffer (zero disk hydration)
 *        and a pluggable `TorrentPieceFetcher` seam for optional BSD-3-Clause
 *        `libtorrent-rasterbar` P2P swarm acceleration.
 */

#include "vfsbridge/posix_backend_adapter.h"
#include "../common/http_range_port.h"

#include <cstddef>
#include <cstdint>
#include <list>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace unionfs_backends {
namespace torrent_backend {

struct TorrentFileEntry {
    std::string rel_path;        // Normalized relative path, e.g. "dir/video.bin"
    uint64_t length = 0;         // File size in bytes
    uint64_t torrent_offset = 0; // Byte offset in concatenated v1 piece space
    bool is_v2_entry = false;
    std::string pieces_root_hex; // Optional BEP-52 32-byte SHA-256 Merkle root (hex)
};

struct TorrentMetadata {
    std::string name;
    uint32_t piece_length = 0;
    uint64_t total_length = 0;
    uint32_t meta_version = 1; // 1 (BEP-3) or 2 (BEP-52)
    bool is_multi_file = false;
    std::vector<TorrentFileEntry> files;
    std::vector<std::string> web_seeds; // BEP-19 `url-list` HTTP(S) base URLs
    std::vector<std::string> trackers;  // `announce` / `announce-list`
};

/// Parses raw `.torrent` Bencode bytes (BEP-3 v1, BEP-52 v2, BEP-19 `url-list`)
/// into `TorrentMetadata` without touching payload data.
bool parse_torrent_metadata(const uint8_t *data,
                            size_t size,
                            TorrentMetadata *out,
                            std::string *error_out = nullptr);

/// Bounded pure-memory piece ring cache (zero disk writes, strict RAM budget).
class PieceRingCache {
public:
    explicit PieceRingCache(size_t max_bytes = 64u * 1024u * 1024u) noexcept
        : max_bytes_(max_bytes > 0 ? max_bytes : 1024u * 1024u) {}

    bool get(uint64_t piece_index, std::vector<uint8_t> *out);
    void put(uint64_t piece_index, std::vector<uint8_t> data);

    size_t max_bytes() const noexcept { return max_bytes_; }
    size_t current_bytes() const noexcept;
    size_t cached_pieces() const noexcept;
    uint64_t evictions() const noexcept;

private:
    struct Entry {
        uint64_t piece_index = 0;
        std::vector<uint8_t> data;
    };

    size_t max_bytes_ = 64u * 1024u * 1024u;
    mutable std::mutex mu_;
    std::list<Entry> lru_;
    std::unordered_map<uint64_t, std::list<Entry>::iterator> index_;
    size_t current_bytes_ = 0;
    uint64_t evictions_ = 0;
};

/// Pluggable piece-fetching transport interface:
///   - Built-in pure-MIT BEP-19 WebSeed HTTP Range fetcher (`HttpCacheMode::None`)
///   - Optional BSD-3-Clause `libtorrent-rasterbar` P2P swarm fetcher when linked
class TorrentPieceFetcher {
public:
    virtual ~TorrentPieceFetcher() = default;
    virtual const char *transport_name() const noexcept = 0;
    /// Fetches exact bytes `[piece_offset, piece_offset + len)` for a given file
    /// or piece into `out`.
    virtual bool fetch_file_range(const TorrentFileEntry &file,
                                  uint64_t file_offset,
                                  size_t len,
                                  std::vector<uint8_t> *out,
                                  std::string *error_out) = 0;
};

struct TorrentFsOptions {
    size_t ring_cache_bytes = 64u * 1024u * 1024u;
    uint32_t read_timeout_ms = 15000u;
    HttpRangeOptions http_opts{};
};

class TorrentFs final : public plyfs::PosixFsOps {
public:
    /// Opens a local `.torrent` file (or raw metadata) and mounts its virtual
    /// directory tree in memory. Payload bytes are fetched lazily into the
    /// bounded pure-memory `PieceRingCache` (zero disk cache).
    explicit TorrentFs(const std::string &torrent_path_utf8,
                       const TorrentFsOptions &opts = {},
                       std::unique_ptr<TorrentPieceFetcher> custom_fetcher = nullptr);
    ~TorrentFs() override = default;

    bool is_loaded() const noexcept { return loaded_; }
    std::string last_error() const;
    const TorrentMetadata &metadata() const noexcept { return meta_; }
    const PieceRingCache &ring_cache() const noexcept { return ring_cache_; }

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
    std::string root_utf8() const override { return torrent_path_; }

private:
    struct DirNode {
        std::vector<plyfs::PosixDirEntry> entries;
    };

    struct OpenHandle {
        size_t file_idx = 0;
    };

    void build_virtual_tree();
    static std::string normalize_vfs_path(const char *path);

    std::string torrent_path_;
    TorrentFsOptions opts_;
    TorrentMetadata meta_;
    PieceRingCache ring_cache_;
    std::unique_ptr<TorrentPieceFetcher> fetcher_;
    std::unordered_map<std::string, size_t> file_by_path_;
    std::unordered_map<std::string, DirNode> dirs_;
    bool loaded_ = false;
    mutable std::mutex err_mu_;
    mutable std::string last_error_;
};

} // namespace torrent_backend
} // namespace unionfs_backends
