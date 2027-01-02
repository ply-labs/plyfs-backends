#pragma once

/**
 * @file posix_image_extract.h
 * @brief RFC #1438 Phase R1: Driverless HTTP Range / Local ISO/UDF/WIM minimal asset extractor (Pure MIT).
 */

#include <cstdint>
#include <string>
#include <vector>

namespace unionfs_backends {

struct PosixExtractItem {
    std::string inner_path;
    std::string output_path;
};

struct PosixExtractItemResult {
    std::string inner_path;
    std::string resolved_path;
    std::string output_path;
    uint64_t bytes_written = 0;
    std::string sha256_hex;
};

struct PosixExtractRequest {
    std::string source_spec;
    std::string nested_image_path; // Optional: e.g. "sources/install.wim" inside an ISO/UDF
    uint32_t wim_img_idx = 1u;     // 1-based WIM image index (used for direct or nested WIM)
    std::string format_hint;
    std::string nested_format_hint;
    std::vector<PosixExtractItem> items;
    bool allow_remote = false;     // Fail-closed: http(s):// requires explicit opt-in
    std::string cache_dir;         // Optional L2 sparse cache dir for HTTP Range reuse (0 B warm extract)
    uint32_t http_block_size = 64u * 1024u;
};

struct PosixExtractResult {
    bool ok = false;
    std::string error;
    std::string outer_format;
    std::string inner_format;
    bool is_remote = false;
    uint64_t total_bytes_written = 0;
    uint64_t range_requests = 0;
    uint64_t network_bytes_downloaded = 0;
    uint64_t cache_hits = 0;
    uint64_t l1_cache_hits = 0;
    uint64_t l2_cache_hits = 0;
    double elapsed_ms = 0.0;
    std::vector<PosixExtractItemResult> files;
};

/// Validate and normalize an archive-internal relative path (rejects `..`, drive letters, NUL).
bool normalize_extract_inner_path(const std::string &raw,
                                  std::string *norm_out,
                                  std::string *error_out);

/// Extract one or more files from a local or HTTP Range image (with optional nested WIM/container).
PosixExtractResult extract_from_posix_image(const PosixExtractRequest &req);

} // namespace unionfs_backends
