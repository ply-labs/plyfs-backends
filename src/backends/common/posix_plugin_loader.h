#pragma once

/**
 * @file posix_plugin_loader.h
 * @brief Dynamic `.so` / `.dylib` external backend plugin discovery & loading on POSIX.
 *
 * External plugins export a single C symbol:
 *   extern "C" const unionfs_backends::PlyfsPosixPluginDescriptor *plyfs_posix_plugin_v1(void);
 *
 * Search order (lazy, scanned once, thread-safe):
 *   1. $PLYFS_PLUGIN_DIR (colon-separated paths)
 *   2. <executable_dir>/plugins
 *   3. $HOME/.local/lib/plyfs/plugins
 *   4. /usr/local/lib/plyfs/plugins
 *   5. /usr/lib/plyfs/plugins
 */

#include "vfsbridge/posix_backend_adapter.h"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace unionfs_backends {

constexpr uint32_t kPlyfsPosixPluginAbiVersion = 1u;

struct PlyfsPosixPluginDescriptor {
    uint32_t struct_size;
    uint32_t abi_version;
    const char *name;          // Unique plugin identifier (e.g. "myfs")
    const char *format_names;  // Comma-separated lowercase format hints (e.g. "myfs,mfs")
    bool (*probe)(const char *spec_utf8, const uint8_t *head, size_t head_len);
    plyfs::PosixFsOps *(*open_fs)(const char *spec_utf8,
                                  const char *format_hint,
                                  bool readonly,
                                  char *err_buf,
                                  size_t err_cap);
};

using PlyfsPosixPluginEntryFn = const PlyfsPosixPluginDescriptor *(*)();

struct LoadedPosixPluginInfo {
    std::string name;
    std::string path;
    std::vector<std::string> formats;
};

/// Rescan plugin directories (called automatically on first lookup; can also be invoked
/// explicitly in tests after setting PLYFS_PLUGIN_DIR).
void reload_posix_plugins();

/// Returns metadata of all currently loaded external `.so`/`.dylib` plugins.
std::vector<LoadedPosixPluginInfo> list_loaded_posix_plugins();

/// Returns true if any loaded plugin advertises `hint_lower`.
bool is_plugin_supported_format(const std::string &hint_lower);

/// Attempts to open `spec_utf8` using a matching external plugin (either by explicit
/// `format_hint` or by calling each plugin's `probe` callback with `head`/`head_len`).
std::unique_ptr<plyfs::PosixFsOps> open_via_posix_plugins(
    const std::string &spec_utf8,
    const std::string &format_hint,
    bool readonly,
    const uint8_t *head,
    size_t head_len,
    std::string *detected_format_out,
    std::string *error_out);

} // namespace unionfs_backends
