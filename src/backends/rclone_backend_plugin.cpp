/**
 * @file rclone_backend_plugin.cpp
 * @brief rclone-backend.dll plugin — Pure MIT supervised rclone WebDAV bridge
 *        backend (`rclone://<remote>/<path>` or `rclone://:<backend>:<path>`).
 */

#include "rclone/rclone_fs.h"
#include "vfsbridge/posix_backend_adapter.h"
#include "vfsbridge/vfsbridge.h"

#include <cstdio>
#include <memory>
#include <string>

#ifdef _WIN32
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  include <windows.h>
#endif

namespace {

std::string wide_to_utf8(const std::wstring &w) {
    if (w.empty()) return {};
#ifdef _WIN32
    int len = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()),
                                  nullptr, 0, nullptr, nullptr);
    if (len <= 0) return {};
    std::string out(static_cast<size_t>(len), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()),
                        &out[0], len, nullptr, nullptr);
    return out;
#else
    return std::string(w.begin(), w.end());
#endif
}

std::unique_ptr<Backend> create_rclone_backend(const std::wstring &path) {
    const std::string uri = wide_to_utf8(path);
    auto fs = std::make_unique<unionfs_backends::rclone_backend::RcloneFs>(uri, true, nullptr);
    if (!fs->is_loaded()) {
        std::fprintf(stderr, "rclone-backend: open failed: %s\n", fs->last_error().c_str());
        return nullptr;
    }
    return std::make_unique<plyfs::PosixBackendAdapter>(std::move(fs));
}

bool probe_rclone_uri(const std::wstring &path) {
    return unionfs_backends::rclone_backend::is_rclone_uri(wide_to_utf8(path));
}

} // namespace

VFSBRIDGE_EXPORT_PLUGIN_ABI()

extern "C" __declspec(dllexport) void vfsbridge_plugin_init() {
    BackendDescriptor desc;
    desc.name = "rclone";
    desc.plugin_dll = L"rclone-backend.dll";
    desc.capabilities = BACKEND_CAP_READONLY | BACKEND_CAP_REMOTE_RCLONE;
    desc.creator = create_rclone_backend;
    desc.probe_path = probe_rclone_uri;
    desc.extensions = {};
    desc.probe_tier = ProbeTier::Transport;
    desc.probe_priority = 220;
    BackendRegistry::instance().register_backend(std::move(desc));
}
