/**
 * @file torrent_backend_plugin.cpp
 * @brief torrent-backend.dll plugin — Pure MIT read-only BitTorrent (.torrent
 *        BEP-3/BEP-52 + BEP-19 WebSeed) virtual filesystem backend with bounded
 *        pure-memory PieceRingCache (zero disk hydration).
 */

#include "torrent/torrent_fs.h"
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

bool has_torrent_suffix(const std::wstring &path) {
    if (path.size() <= 8) return false;
#ifdef _WIN32
    return _wcsicmp(path.c_str() + (path.size() - 8), L".torrent") == 0;
#else
    const std::wstring tail = path.substr(path.size() - 8);
    return tail == L".torrent" || tail == L".TORRENT";
#endif
}

bool is_torrent_uri_w(const std::wstring &path) {
#ifdef _WIN32
    return (path.size() >= 10 && _wcsnicmp(path.c_str(), L"torrent://", 10) == 0) ||
           (path.size() >= 7 && _wcsnicmp(path.c_str(), L"magnet:", 7) == 0);
#else
    return path.rfind(L"torrent://", 0) == 0 || path.rfind(L"magnet:", 0) == 0;
#endif
}

std::unique_ptr<Backend> create_torrent_backend(const std::wstring &path) {
    std::string spec = wide_to_utf8(path);
    if (spec.size() >= 10 &&
        (spec.compare(0, 10, "torrent://") == 0 || spec.compare(0, 10, "TORRENT://") == 0)) {
        spec = spec.substr(10);
    }
    auto fs = std::make_unique<unionfs_backends::torrent_backend::TorrentFs>(spec);
    if (!fs->is_loaded()) {
        std::fprintf(stderr, "torrent-backend: open failed: %s\n", fs->last_error().c_str());
        return nullptr;
    }
    return std::make_unique<plyfs::PosixBackendAdapter>(std::move(fs));
}

bool probe_torrent_path(const std::wstring &path) {
    return has_torrent_suffix(path) || is_torrent_uri_w(path);
}

} // namespace

VFSBRIDGE_EXPORT_PLUGIN_ABI()

extern "C" __declspec(dllexport) void vfsbridge_plugin_init() {
    BackendDescriptor desc;
    desc.name = "torrent";
    desc.plugin_dll = L"torrent-backend.dll";
    desc.capabilities = BACKEND_CAP_READONLY | BACKEND_CAP_REMOTE_P2P;
    desc.creator = create_torrent_backend;
    desc.probe_path = probe_torrent_path;
    desc.extensions = {L".torrent"};
    desc.probe_tier = ProbeTier::Transport;
    desc.probe_priority = 215;
    BackendRegistry::instance().register_backend(std::move(desc));
}
