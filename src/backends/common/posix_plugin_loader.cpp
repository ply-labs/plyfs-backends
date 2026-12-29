#include "posix_plugin_loader.h"

#ifndef _WIN32
#include <dirent.h>
#include <dlfcn.h>
#include <limits.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <set>

namespace unionfs_backends {
namespace {

struct LoadedPlugin {
    void *dl_handle = nullptr;
    const PlyfsPosixPluginDescriptor *desc = nullptr;
    std::string path;
    std::string name;
    std::vector<std::string> formats;
};

std::string to_lower(std::string s) {
    for (char &c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

std::vector<std::string> split_csv_lower(const char *csv) {
    std::vector<std::string> out;
    if (!csv) return out;
    std::string s(csv);
    size_t pos = 0;
    while (pos < s.size()) {
        size_t comma = s.find(',', pos);
        if (comma == std::string::npos) comma = s.size();
        std::string tok = s.substr(pos, comma - pos);
        pos = comma + 1;
        while (!tok.empty() && std::isspace(static_cast<unsigned char>(tok.front()))) tok.erase(tok.begin());
        while (!tok.empty() && std::isspace(static_cast<unsigned char>(tok.back()))) tok.pop_back();
        if (!tok.empty()) out.push_back(to_lower(std::move(tok)));
    }
    return out;
}

std::vector<std::string> collect_search_dirs() {
    std::vector<std::string> dirs;
#ifndef _WIN32
    if (const char *env = std::getenv("PLYFS_PLUGIN_DIR")) {
        std::string s(env);
        size_t pos = 0;
        while (pos < s.size()) {
            size_t col = s.find(':', pos);
            if (col == std::string::npos) col = s.size();
            std::string d = s.substr(pos, col - pos);
            pos = col + 1;
            if (!d.empty()) dirs.push_back(std::move(d));
        }
    }
    char exe_buf[PATH_MAX]{};
    const ssize_t n = ::readlink("/proc/self/exe", exe_buf, sizeof(exe_buf) - 1);
    if (n > 0) {
        std::string exe(exe_buf, static_cast<size_t>(n));
        const size_t slash = exe.rfind('/');
        if (slash != std::string::npos) {
            dirs.push_back(exe.substr(0, slash) + "/plugins");
        }
    }
    if (const char *home = std::getenv("HOME")) {
        if (home[0] != '\0') {
            dirs.push_back(std::string(home) + "/.local/lib/plyfs/plugins");
        }
    }
    dirs.push_back("/usr/local/lib/plyfs/plugins");
    dirs.push_back("/usr/lib/plyfs/plugins");
#endif
    return dirs;
}

bool has_shared_lib_ext(const std::string &name) noexcept {
#ifdef __APPLE__
    constexpr const char *kExt = ".dylib";
#else
    constexpr const char *kExt = ".so";
#endif
    const size_t ext_len = std::strlen(kExt);
    return name.size() > ext_len &&
           name.compare(name.size() - ext_len, ext_len, kExt) == 0;
}

class PluginRegistry {
public:
    static PluginRegistry &instance() {
        static PluginRegistry reg;
        return reg;
    }

    void ensure_loaded_locked() {
        if (initialized_) return;
        initialized_ = true;
        scan_locked();
    }

    void reload() {
        std::lock_guard<std::mutex> lk(mu_);
        // Note: intentionally keep previously dlopen'd handles alive so live PosixFsOps
        // instances remain valid; only append newly discovered plugins.
        initialized_ = true;
        scan_locked();
    }

    std::vector<LoadedPosixPluginInfo> list() {
        std::lock_guard<std::mutex> lk(mu_);
        ensure_loaded_locked();
        std::vector<LoadedPosixPluginInfo> out;
        out.reserve(plugins_.size());
        for (const auto &p : plugins_) {
            out.push_back(LoadedPosixPluginInfo{p.name, p.path, p.formats});
        }
        return out;
    }

    bool supports_format(const std::string &hint_lower) {
        if (hint_lower.empty()) return false;
        std::lock_guard<std::mutex> lk(mu_);
        ensure_loaded_locked();
        for (const auto &p : plugins_) {
            if (std::find(p.formats.begin(), p.formats.end(), hint_lower) != p.formats.end()) {
                return true;
            }
        }
        return false;
    }

    std::unique_ptr<plyfs::PosixFsOps> open_matching(
        const std::string &spec_utf8,
        const std::string &format_hint,
        bool readonly,
        const uint8_t *head,
        size_t head_len,
        std::string *detected_format_out,
        std::string *error_out) {
        std::lock_guard<std::mutex> lk(mu_);
        ensure_loaded_locked();
        if (plugins_.empty()) return nullptr;

        const std::string hint_low = to_lower(format_hint);
        const bool has_explicit_hint =
            !hint_low.empty() && hint_low != "auto" && hint_low != "image";

        for (const auto &p : plugins_) {
            bool match = false;
            std::string matched_fmt = p.formats.empty() ? p.name : p.formats.front();
            if (has_explicit_hint) {
                if (std::find(p.formats.begin(), p.formats.end(), hint_low) != p.formats.end() ||
                    to_lower(p.name) == hint_low) {
                    match = true;
                    matched_fmt = hint_low;
                }
            } else if (p.desc && p.desc->probe) {
                match = p.desc->probe(spec_utf8.c_str(), head, head_len);
            }
            if (!match || !p.desc || !p.desc->open_fs) continue;

            char err_buf[512]{};
            plyfs::PosixFsOps *raw = p.desc->open_fs(
                spec_utf8.c_str(),
                has_explicit_hint ? hint_low.c_str() : matched_fmt.c_str(),
                readonly,
                err_buf,
                sizeof(err_buf));
            if (raw) {
                if (detected_format_out) *detected_format_out = matched_fmt;
                return std::unique_ptr<plyfs::PosixFsOps>(raw);
            }
            if (has_explicit_hint) {
                if (error_out) {
                    *error_out = err_buf[0] ? std::string(err_buf)
                                            : ("plugin '" + p.name + "' failed to open image");
                }
                return nullptr;
            }
        }
        return nullptr;
    }

private:
    void scan_locked() {
#ifndef _WIN32
        const auto dirs = collect_search_dirs();
        for (const auto &dir_path : dirs) {
            DIR *dp = ::opendir(dir_path.c_str());
            if (!dp) continue;
            std::vector<std::string> files;
            while (struct dirent *ent = ::readdir(dp)) {
                const std::string fn(ent->d_name);
                if (has_shared_lib_ext(fn)) {
                    files.push_back(dir_path + "/" + fn);
                }
            }
            ::closedir(dp);
            std::sort(files.begin(), files.end());

            for (const auto &full_path : files) {
                if (loaded_paths_.count(full_path) != 0) continue;
                void *h = ::dlopen(full_path.c_str(), RTLD_LAZY | RTLD_LOCAL);
                if (!h) continue;
                auto entry = reinterpret_cast<PlyfsPosixPluginEntryFn>(
                    ::dlsym(h, "plyfs_posix_plugin_v1"));
                if (!entry) {
                    ::dlclose(h);
                    continue;
                }
                const PlyfsPosixPluginDescriptor *desc = entry();
                if (!desc ||
                    desc->abi_version != kPlyfsPosixPluginAbiVersion ||
                    desc->struct_size < sizeof(PlyfsPosixPluginDescriptor) ||
                    !desc->name || !desc->name[0] || !desc->open_fs) {
                    ::dlclose(h);
                    continue;
                }
                LoadedPlugin lp;
                lp.dl_handle = h;
                lp.desc = desc;
                lp.path = full_path;
                lp.name = desc->name;
                lp.formats = split_csv_lower(desc->format_names);
                loaded_paths_.insert(full_path);
                plugins_.push_back(std::move(lp));
            }
        }
#endif
    }

    std::mutex mu_;
    bool initialized_ = false;
    std::set<std::string> loaded_paths_;
    std::vector<LoadedPlugin> plugins_;
};

} // namespace

void reload_posix_plugins() {
    PluginRegistry::instance().reload();
}

std::vector<LoadedPosixPluginInfo> list_loaded_posix_plugins() {
    return PluginRegistry::instance().list();
}

bool is_plugin_supported_format(const std::string &hint_lower) {
    return PluginRegistry::instance().supports_format(to_lower(hint_lower));
}

std::unique_ptr<plyfs::PosixFsOps> open_via_posix_plugins(
    const std::string &spec_utf8,
    const std::string &format_hint,
    bool readonly,
    const uint8_t *head,
    size_t head_len,
    std::string *detected_format_out,
    std::string *error_out) {
    return PluginRegistry::instance().open_matching(
        spec_utf8, format_hint, readonly, head, head_len, detected_format_out, error_out);
}

} // namespace unionfs_backends
