#include "torrent_fs.h"

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <map>
#include <set>

namespace unionfs_backends {
namespace torrent_backend {

namespace {

// ------------------------------------------------------------------
// Minimal pure-MIT bounded Bencode decoder (BEP-3 / BEP-52)
// ------------------------------------------------------------------
struct BVal {
    enum class Kind { Int, Bytes, List, Dict };
    Kind kind = Kind::Int;
    int64_t int_val = 0;
    std::string bytes_val;
    std::vector<BVal> list_val;
    std::map<std::string, BVal> dict_val;

    const BVal *get(const char *key) const {
        if (kind != Kind::Dict) return nullptr;
        auto it = dict_val.find(key);
        return it == dict_val.end() ? nullptr : &it->second;
    }
};

class BencodeDecoder {
public:
    BencodeDecoder(const uint8_t *data, size_t size) : data_(data), size_(size) {}

    bool decode(BVal *out) {
        if (!parse_val(out, 0)) return false;
        return pos_ <= size_;
    }

private:
    bool parse_val(BVal *out, int depth) {
        if (depth > 32 || pos_ >= size_) return false;
        const uint8_t c = data_[pos_];
        if (c == 'i') return parse_int(out);
        if (c == 'l') return parse_list(out, depth + 1);
        if (c == 'd') return parse_dict(out, depth + 1);
        if (c >= '0' && c <= '9') return parse_bytes(out);
        return false;
    }

    bool parse_int(BVal *out) {
        ++pos_; // skip 'i'
        if (pos_ >= size_) return false;
        bool neg = false;
        if (data_[pos_] == '-') {
            neg = true;
            ++pos_;
        }
        if (pos_ >= size_ || data_[pos_] < '0' || data_[pos_] > '9') return false;
        uint64_t acc = 0;
        while (pos_ < size_ && data_[pos_] >= '0' && data_[pos_] <= '9') {
            acc = acc * 10u + static_cast<uint64_t>(data_[pos_] - '0');
            ++pos_;
        }
        if (pos_ >= size_ || data_[pos_] != 'e') return false;
        ++pos_;
        out->kind = BVal::Kind::Int;
        out->int_val = neg ? -static_cast<int64_t>(acc) : static_cast<int64_t>(acc);
        return true;
    }

    bool parse_bytes(BVal *out) {
        uint64_t len = 0;
        while (pos_ < size_ && data_[pos_] >= '0' && data_[pos_] <= '9') {
            len = len * 10u + static_cast<uint64_t>(data_[pos_] - '0');
            if (len > size_) return false;
            ++pos_;
        }
        if (pos_ >= size_ || data_[pos_] != ':') return false;
        ++pos_;
        if (len > size_ - pos_) return false;
        out->kind = BVal::Kind::Bytes;
        out->bytes_val.assign(reinterpret_cast<const char *>(data_ + pos_), static_cast<size_t>(len));
        pos_ += static_cast<size_t>(len);
        return true;
    }

    bool parse_list(BVal *out, int depth) {
        ++pos_; // skip 'l'
        out->kind = BVal::Kind::List;
        out->list_val.clear();
        while (pos_ < size_ && data_[pos_] != 'e') {
            BVal elem;
            if (!parse_val(&elem, depth)) return false;
            out->list_val.push_back(std::move(elem));
            if (out->list_val.size() > 262144u) return false;
        }
        if (pos_ >= size_ || data_[pos_] != 'e') return false;
        ++pos_;
        return true;
    }

    bool parse_dict(BVal *out, int depth) {
        ++pos_; // skip 'd'
        out->kind = BVal::Kind::Dict;
        out->dict_val.clear();
        while (pos_ < size_ && data_[pos_] != 'e') {
            BVal key;
            if (!parse_bytes(&key)) return false;
            BVal val;
            if (!parse_val(&val, depth)) return false;
            out->dict_val[std::move(key.bytes_val)] = std::move(val);
            if (out->dict_val.size() > 262144u) return false;
        }
        if (pos_ >= size_ || data_[pos_] != 'e') return false;
        ++pos_;
        return true;
    }

    const uint8_t *data_ = nullptr;
    size_t size_ = 0;
    size_t pos_ = 0;
};

bool is_safe_component(const std::string &c) noexcept {
    if (c.empty() || c == "." || c == "..") return false;
    for (unsigned char ch : c) {
        if (ch == '/' || ch == '\\' || ch == '\0') return false;
    }
    return true;
}

std::string bytes_to_hex(const std::string &raw) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(raw.size() * 2u);
    for (unsigned char b : raw) {
        out.push_back(kHex[(b >> 4) & 0xFu]);
        out.push_back(kHex[b & 0xFu]);
    }
    return out;
}

void walk_v2_file_tree(const BVal &node,
                       const std::string &prefix,
                       TorrentMetadata *meta,
                       uint64_t *running_offset) {
    if (node.kind != BVal::Kind::Dict) return;
    for (const auto &kv : node.dict_val) {
        if (kv.first.empty() && kv.second.kind == BVal::Kind::Dict) {
            // Leaf file entry: {"": {"length": N, "pieces root": <32B>}}
            const BVal *len_v = kv.second.get("length");
            if (!len_v || len_v->kind != BVal::Kind::Int || len_v->int_val < 0) continue;
            TorrentFileEntry entry;
            entry.rel_path = prefix;
            entry.length = static_cast<uint64_t>(len_v->int_val);
            entry.torrent_offset = *running_offset;
            entry.is_v2_entry = true;
            if (const BVal *pr = kv.second.get("pieces root");
                pr && pr->kind == BVal::Kind::Bytes && pr->bytes_val.size() == 32u) {
                entry.pieces_root_hex = bytes_to_hex(pr->bytes_val);
            }
            *running_offset += entry.length;
            meta->total_length += entry.length;
            meta->files.push_back(std::move(entry));
        } else if (is_safe_component(kv.first) && kv.second.kind == BVal::Kind::Dict) {
            const std::string next = prefix.empty() ? kv.first : (prefix + "/" + kv.first);
            walk_v2_file_tree(kv.second, next, meta, running_offset);
        }
    }
}

std::wstring utf8_to_wstring(const std::string &s) {
    std::wstring out;
    out.reserve(s.size());
    for (unsigned char c : s) {
        out.push_back(static_cast<wchar_t>(c));
    }
    return out;
}

std::string url_encode_rel_path(const std::string &rel) {
    static constexpr char kHex[] = "0123456789ABCDEF";
    std::string out;
    out.reserve(rel.size());
    for (unsigned char c : rel) {
        const bool safe = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                          (c >= '0' && c <= '9') || c == '/' || c == '-' ||
                          c == '_' || c == '.' || c == '~';
        if (safe) {
            out.push_back(static_cast<char>(c));
        } else {
            out.push_back('%');
            out.push_back(kHex[(c >> 4) & 0xFu]);
            out.push_back(kHex[c & 0xFu]);
        }
    }
    return out;
}

// ------------------------------------------------------------------
// Built-in pure-MIT BEP-19 WebSeed HTTP Range Fetcher (zero disk cache)
// ------------------------------------------------------------------
class WebSeedRangeFetcher final : public TorrentPieceFetcher {
public:
    WebSeedRangeFetcher(TorrentMetadata meta, const TorrentFsOptions &opts)
        : meta_(std::move(meta)), opts_(opts) {
        opts_.http_opts.cache_mode = HttpCacheMode::None;
        opts_.http_opts.fallback_download = false;
        opts_.http_opts.read_timeout_ms = opts.read_timeout_ms;
    }

    const char *transport_name() const noexcept override { return "bep19-webseed"; }

    bool fetch_file_range(const TorrentFileEntry &file,
                          uint64_t file_offset,
                          size_t len,
                          std::vector<uint8_t> *out,
                          std::string *error_out) override {
        if (!out) return false;
        out->clear();
        if (len == 0) return true;
        if (meta_.web_seeds.empty()) {
            if (error_out) *error_out = "torrent has no BEP-19 url-list web seeds (and libtorrent swarm not linked)";
            return false;
        }

        for (const std::string &base : meta_.web_seeds) {
            std::string url = build_bep19_url(base, file);
            auto port = get_or_open_port(url);
            if (!port || !port->is_open()) continue;
            out->resize(len);
            if (port->pread(out->data(), len, file_offset)) {
                return true;
            }
            out->clear();
        }
        if (error_out) *error_out = "BEP-19 WebSeed range fetch failed for " + file.rel_path;
        return false;
    }

private:
    std::string build_bep19_url(const std::string &base, const TorrentFileEntry &file) const {
        if (!meta_.is_multi_file) {
            if (!base.empty() && base.back() == '/') {
                return base + url_encode_rel_path(file.rel_path);
            }
            return base;
        }
        std::string u = base;
        if (!u.empty() && u.back() != '/') u.push_back('/');
        if (!meta_.name.empty()) {
            u += url_encode_rel_path(meta_.name);
            u.push_back('/');
        }
        u += url_encode_rel_path(file.rel_path);
        return u;
    }

    std::shared_ptr<HttpRangeBlockImagePort> get_or_open_port(const std::string &url) {
        std::lock_guard<std::mutex> lk(mu_);
        auto it = ports_.find(url);
        if (it != ports_.end()) return it->second;
        auto port = std::make_shared<HttpRangeBlockImagePort>(utf8_to_wstring(url), opts_.http_opts);
        if (!port->is_open()) return nullptr;
        ports_[url] = port;
        return port;
    }

    TorrentMetadata meta_;
    TorrentFsOptions opts_;
    std::mutex mu_;
    std::unordered_map<std::string, std::shared_ptr<HttpRangeBlockImagePort>> ports_;
};

} // namespace

// ------------------------------------------------------------------
// parse_torrent_metadata
// ------------------------------------------------------------------
bool parse_torrent_metadata(const uint8_t *data,
                            size_t size,
                            TorrentMetadata *out,
                            std::string *error_out) {
    if (!data || size == 0 || !out) {
        if (error_out) *error_out = "empty torrent metadata";
        return false;
    }
    *out = {};
    if (error_out) error_out->clear();

    BVal root;
    BencodeDecoder dec(data, size);
    if (!dec.decode(&root) || root.kind != BVal::Kind::Dict) {
        if (error_out) *error_out = "invalid bencode root dictionary";
        return false;
    }

    if (const BVal *ann = root.get("announce"); ann && ann->kind == BVal::Kind::Bytes) {
        if (!ann->bytes_val.empty()) out->trackers.push_back(ann->bytes_val);
    }
    if (const BVal *ul = root.get("url-list")) {
        if (ul->kind == BVal::Kind::Bytes && !ul->bytes_val.empty()) {
            out->web_seeds.push_back(ul->bytes_val);
        } else if (ul->kind == BVal::Kind::List) {
            for (const auto &item : ul->list_val) {
                if (item.kind == BVal::Kind::Bytes && !item.bytes_val.empty()) {
                    out->web_seeds.push_back(item.bytes_val);
                }
            }
        }
    }

    const BVal *info = root.get("info");
    if (!info || info->kind != BVal::Kind::Dict) {
        if (error_out) *error_out = "torrent missing info dictionary";
        return false;
    }

    const BVal *pl = info->get("piece length");
    if (!pl || pl->kind != BVal::Kind::Int || pl->int_val <= 0 || pl->int_val > (1LL << 28)) {
        if (error_out) *error_out = "torrent missing or invalid piece length";
        return false;
    }
    out->piece_length = static_cast<uint32_t>(pl->int_val);

    if (const BVal *name_v = info->get("name"); name_v && name_v->kind == BVal::Kind::Bytes) {
        out->name = name_v->bytes_val;
    }
    if (const BVal *mv = info->get("meta version"); mv && mv->kind == BVal::Kind::Int && mv->int_val == 2) {
        out->meta_version = 2;
    }

    // Prefer BEP-52 v2 `file tree` if present
    if (const BVal *ft = info->get("file tree"); ft && ft->kind == BVal::Kind::Dict) {
        uint64_t running = 0;
        walk_v2_file_tree(*ft, "", out, &running);
        out->is_multi_file = (out->files.size() > 1u ||
                              (!out->files.empty() && out->files[0].rel_path.find('/') != std::string::npos));
        if (!out->files.empty()) return true;
    }

    // BEP-3 v1 multi-file (`info.files`)
    if (const BVal *files_v = info->get("files"); files_v && files_v->kind == BVal::Kind::List) {
        out->is_multi_file = true;
        uint64_t running = 0;
        for (const auto &f : files_v->list_val) {
            if (f.kind != BVal::Kind::Dict) continue;
            const BVal *len_v = f.get("length");
            const BVal *path_v = f.get("path");
            if (!len_v || len_v->kind != BVal::Kind::Int || len_v->int_val < 0 ||
                !path_v || path_v->kind != BVal::Kind::List || path_v->list_val.empty()) {
                continue;
            }
            std::string rel;
            bool valid = true;
            for (const auto &comp : path_v->list_val) {
                if (comp.kind != BVal::Kind::Bytes || !is_safe_component(comp.bytes_val)) {
                    valid = false;
                    break;
                }
                if (!rel.empty()) rel.push_back('/');
                rel += comp.bytes_val;
            }
            if (!valid || rel.empty()) continue;
            TorrentFileEntry entry;
            entry.rel_path = std::move(rel);
            entry.length = static_cast<uint64_t>(len_v->int_val);
            entry.torrent_offset = running;
            running += entry.length;
            out->total_length += entry.length;
            out->files.push_back(std::move(entry));
        }
        if (out->files.empty()) {
            if (error_out) *error_out = "multi-file torrent has no valid file entries";
            return false;
        }
        return true;
    }

    // BEP-3 v1 single-file (`info.length`)
    const BVal *len_v = info->get("length");
    if (!len_v || len_v->kind != BVal::Kind::Int || len_v->int_val < 0 ||
        !is_safe_component(out->name)) {
        if (error_out) *error_out = "single-file torrent missing valid length or name";
        return false;
    }
    TorrentFileEntry single;
    single.rel_path = out->name;
    single.length = static_cast<uint64_t>(len_v->int_val);
    single.torrent_offset = 0;
    out->total_length = single.length;
    out->is_multi_file = false;
    out->files.push_back(std::move(single));
    return true;
}

// ------------------------------------------------------------------
// PieceRingCache
// ------------------------------------------------------------------
bool PieceRingCache::get(uint64_t piece_index, std::vector<uint8_t> *out) {
    if (!out) return false;
    std::lock_guard<std::mutex> lk(mu_);
    auto it = index_.find(piece_index);
    if (it == index_.end()) return false;
    lru_.splice(lru_.begin(), lru_, it->second);
    *out = it->second->data;
    return true;
}

void PieceRingCache::put(uint64_t piece_index, std::vector<uint8_t> data) {
    std::lock_guard<std::mutex> lk(mu_);
    if (data.size() > max_bytes_) return; // Never exceed RAM budget
    auto existing = index_.find(piece_index);
    if (existing != index_.end()) {
        current_bytes_ -= existing->second->data.size();
        existing->second->data = std::move(data);
        current_bytes_ += existing->second->data.size();
        lru_.splice(lru_.begin(), lru_, existing->second);
    } else {
        const size_t sz = data.size();
        lru_.push_front(Entry{piece_index, std::move(data)});
        index_[piece_index] = lru_.begin();
        current_bytes_ += sz;
    }
    while (current_bytes_ > max_bytes_ && !lru_.empty()) {
        const auto &back = lru_.back();
        current_bytes_ -= back.data.size();
        index_.erase(back.piece_index);
        lru_.pop_back();
        ++evictions_;
    }
}

size_t PieceRingCache::current_bytes() const noexcept {
    std::lock_guard<std::mutex> lk(mu_);
    return current_bytes_;
}

size_t PieceRingCache::cached_pieces() const noexcept {
    std::lock_guard<std::mutex> lk(mu_);
    return lru_.size();
}

uint64_t PieceRingCache::evictions() const noexcept {
    std::lock_guard<std::mutex> lk(mu_);
    return evictions_;
}

// ------------------------------------------------------------------
// TorrentFs
// ------------------------------------------------------------------
TorrentFs::TorrentFs(const std::string &torrent_path_utf8,
                     const TorrentFsOptions &opts,
                     std::unique_ptr<TorrentPieceFetcher> custom_fetcher)
    : torrent_path_(torrent_path_utf8),
      opts_(opts),
      ring_cache_(opts.ring_cache_bytes),
      fetcher_(std::move(custom_fetcher)) {
    std::ifstream ifs(torrent_path_utf8, std::ios::binary | std::ios::ate);
    if (!ifs.is_open()) {
        last_error_ = "failed to open .torrent file: " + torrent_path_utf8;
        return;
    }
    const std::streamsize sz = ifs.tellg();
    if (sz <= 0 || sz > 64 * 1024 * 1024) {
        last_error_ = ".torrent file empty or exceeds 64 MiB safety bound";
        return;
    }
    std::vector<uint8_t> raw(static_cast<size_t>(sz));
    ifs.seekg(0, std::ios::beg);
    if (!ifs.read(reinterpret_cast<char *>(raw.data()), sz)) {
        last_error_ = "failed to read .torrent file";
        return;
    }

    std::string perr;
    if (!parse_torrent_metadata(raw.data(), raw.size(), &meta_, &perr)) {
        last_error_ = perr.empty() ? "invalid .torrent metadata" : perr;
        return;
    }

    if (!fetcher_) {
        fetcher_ = std::make_unique<WebSeedRangeFetcher>(meta_, opts_);
    }

    build_virtual_tree();
    loaded_ = true;
}

std::string TorrentFs::normalize_vfs_path(const char *path) {
    if (!path || path[0] == '\0') return "/";
    std::string s(path);
    std::replace(s.begin(), s.end(), '\\', '/');
    if (s.empty() || s[0] != '/') s.insert(s.begin(), '/');
    while (s.size() > 1u && s.back() == '/') s.pop_back();
    return s;
}

void TorrentFs::build_virtual_tree() {
    dirs_.clear();
    file_by_path_.clear();
    dirs_["/"] = DirNode{};
    std::map<std::string, std::set<std::string>> seen_in_dir;

    for (size_t i = 0; i < meta_.files.size(); ++i) {
        const auto &f = meta_.files[i];
        const std::string full = "/" + f.rel_path;
        file_by_path_[full] = i;

        // Ensure all parent directories exist
        std::string cur_dir = "/";
        size_t pos = 0;
        while (pos < f.rel_path.size()) {
            const size_t slash = f.rel_path.find('/', pos);
            if (slash == std::string::npos) {
                const std::string fname = f.rel_path.substr(pos);
                if (seen_in_dir[cur_dir].insert(fname).second) {
                    plyfs::PosixDirEntry de{};
                    de.name = fname;
                    de.is_dir = false;
                    de.size = f.length;
                    dirs_[cur_dir].entries.push_back(std::move(de));
                }
                break;
            }
            const std::string dname = f.rel_path.substr(pos, slash - pos);
            const std::string next_dir = (cur_dir == "/") ? ("/" + dname) : (cur_dir + "/" + dname);
            if (seen_in_dir[cur_dir].insert(dname).second) {
                plyfs::PosixDirEntry de{};
                de.name = dname;
                de.is_dir = true;
                de.size = 0;
                dirs_[cur_dir].entries.push_back(std::move(de));
            }
            if (dirs_.find(next_dir) == dirs_.end()) {
                dirs_[next_dir] = DirNode{};
            }
            cur_dir = next_dir;
            pos = slash + 1u;
        }
    }
}

std::string TorrentFs::last_error() const {
    std::lock_guard<std::mutex> lk(err_mu_);
    return last_error_;
}

int TorrentFs::stat(const char *path, plyfs::PosixStat *out) {
    if (!loaded_ || !out) return EINVAL;
    const std::string norm = normalize_vfs_path(path);
    *out = {};
    if (dirs_.find(norm) != dirs_.end()) {
        out->is_dir = true;
        out->mode = 0040555;
        out->size = 0;
        return 0;
    }
    auto it = file_by_path_.find(norm);
    if (it != file_by_path_.end()) {
        out->is_dir = false;
        out->mode = 0100444;
        out->size = meta_.files[it->second].length;
        return 0;
    }
    return ENOENT;
}

int TorrentFs::open(const char *path, bool writeable, void **fh_out) {
    if (writeable) return EROFS;
    if (!loaded_ || !fh_out) return EINVAL;
    const std::string norm = normalize_vfs_path(path);
    auto it = file_by_path_.find(norm);
    if (it == file_by_path_.end()) return ENOENT;
    *fh_out = new OpenHandle{it->second};
    return 0;
}

int TorrentFs::create(const char *, uint32_t, void **) { return EROFS; }

int TorrentFs::read(void *fh, void *buf, size_t size, uint64_t offset, size_t *bytes_read) {
    if (!bytes_read) return EINVAL;
    *bytes_read = 0;
    if (!loaded_ || !fh || !buf) return EINVAL;
    const auto *h = static_cast<const OpenHandle *>(fh);
    if (h->file_idx >= meta_.files.size()) return EBADF;
    const auto &file = meta_.files[h->file_idx];
    if (offset >= file.length || size == 0) return 0;

    const size_t to_read = static_cast<size_t>(std::min<uint64_t>(size, file.length - offset));
    const uint64_t chunk_sz = std::max<uint64_t>(meta_.piece_length, 16384u);

    uint8_t *dst = static_cast<uint8_t *>(buf);
    size_t done = 0;
    while (done < to_read) {
        const uint64_t cur_off = offset + done;
        const uint64_t file_piece_idx = cur_off / chunk_sz;
        const uint64_t global_key = (static_cast<uint64_t>(h->file_idx) << 32) | (file_piece_idx & 0xFFFFFFFFULL);
        const uint64_t piece_start = file_piece_idx * chunk_sz;
        const size_t piece_len = static_cast<size_t>(
            std::min<uint64_t>(chunk_sz, file.length - piece_start));

        std::vector<uint8_t> piece_buf;
        if (!ring_cache_.get(global_key, &piece_buf)) {
            std::string ferr;
            if (!fetcher_ || !fetcher_->fetch_file_range(file, piece_start, piece_len, &piece_buf, &ferr)) {
                std::lock_guard<std::mutex> lk(err_mu_);
                last_error_ = ferr.empty() ? "torrent piece fetch failed" : ferr;
                return EIO;
            }
            ring_cache_.put(global_key, piece_buf);
        }

        const size_t intra = static_cast<size_t>(cur_off - piece_start);
        if (intra >= piece_buf.size()) break;
        const size_t take = std::min<size_t>(to_read - done, piece_buf.size() - intra);
        std::memcpy(dst + done, piece_buf.data() + intra, take);
        done += take;
    }

    *bytes_read = done;
    return 0;
}

int TorrentFs::write(void *, const void *, size_t, uint64_t, size_t *) { return EROFS; }

int TorrentFs::close(void *fh) {
    delete static_cast<OpenHandle *>(fh);
    return 0;
}

int TorrentFs::readdir(const char *path, std::vector<plyfs::PosixDirEntry> *out) {
    if (!loaded_ || !out) return EINVAL;
    const std::string norm = normalize_vfs_path(path);
    auto it = dirs_.find(norm);
    if (it == dirs_.end()) return ENOENT;
    *out = it->second.entries;
    return 0;
}

int TorrentFs::mkdir(const char *, uint32_t) { return EROFS; }
int TorrentFs::unlink(const char *) { return EROFS; }
int TorrentFs::rmdir(const char *) { return EROFS; }
int TorrentFs::rename(const char *, const char *) { return EROFS; }

} // namespace torrent_backend
} // namespace unionfs_backends
