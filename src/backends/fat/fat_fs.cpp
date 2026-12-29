#include "fat_fs.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <cerrno>
#include <cstring>
#include <ctime>
#include <sys/stat.h>

namespace fat_backend {
namespace {

constexpr uint8_t kAttrVolumeId = 0x08;
constexpr uint8_t kAttrDirectory = 0x10;
constexpr uint8_t kAttrLfn = 0x0F;
constexpr uint32_t kMaxDirBytes = 64u * 1024u * 1024u;

inline uint16_t rd16_le(const uint8_t *p) noexcept {
    return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}

inline uint32_t rd32_le(const uint8_t *p) noexcept {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

uint8_t sfn_checksum(const uint8_t *sfn11) noexcept {
    uint8_t sum = 0;
    for (int i = 0; i < 11; ++i) {
        sum = static_cast<uint8_t>(((sum & 1u) ? 0x80u : 0u) + (sum >> 1u) + sfn11[i]);
    }
    return sum;
}

void append_utf8(std::string &out, uint32_t cp) {
    if (cp <= 0x7Fu) {
        out.push_back(static_cast<char>(cp));
    } else if (cp <= 0x7FFu) {
        out.push_back(static_cast<char>(0xC0u | (cp >> 6)));
        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else if (cp <= 0xFFFFu) {
        out.push_back(static_cast<char>(0xE0u | (cp >> 12)));
        out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else if (cp <= 0x10FFFFu) {
        out.push_back(static_cast<char>(0xF0u | (cp >> 18)));
        out.push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
        out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    }
}

std::string utf16_vec_to_utf8(const std::vector<uint16_t> &u16) {
    std::string out;
    out.reserve(u16.size());
    for (size_t i = 0; i < u16.size(); ++i) {
        uint32_t cp = u16[i];
        if (cp == 0 || cp == 0xFFFFu) break;
        if (cp >= 0xD800u && cp <= 0xDBFFu && i + 1 < u16.size()) {
            const uint32_t lo = u16[i + 1];
            if (lo >= 0xDC00u && lo <= 0xDFFFu) {
                cp = 0x10000u + (((cp - 0xD800u) << 10) | (lo - 0xDC00u));
                ++i;
            }
        }
        append_utf8(out, cp);
    }
    return out;
}

std::string decode_sfn_utf8(const uint8_t *sfn11, uint8_t nt_res) {
    auto trim_end = [](const uint8_t *p, size_t n) -> size_t {
        while (n > 0 && p[n - 1] == ' ') --n;
        return n;
    };
    const size_t base_len = trim_end(sfn11, 8);
    const size_t ext_len = trim_end(sfn11 + 8, 3);
    const bool base_lower = (nt_res & 0x08u) != 0;
    const bool ext_lower = (nt_res & 0x10u) != 0;

    std::string out;
    out.reserve(base_len + (ext_len ? 1 + ext_len : 0));
    for (size_t i = 0; i < base_len; ++i) {
        uint8_t ch = sfn11[i];
        if (i == 0 && ch == 0x05u) ch = 0xE5u;
        if (base_lower && ch >= 'A' && ch <= 'Z') ch = static_cast<uint8_t>(ch - 'A' + 'a');
        out.push_back(static_cast<char>(ch));
    }
    if (ext_len > 0) {
        out.push_back('.');
        for (size_t i = 0; i < ext_len; ++i) {
            uint8_t ch = sfn11[8 + i];
            if (ext_lower && ch >= 'A' && ch <= 'Z') ch = static_cast<uint8_t>(ch - 'A' + 'a');
            out.push_back(static_cast<char>(ch));
        }
    }
    return out;
}

int64_t dos_datetime_to_unix_ns(uint16_t date, uint16_t time) noexcept {
    if (date == 0) return 0;
    struct tm t{};
    t.tm_year = 80 + static_cast<int>((date >> 9) & 0x7Fu);
    t.tm_mon = static_cast<int>(((date >> 5) & 0x0Fu)) - 1;
    t.tm_mday = static_cast<int>(date & 0x1Fu);
    t.tm_hour = static_cast<int>((time >> 11) & 0x1Fu);
    t.tm_min = static_cast<int>((time >> 5) & 0x3Fu);
    t.tm_sec = static_cast<int>((time & 0x1Fu) * 2);
    if (t.tm_mon < 0 || t.tm_mon > 11 || t.tm_mday < 1 || t.tm_mday > 31) return 0;
#if defined(_WIN32)
    const time_t sec = _mkgmtime(&t);
#else
    const time_t sec = timegm(&t);
#endif
    if (sec < 0) return 0;
    return static_cast<int64_t>(sec) * 1000000000LL;
}

bool eq_ascii_ci(const std::string &a, const std::string &b) noexcept {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
        const unsigned char ca = static_cast<unsigned char>(a[i]);
        const unsigned char cb = static_cast<unsigned char>(b[i]);
        if (ca == cb) continue;
        if (ca < 0x80u && cb < 0x80u && std::tolower(ca) == std::tolower(cb)) continue;
        return false;
    }
    return true;
}

bool parse_bpb_header(const uint8_t *bpb,
                      uint64_t port_size,
                      uint32_t *bps_out,
                      uint32_t *spc_out,
                      uint32_t *rsvd_out,
                      uint32_t *nfats_out,
                      uint32_t *root_ent_out,
                      uint32_t *fat_sz_out,
                      uint32_t *tot_sec_out,
                      uint32_t *root_clus_out,
                      uint32_t *data_clus_out,
                      uint32_t *first_data_out,
                      uint32_t *root_dir_sec_out) noexcept {
    if (port_size < 512u) return false;
    if (bpb[510] != 0x55u || bpb[511] != 0xAAu) return false;
    // Reject exFAT and NTFS boot sectors explicitly
    if (std::memcmp(bpb + 3, "EXFAT   ", 8) == 0) return false;
    if (std::memcmp(bpb + 3, "NTFS    ", 8) == 0) return false;
    // Valid x86 jump instruction in FAT BPB
    if (!(bpb[0] == 0xEBu || bpb[0] == 0xE9u || bpb[0] == 0xE8u)) return false;

    const uint32_t bps = rd16_le(bpb + 11);
    if (bps != 512u && bps != 1024u && bps != 2048u && bps != 4096u) return false;

    const uint32_t spc = bpb[13];
    if (spc == 0 || (spc & (spc - 1u)) != 0 || spc > 128u) return false;

    const uint32_t rsvd = rd16_le(bpb + 14);
    const uint32_t nfats = bpb[16];
    if (rsvd == 0 || nfats == 0 || nfats > 4u) return false;

    const uint32_t root_ent = rd16_le(bpb + 17);
    const uint32_t tot16 = rd16_le(bpb + 19);
    const uint32_t fat16 = rd16_le(bpb + 22);
    const uint32_t tot32 = rd32_le(bpb + 32);
    const uint32_t tot_sec = (tot16 != 0) ? tot16 : tot32;
    const uint32_t fat_sz = (fat16 != 0) ? fat16 : rd32_le(bpb + 36);
    if (tot_sec == 0 || fat_sz == 0) return false;
    if (static_cast<uint64_t>(tot_sec) * bps > port_size) {
        // Allow slightly truncated sparse images only if at least metadata fits,
        // otherwise reject bogus MBRs that happen to have random bytes.
        if (port_size < static_cast<uint64_t>(rsvd + nfats * fat_sz) * bps) return false;
    }

    const uint32_t root_dir_sec = ((root_ent * 32u) + (bps - 1u)) / bps;
    const uint64_t meta_sec = static_cast<uint64_t>(rsvd) +
                              static_cast<uint64_t>(nfats) * fat_sz +
                              root_dir_sec;
    if (meta_sec >= tot_sec) return false;

    const uint32_t data_sec = static_cast<uint32_t>(tot_sec - meta_sec);
    const uint32_t data_clus = data_sec / spc;
    if (data_clus == 0) return false;

    uint32_t root_clus = 0;
    if (data_clus >= 65525u) {
        // FAT32: root_ent must be 0, fat16 must be 0, root_clus >= 2
        if (root_ent != 0 || fat16 != 0) return false;
        root_clus = rd32_le(bpb + 44) & 0x0FFFFFFFu;
        if (root_clus < 2u || root_clus >= data_clus + 2u) return false;
    } else {
        // FAT12/FAT16: root_ent must be non-zero
        if (root_ent == 0) return false;
    }

    // Extra MBR guard: require recognizable FAT fs type string or valid media descriptor
    const uint8_t media = bpb[21];
    if (media != 0xF0u && media < 0xF8u) return false;

    if (bps_out) *bps_out = bps;
    if (spc_out) *spc_out = spc;
    if (rsvd_out) *rsvd_out = rsvd;
    if (nfats_out) *nfats_out = nfats;
    if (root_ent_out) *root_ent_out = root_ent;
    if (fat_sz_out) *fat_sz_out = fat_sz;
    if (tot_sec_out) *tot_sec_out = tot_sec;
    if (root_clus_out) *root_clus_out = root_clus;
    if (data_clus_out) *data_clus_out = data_clus;
    if (first_data_out) *first_data_out = static_cast<uint32_t>(meta_sec);
    if (root_dir_sec_out) *root_dir_sec_out = root_dir_sec;
    return true;
}

std::vector<std::string> split_rel_path(const char *path) {
    std::vector<std::string> segs;
    if (!path) return segs;
    std::string cur;
    for (const char *p = path; *p; ++p) {
        if (*p == '/' || *p == '\\') {
            if (!cur.empty() && cur != ".") segs.push_back(std::move(cur));
            cur.clear();
        } else {
            cur.push_back(*p);
        }
    }
    if (!cur.empty() && cur != ".") segs.push_back(std::move(cur));
    return segs;
}

} // namespace

bool FatFs::probe_port(unionfs_backends::BlockImagePort &port) noexcept {
    if (!port.is_open() || port.size() < 512u) return false;
    std::array<uint8_t, 512> bpb{};
    if (!port.pread(bpb.data(), bpb.size(), 0)) return false;
    return parse_bpb_header(bpb.data(), port.size(),
                            nullptr, nullptr, nullptr, nullptr, nullptr,
                            nullptr, nullptr, nullptr, nullptr, nullptr, nullptr);
}

FatFs::FatFs(std::unique_ptr<unionfs_backends::BlockImagePort> port)
    : port_(std::move(port)) {
    if (port_ && port_->is_open()) {
        loaded_ = load_bpb();
    }
}

FatFs::~FatFs() = default;

bool FatFs::load_bpb() {
    std::array<uint8_t, 512> bpb{};
    if (!port_->pread(bpb.data(), bpb.size(), 0)) return false;
    if (!parse_bpb_header(bpb.data(), port_->size(),
                          &bytes_per_sector_, &sectors_per_cluster_,
                          &reserved_sectors_, &num_fats_, &root_entry_count_,
                          &fat_sectors_, &total_sectors_, &root_cluster_,
                          &data_clusters_, &first_data_sector_, &root_dir_sectors_)) {
        return false;
    }
    cluster_bytes_ = bytes_per_sector_ * sectors_per_cluster_;
    fat_offset_ = static_cast<uint64_t>(reserved_sectors_) * bytes_per_sector_;
    root_dir_offset_ = static_cast<uint64_t>(reserved_sectors_ + num_fats_ * fat_sectors_) * bytes_per_sector_;
    data_offset_ = static_cast<uint64_t>(first_data_sector_) * bytes_per_sector_;

    if (data_clusters_ < 4085u) {
        kind_ = FatKind::Fat12;
        variant_ = "fat12";
    } else if (data_clusters_ < 65525u) {
        kind_ = FatKind::Fat16;
        variant_ = "fat16";
    } else {
        kind_ = FatKind::Fat32;
        variant_ = "fat32";
    }
    return true;
}

uint32_t FatFs::read_fat_entry(uint32_t cluster) {
    if (cluster < 2u || cluster >= data_clusters_ + 2u) return 0x0FFFFFFFu;
    if (kind_ == FatKind::Fat32) {
        uint8_t buf[4]{};
        const uint64_t off = fat_offset_ + static_cast<uint64_t>(cluster) * 4u;
        if (!port_->pread(buf, 4, off)) return 0x0FFFFFFFu;
        return rd32_le(buf) & 0x0FFFFFFFu;
    } else if (kind_ == FatKind::Fat16) {
        uint8_t buf[2]{};
        const uint64_t off = fat_offset_ + static_cast<uint64_t>(cluster) * 2u;
        if (!port_->pread(buf, 2, off)) return 0xFFFFu;
        return rd16_le(buf);
    } else {
        uint8_t buf[2]{};
        const uint64_t off = fat_offset_ + (static_cast<uint64_t>(cluster) * 3u) / 2u;
        if (!port_->pread(buf, 2, off)) return 0x0FFFu;
        const uint16_t raw = rd16_le(buf);
        return (cluster & 1u) ? (raw >> 4) : (raw & 0x0FFFu);
    }
}

bool FatFs::is_eoc(uint32_t val) const noexcept {
    if (kind_ == FatKind::Fat32) return val >= 0x0FFFFFF8u;
    if (kind_ == FatKind::Fat16) return val >= 0xFFF8u;
    return val >= 0x0FF8u;
}

uint64_t FatFs::cluster_offset(uint32_t cluster) const noexcept {
    return data_offset_ + static_cast<uint64_t>(cluster - 2u) * cluster_bytes_;
}

std::vector<uint32_t> FatFs::read_cluster_chain(uint32_t first_cluster, uint32_t max_clusters) {
    std::vector<uint32_t> chain;
    if (first_cluster < 2u || first_cluster >= data_clusters_ + 2u) return chain;
    const uint32_t cap = std::min<uint32_t>(max_clusters, data_clusters_);
    uint32_t cur = first_cluster;
    while (cur >= 2u && cur < data_clusters_ + 2u && chain.size() < cap) {
        chain.push_back(cur);
        const uint32_t nxt = read_fat_entry(cur);
        if (is_eoc(nxt) || nxt < 2u || nxt >= data_clusters_ + 2u) break;
        if (nxt == cur) break; // guard trivial self-loop
        cur = nxt;
    }
    return chain;
}

bool FatFs::read_directory_entries(bool is_root, uint32_t dir_cluster, std::vector<DirEntryInfo> *out) {
    out->clear();
    std::vector<uint8_t> raw;
    if (is_root && kind_ != FatKind::Fat32) {
        const size_t root_bytes = static_cast<size_t>(root_entry_count_) * 32u;
        if (root_bytes == 0 || root_bytes > kMaxDirBytes) return false;
        raw.resize(root_bytes);
        if (!port_->pread(raw.data(), raw.size(), root_dir_offset_)) return false;
    } else {
        const uint32_t start = is_root ? root_cluster_ : dir_cluster;
        const uint32_t max_clus = std::max<uint32_t>(1u, kMaxDirBytes / std::max<uint32_t>(cluster_bytes_, 512u));
        const auto chain = read_cluster_chain(start, max_clus);
        if (chain.empty()) return is_root ? false : true;
        raw.resize(chain.size() * cluster_bytes_);
        for (size_t i = 0; i < chain.size(); ++i) {
            if (!port_->pread(raw.data() + i * cluster_bytes_, cluster_bytes_, cluster_offset(chain[i]))) {
                return false;
            }
        }
    }

    // Parse 32-byte directory records with VFAT LFN assembly
    std::vector<std::array<uint16_t, 13>> lfn_slots;
    uint8_t lfn_expected_csum = 0;
    uint8_t lfn_expected_seq = 0;
    bool lfn_active = false;

    const size_t num_recs = raw.size() / 32u;
    for (size_t i = 0; i < num_recs; ++i) {
        const uint8_t *e = raw.data() + i * 32u;
        if (e[0] == 0x00u) break; // end of directory
        if (e[0] == 0xE5u) {
            lfn_active = false;
            lfn_slots.clear();
            continue;
        }
        const uint8_t attr = e[11];
        if (attr == kAttrLfn) {
            const uint8_t ord = e[0];
            const uint8_t seq = ord & 0x1Fu;
            const bool is_last = (ord & 0x40u) != 0;
            const uint8_t csum = e[13];
            if (seq == 0 || seq > 20u) {
                lfn_active = false;
                lfn_slots.clear();
                continue;
            }
            if (is_last) {
                lfn_slots.assign(seq, {});
                lfn_expected_csum = csum;
                lfn_expected_seq = seq;
                lfn_active = true;
            } else if (!lfn_active || seq != lfn_expected_seq || csum != lfn_expected_csum) {
                lfn_active = false;
                lfn_slots.clear();
                continue;
            }
            std::array<uint16_t, 13> chars{};
            for (int k = 0; k < 5; ++k) chars[k] = rd16_le(e + 1 + k * 2);
            for (int k = 0; k < 6; ++k) chars[5 + k] = rd16_le(e + 14 + k * 2);
            for (int k = 0; k < 2; ++k) chars[11 + k] = rd16_le(e + 28 + k * 2);
            lfn_slots[seq - 1u] = chars;
            lfn_expected_seq = static_cast<uint8_t>(seq - 1u);
            continue;
        }

        if ((attr & kAttrVolumeId) != 0) {
            lfn_active = false;
            lfn_slots.clear();
            continue;
        }

        std::string name;
        if (lfn_active && lfn_expected_seq == 0 && sfn_checksum(e) == lfn_expected_csum) {
            std::vector<uint16_t> u16;
            u16.reserve(lfn_slots.size() * 13u);
            for (const auto &slot : lfn_slots) {
                for (uint16_t ch : slot) {
                    if (ch == 0 || ch == 0xFFFFu) goto done_u16;
                    u16.push_back(ch);
                }
            }
        done_u16:
            name = utf16_vec_to_utf8(u16);
        }
        lfn_active = false;
        lfn_slots.clear();

        if (name.empty()) {
            name = decode_sfn_utf8(e, e[12]);
        }
        if (name.empty() || name == "." || name == "..") continue;

        DirEntryInfo info;
        info.name = std::move(name);
        info.is_dir = (attr & kAttrDirectory) != 0;
        const uint32_t cl_hi = (kind_ == FatKind::Fat32) ? static_cast<uint32_t>(rd16_le(e + 20)) : 0u;
        const uint32_t cl_lo = static_cast<uint32_t>(rd16_le(e + 26));
        info.first_cluster = ((cl_hi << 16) | cl_lo) & (kind_ == FatKind::Fat32 ? 0x0FFFFFFFu : 0xFFFFu);
        info.file_size = info.is_dir ? 0u : rd32_le(e + 28);
        info.wrt_time = rd16_le(e + 22);
        info.wrt_date = rd16_le(e + 24);
        info.ino = info.first_cluster ? (static_cast<uint64_t>(info.first_cluster) + 2ULL)
                                      : (0x100000000ULL | (static_cast<uint64_t>(dir_cluster) << 16) | i);
        out->push_back(std::move(info));
    }
    return true;
}

bool FatFs::resolve_path(const char *path, DirEntryInfo *out, bool *is_root_out) {
    const auto segs = split_rel_path(path);
    if (segs.empty()) {
        if (is_root_out) *is_root_out = true;
        if (out) {
            *out = DirEntryInfo{};
            out->is_dir = true;
            out->first_cluster = root_cluster_;
            out->ino = 1u;
        }
        return true;
    }
    if (is_root_out) *is_root_out = false;

    bool cur_is_root = true;
    uint32_t cur_cluster = root_cluster_;
    DirEntryInfo found{};
    for (size_t depth = 0; depth < segs.size(); ++depth) {
        std::vector<DirEntryInfo> entries;
        if (!read_directory_entries(cur_is_root, cur_cluster, &entries)) return false;
        bool matched = false;
        for (const auto &ent : entries) {
            if (ent.name == segs[depth] || eq_ascii_ci(ent.name, segs[depth])) {
                found = ent;
                matched = true;
                break;
            }
        }
        if (!matched) return false;
        if (depth + 1 < segs.size()) {
            if (!found.is_dir) return false;
            cur_is_root = false;
            cur_cluster = found.first_cluster;
        }
    }
    if (out) *out = std::move(found);
    return true;
}

int FatFs::stat(const char *path, plyfs::PosixStat *out) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!loaded_) return -EIO;
    DirEntryInfo info{};
    bool is_root = false;
    if (!resolve_path(path, &info, &is_root)) return -ENOENT;
    if (out) {
        *out = plyfs::PosixStat{};
        out->ino = info.ino ? info.ino : 1u;
        out->is_dir = info.is_dir;
        out->mode = info.is_dir ? (S_IFDIR | 0555u) : (S_IFREG | 0444u);
        out->nlink = info.is_dir ? 2u : 1u;
        out->size = info.is_dir ? 0u : info.file_size;
        out->mtime_ns = dos_datetime_to_unix_ns(info.wrt_date, info.wrt_time);
    }
    return 0;
}

int FatFs::open(const char *path, bool writeable, void **fh_out) {
    if (writeable) return -EROFS;
    std::lock_guard<std::mutex> lk(mu_);
    if (!loaded_) return -EIO;
    DirEntryInfo info{};
    bool is_root = false;
    if (!resolve_path(path, &info, &is_root)) return -ENOENT;
    auto *h = new OpenHandle();
    h->is_dir = info.is_dir;
    h->first_cluster = info.first_cluster;
    h->file_size = info.file_size;
    if (!info.is_dir && info.file_size > 0 && info.first_cluster >= 2u) {
        const uint32_t need_clus = (info.file_size + cluster_bytes_ - 1u) / cluster_bytes_;
        h->chain = read_cluster_chain(info.first_cluster, need_clus + 1u);
    }
    if (fh_out) *fh_out = h;
    else delete h;
    return 0;
}

int FatFs::create(const char *, uint32_t, void **) { return -EROFS; }

int FatFs::read(void *fh, void *buf, size_t size, uint64_t offset, size_t *bytes_read) {
    if (bytes_read) *bytes_read = 0;
    auto *h = static_cast<OpenHandle *>(fh);
    if (!h) return -EBADF;
    if (h->is_dir) return -EISDIR;
    if (size == 0 || offset >= h->file_size) return 0;

    std::lock_guard<std::mutex> lk(mu_);
    if (!loaded_) return -EIO;

    const size_t to_read = static_cast<size_t>(std::min<uint64_t>(size, h->file_size - offset));
    uint8_t *dst = static_cast<uint8_t *>(buf);
    size_t done = 0;
    uint64_t cur_off = offset;

    while (done < to_read) {
        const size_t cidx = static_cast<size_t>(cur_off / cluster_bytes_);
        const size_t coff = static_cast<size_t>(cur_off % cluster_bytes_);
        const size_t chunk = std::min<size_t>(to_read - done, cluster_bytes_ - coff);
        if (cidx >= h->chain.size()) {
            std::memset(dst + done, 0, chunk);
        } else {
            const uint64_t disk_off = cluster_offset(h->chain[cidx]) + coff;
            if (!port_->pread(dst + done, chunk, disk_off)) return -EIO;
        }
        done += chunk;
        cur_off += chunk;
    }
    if (bytes_read) *bytes_read = done;
    return 0;
}

int FatFs::write(void *, const void *, size_t, uint64_t, size_t *) { return -EROFS; }

int FatFs::close(void *fh) {
    delete static_cast<OpenHandle *>(fh);
    return 0;
}

int FatFs::readdir(const char *path, std::vector<plyfs::PosixDirEntry> *out) {
    if (!out) return -EINVAL;
    out->clear();
    std::lock_guard<std::mutex> lk(mu_);
    if (!loaded_) return -EIO;
    DirEntryInfo info{};
    bool is_root = false;
    if (!resolve_path(path, &info, &is_root)) return -ENOENT;
    if (!info.is_dir) return -ENOTDIR;

    std::vector<DirEntryInfo> entries;
    if (!read_directory_entries(is_root, info.first_cluster, &entries)) return -EIO;
    out->reserve(entries.size());
    for (const auto &e : entries) {
        plyfs::PosixDirEntry de{};
        de.name = e.name;
        de.is_dir = e.is_dir;
        de.ino = e.ino;
        de.size = e.is_dir ? 0u : e.file_size;
        de.mode = e.is_dir ? (S_IFDIR | 0555u) : (S_IFREG | 0444u);
        de.mtime_ns = dos_datetime_to_unix_ns(e.wrt_date, e.wrt_time);
        out->push_back(std::move(de));
    }
    return 0;
}

int FatFs::mkdir(const char *, uint32_t) { return -EROFS; }
int FatFs::unlink(const char *) { return -EROFS; }
int FatFs::rmdir(const char *) { return -EROFS; }
int FatFs::rename(const char *, const char *) { return -EROFS; }
int FatFs::truncate(const char *, uint64_t) { return -EROFS; }

} // namespace fat_backend
