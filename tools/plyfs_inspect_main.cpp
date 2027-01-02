#include <common/posix_image_extract.h>
#include <common/posix_image_factory.h>
#include <vfsbridge/posix_backend_adapter.h>

#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

namespace {

constexpr const char *kVersion = "0.4.0";

void print_usage() {
    std::printf(
        "usage: plyfs-inspect <command> [args...]\n"
        "\n"
        "Commands:\n"
        "  inspect <image> [--json]   Inspect container chain, partitions, filesystem & root entries\n"
        "  ls <image> [path]          List directory entries inside an image (default path: /)\n"
        "  cat <image> <path>         Stream a file from inside an image to stdout\n"
        "  extract <image|url> [<inner-path> -o <out>] [--file <inner>=<out>]...\n"
        "          [--inner <nested-wim>] [--img <N>] [--cache-dir <dir>] [--allow-remote] [--json]\n"
        "                             Driverless on-demand extraction (supports HTTP Range + nested WIM)\n"
        "  version | --version        Print version\n"
        "  help | --help              Show this help\n"
        "\n"
        "Examples:\n"
        "  plyfs-inspect inspect assets/demo-qcow2-iso.qcow2\n"
        "  plyfs-inspect ls assets/demo-qcow2-iso.qcow2 /\n"
        "  plyfs-inspect cat assets/demo-qcow2-iso.qcow2 /HELLO.TXT\n"
        "  plyfs-inspect extract --allow-remote https://host/os.iso Windows/System32/a.dll -o ./a.dll --inner sources/install.wim --img 1 --json\n");
}

void print_json_escaped(const std::string &s) {
    std::putchar('"');
    for (unsigned char c : s) {
        switch (c) {
            case '"': std::fputs("\\\"", stdout); break;
            case '\\': std::fputs("\\\\", stdout); break;
            case '\b': std::fputs("\\b", stdout); break;
            case '\f': std::fputs("\\f", stdout); break;
            case '\n': std::fputs("\\n", stdout); break;
            case '\r': std::fputs("\\r", stdout); break;
            case '\t': std::fputs("\\t", stdout); break;
            default:
                if (c < 0x20u) {
                    std::printf("\\u%04x", static_cast<unsigned>(c));
                } else {
                    std::putchar(static_cast<int>(c));
                }
                break;
        }
    }
    std::putchar('"');
}

int cmd_inspect(const std::string &spec, bool json_out) {
    const auto r = unionfs_backends::inspect_posix_image_utf8(spec);
    if (json_out) {
        std::printf("{\n");
        std::printf("  \"ok\": %s,\n", r.ok ? "true" : "false");
        std::printf("  \"spec\": "); print_json_escaped(r.spec); std::printf(",\n");
        std::printf("  \"container_bytes\": %llu,\n",
                    static_cast<unsigned long long>(r.container_bytes));
        std::printf("  \"container_chain\": [");
        for (size_t i = 0; i < r.container_chain.size(); ++i) {
            if (i > 0) std::printf(", ");
            print_json_escaped(r.container_chain[i]);
        }
        std::printf("],\n");
        std::printf("  \"detected_fs\": "); print_json_escaped(r.detected_fs); std::printf(",\n");
        std::printf("  \"selected_partition\": "); print_json_escaped(r.selected_partition); std::printf(",\n");
        std::printf("  \"partitions\": [");
        for (size_t i = 0; i < r.partitions.size(); ++i) {
            const auto &p = r.partitions[i];
            if (i > 0) std::printf(", ");
            std::printf("{\"index\": %u, \"table\": ", p.index);
            print_json_escaped(p.table_kind);
            std::printf(", \"name\": ");
            print_json_escaped(p.name);
            std::printf(", \"offset\": %llu, \"bytes\": %llu, \"fs\": ",
                        static_cast<unsigned long long>(p.byte_offset),
                        static_cast<unsigned long long>(p.byte_length));
            print_json_escaped(p.detected_fs);
            std::printf("}");
        }
        std::printf("],\n");
        std::printf("  \"root_entries\": [");
        for (size_t i = 0; i < r.root_entries.size(); ++i) {
            if (i > 0) std::printf(", ");
            print_json_escaped(r.root_entries[i]);
        }
        std::printf("],\n");
        std::printf("  \"error\": "); print_json_escaped(r.error); std::printf("\n");
        std::printf("}\n");
        return r.ok ? 0 : 1;
    }

    if (!r.ok) {
        std::fprintf(stderr, "plyfs inspect failed: %s\n", r.error.c_str());
        return 1;
    }
    std::printf("Source          : %s\n", r.spec.c_str());
    std::printf("Container Bytes : %llu\n", static_cast<unsigned long long>(r.container_bytes));
    if (!r.container_chain.empty()) {
        std::printf("Container Chain : ");
        for (size_t i = 0; i < r.container_chain.size(); ++i) {
            if (i > 0) std::printf(" -> ");
            std::printf("%s", r.container_chain[i].c_str());
        }
        std::printf("\n");
    }
    std::printf("Filesystem      : %s%s\n",
                r.detected_fs.empty() ? "(none detected)" : r.detected_fs.c_str(),
                r.selected_partition.empty() ? "" : (" (auto-selected " + r.selected_partition + ")").c_str());
    if (!r.partitions.empty()) {
        std::printf("Partitions (%zu):\n", r.partitions.size());
        for (const auto &p : r.partitions) {
            std::printf("  #part=%-2u  %-13s  %12llu B  fs=%-8s  %s\n",
                        p.index,
                        p.table_kind.c_str(),
                        static_cast<unsigned long long>(p.byte_length),
                        p.detected_fs.empty() ? "-" : p.detected_fs.c_str(),
                        p.name.c_str());
        }
    }
    if (!r.root_entries.empty()) {
        std::printf("Root Entries (%zu):\n", r.root_entries.size());
        for (const auto &e : r.root_entries) {
            std::printf("  %s\n", e.c_str());
        }
    }
    return 0;
}

int cmd_ls(const std::string &spec, const std::string &path) {
    std::string fmt, err;
    auto fs = unionfs_backends::open_posix_image_fs(spec, "", /*readonly=*/true, &fmt, &err);
    if (!fs) {
        std::fprintf(stderr, "plyfs ls: failed to open '%s': %s\n", spec.c_str(), err.c_str());
        return 1;
    }
    std::string norm_path = path.empty() ? "/" : path;
    if (norm_path.front() != '/') norm_path.insert(norm_path.begin(), '/');
    std::vector<plyfs::PosixDirEntry> entries;
    const int rc = fs->readdir(norm_path.c_str(), &entries);
    if (rc != 0) {
        std::fprintf(stderr, "plyfs ls: readdir '%s' failed (errno=%d: %s)\n",
                     norm_path.c_str(), rc, std::strerror(rc));
        return 1;
    }
    for (const auto &e : entries) {
        if (e.name == "." || e.name == "..") continue;
        std::printf("%c %12llu  %s%s\n",
                    e.is_dir ? 'd' : '-',
                    static_cast<unsigned long long>(e.size),
                    e.name.c_str(),
                    e.is_dir ? "/" : "");
    }
    return 0;
}

int cmd_cat(const std::string &spec, const std::string &path) {
    std::string fmt, err;
    auto fs = unionfs_backends::open_posix_image_fs(spec, "", /*readonly=*/true, &fmt, &err);
    if (!fs) {
        std::fprintf(stderr, "plyfs cat: failed to open '%s': %s\n", spec.c_str(), err.c_str());
        return 1;
    }
    std::string norm_path = path;
    if (norm_path.empty() || norm_path.front() != '/') norm_path.insert(norm_path.begin(), '/');
    void *fh = nullptr;
    const int orc = fs->open(norm_path.c_str(), /*writeable=*/false, &fh);
    if (orc != 0 || !fh) {
        std::fprintf(stderr, "plyfs cat: open '%s' failed (errno=%d: %s)\n",
                     norm_path.c_str(), orc, std::strerror(orc));
        return 1;
    }
    std::vector<uint8_t> buf(65536u);
    uint64_t off = 0;
    int exit_rc = 0;
    for (;;) {
        size_t got = 0;
        const int rrc = fs->read(fh, buf.data(), buf.size(), off, &got);
        if (rrc != 0) {
            std::fprintf(stderr, "plyfs cat: read '%s' failed (errno=%d: %s)\n",
                         norm_path.c_str(), rrc, std::strerror(rrc));
            exit_rc = 1;
            break;
        }
        if (got == 0) break;
        if (std::fwrite(buf.data(), 1, got, stdout) != got) {
            exit_rc = 1;
            break;
        }
        off += static_cast<uint64_t>(got);
    }
    fs->close(fh);
    return exit_rc;
}

int cmd_extract(int argc, char **argv) {
    unionfs_backends::PosixExtractRequest req;
    bool json_out = false;
    std::string single_inner;
    std::string single_out;

    for (int i = 2; i < argc; ++i) {
        const std::string a = argv[i];
        if (a == "--json" || a == "-j") {
            json_out = true;
        } else if (a == "--allow-remote") {
            req.allow_remote = true;
        } else if ((a == "-o" || a == "--out") && i + 1 < argc) {
            single_out = argv[++i];
        } else if ((a == "--inner" || a == "--inner-wim") && i + 1 < argc) {
            req.nested_image_path = argv[++i];
        } else if (a == "--img" && i + 1 < argc) {
            const unsigned long v = std::strtoul(argv[++i], nullptr, 10);
            if (v == 0 || v > 0xFFFFFFFFUL) {
                std::fprintf(stderr, "plyfs extract: --img must be a positive 1-based integer\n");
                return 2;
            }
            req.wim_img_idx = static_cast<uint32_t>(v);
        } else if (a == "--cache-dir" && i + 1 < argc) {
            req.cache_dir = argv[++i];
        } else if (a == "--format" && i + 1 < argc) {
            req.format_hint = argv[++i];
        } else if (a == "--inner-format" && i + 1 < argc) {
            req.nested_format_hint = argv[++i];
        } else if (a == "--file" && i + 1 < argc) {
            const std::string pair = argv[++i];
            const size_t eq = pair.find('=');
            if (eq == std::string::npos || eq == 0 || eq + 1 >= pair.size()) {
                std::fprintf(stderr, "plyfs extract: --file expects <inner_path>=<output_path>\n");
                return 2;
            }
            req.items.push_back({pair.substr(0, eq), pair.substr(eq + 1)});
        } else if (a == "-h" || a == "--help") {
            print_usage();
            return 0;
        } else if (!a.empty() && a[0] == '-') {
            std::fprintf(stderr, "plyfs extract: unknown option '%s'\n", a.c_str());
            return 2;
        } else if (req.source_spec.empty()) {
            req.source_spec = a;
        } else if (single_inner.empty()) {
            single_inner = a;
        } else {
            std::fprintf(stderr, "plyfs extract: unexpected argument '%s'\n", a.c_str());
            return 2;
        }
    }

    if (!single_inner.empty()) {
        if (single_out.empty()) {
            std::fprintf(stderr, "plyfs extract: single-file mode requires -o <output_path>\n");
            return 2;
        }
        req.items.push_back({single_inner, single_out});
    }

    if (req.source_spec.empty() || req.items.empty()) {
        std::fprintf(stderr, "plyfs extract: requires <image|url> and (<inner-path> -o <out> | --file <in>=<out>)\n");
        return 2;
    }

    const auto r = unionfs_backends::extract_from_posix_image(req);

    if (json_out) {
        std::printf("{\n");
        std::printf("  \"ok\": %s,\n", r.ok ? "true" : "false");
        std::printf("  \"outer_format\": "); print_json_escaped(r.outer_format); std::printf(",\n");
        std::printf("  \"inner_format\": "); print_json_escaped(r.inner_format); std::printf(",\n");
        std::printf("  \"is_remote\": %s,\n", r.is_remote ? "true" : "false");
        std::printf("  \"total_bytes_written\": %llu,\n",
                    static_cast<unsigned long long>(r.total_bytes_written));
        std::printf("  \"range_requests\": %llu,\n",
                    static_cast<unsigned long long>(r.range_requests));
        std::printf("  \"network_bytes_downloaded\": %llu,\n",
                    static_cast<unsigned long long>(r.network_bytes_downloaded));
        std::printf("  \"cache_hits\": %llu,\n",
                    static_cast<unsigned long long>(r.cache_hits));
        std::printf("  \"l1_cache_hits\": %llu,\n",
                    static_cast<unsigned long long>(r.l1_cache_hits));
        std::printf("  \"l2_cache_hits\": %llu,\n",
                    static_cast<unsigned long long>(r.l2_cache_hits));
        std::printf("  \"elapsed_ms\": %.2f,\n", r.elapsed_ms);
        std::printf("  \"files\": [");
        for (size_t i = 0; i < r.files.size(); ++i) {
            const auto &f = r.files[i];
            if (i > 0) std::printf(", ");
            std::printf("{\"inner_path\": "); print_json_escaped(f.inner_path);
            std::printf(", \"resolved_path\": "); print_json_escaped(f.resolved_path);
            std::printf(", \"output_path\": "); print_json_escaped(f.output_path);
            std::printf(", \"bytes_written\": %llu, \"sha256\": ",
                        static_cast<unsigned long long>(f.bytes_written));
            print_json_escaped(f.sha256_hex);
            std::printf("}");
        }
        std::printf("],\n");
        std::printf("  \"error\": "); print_json_escaped(r.error); std::printf("\n");
        std::printf("}\n");
        return r.ok ? 0 : 1;
    }

    if (!r.ok) {
        std::fprintf(stderr, "plyfs extract failed: %s\n", r.error.c_str());
        return 1;
    }
    for (const auto &f : r.files) {
        std::printf("extracted %s -> %s (%llu bytes, sha256=%s)\n",
                    f.resolved_path.c_str(),
                    f.output_path.c_str(),
                    static_cast<unsigned long long>(f.bytes_written),
                    f.sha256_hex.c_str());
    }
    if (r.is_remote) {
        std::printf("http_range: requests=%llu downloaded=%llu B l1_hits=%llu l2_hits=%llu elapsed=%.1f ms\n",
                    static_cast<unsigned long long>(r.range_requests),
                    static_cast<unsigned long long>(r.network_bytes_downloaded),
                    static_cast<unsigned long long>(r.l1_cache_hits),
                    static_cast<unsigned long long>(r.l2_cache_hits),
                    r.elapsed_ms);
    }
    return 0;
}

} // namespace

int main(int argc, char **argv) {
    if (argc < 2) {
        print_usage();
        return 0;
    }
    const std::string cmd = argv[1];
    if (cmd == "-h" || cmd == "--help" || cmd == "help") {
        print_usage();
        return 0;
    }
    if (cmd == "-v" || cmd == "-V" || cmd == "--version" || cmd == "version") {
        std::printf("plyfs-inspect %s\n", kVersion);
        return 0;
    }
    if (cmd == "inspect") {
        if (argc < 3) {
            std::fprintf(stderr, "plyfs inspect requires <image>\n");
            return 2;
        }
        std::string spec;
        bool json_out = false;
        for (int i = 2; i < argc; ++i) {
            const std::string a = argv[i];
            if (a == "--json") json_out = true;
            else if (spec.empty()) spec = a;
            else {
                std::fprintf(stderr, "plyfs inspect: unexpected argument '%s'\n", a.c_str());
                return 2;
            }
        }
        if (spec.empty()) {
            std::fprintf(stderr, "plyfs inspect requires <image>\n");
            return 2;
        }
        return cmd_inspect(spec, json_out);
    }
    if (cmd == "ls") {
        if (argc < 3) {
            std::fprintf(stderr, "plyfs ls requires <image> [path]\n");
            return 2;
        }
        const std::string spec = argv[2];
        const std::string path = (argc >= 4) ? argv[3] : "/";
        return cmd_ls(spec, path);
    }
    if (cmd == "cat") {
        if (argc < 4) {
            std::fprintf(stderr, "plyfs cat requires <image> <path>\n");
            return 2;
        }
        return cmd_cat(argv[2], argv[3]);
    }
    if (cmd == "extract") {
        return cmd_extract(argc, argv);
    }

    std::fprintf(stderr, "plyfs-inspect: unknown command '%s'\n", cmd.c_str());
    print_usage();
    return 2;
}
