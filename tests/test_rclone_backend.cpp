#include "common/posix_image_factory.h"
#include "rclone/rclone_fs.h"
#include "vfsbridge/posix_backend_adapter.h"

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

namespace {

int g_failures = 0;

void expect_true(bool cond, const char *expr, int line) {
    if (!cond) {
        std::fprintf(stderr, "FAIL line %d: %s\n", line, expr);
        ++g_failures;
    }
}

#define EXPECT_TRUE(x) expect_true((x), #x, __LINE__)

void test_uri_parser() {
    using namespace unionfs_backends::rclone_backend;

    EXPECT_TRUE(is_rclone_uri("rclone://gdrive/Movies"));
    EXPECT_TRUE(is_rclone_uri("RCLONE://s3/bucket/prefix"));
    EXPECT_TRUE(!is_rclone_uri("https://example.com/a"));
    EXPECT_TRUE(!is_rclone_uri("sftp://host/path"));

    RcloneUriSpec spec{};
    std::string err;

    EXPECT_TRUE(parse_rclone_uri("rclone://gdrive/Movies/2026", &spec, &err));
    EXPECT_TRUE(spec.remote_target == "gdrive:Movies/2026");
    EXPECT_TRUE(!spec.is_on_the_fly_backend);

    EXPECT_TRUE(parse_rclone_uri("rclone://my_s3", &spec, &err));
    EXPECT_TRUE(spec.remote_target == "my_s3:");

    EXPECT_TRUE(parse_rclone_uri("rclone://:local:/tmp/test%20dir?config=/etc/rclone.conf", &spec, &err));
    EXPECT_TRUE(spec.remote_target == ":local:/tmp/test dir");
    EXPECT_TRUE(spec.config_path == "/etc/rclone.conf");
    EXPECT_TRUE(spec.is_on_the_fly_backend);

    // Reject invalid / malicious inputs
    EXPECT_TRUE(!parse_rclone_uri("rclone://", &spec, &err));
    EXPECT_TRUE(!parse_rclone_uri("rclone://bad;rm/path", &spec, &err));
    EXPECT_TRUE(!parse_rclone_uri("rclone://good/a\nb", &spec, &err));
    EXPECT_TRUE(!parse_rclone_uri("rclone://:broken", &spec, &err));

    EXPECT_TRUE(unionfs_backends::is_supported_posix_image_format("rclone"));
}

void test_live_rclone_e2e() {
    // Check if rclone binary is installed in PATH
    if (std::system("command -v rclone >/dev/null 2>&1") != 0) {
        std::printf("SKIP live rclone E2E (rclone binary not installed)\n");
        return;
    }

    char tmpl[] = "/var/tmp/plyfs_rclone_e2e_XXXXXX";
    char *dir = ::mkdtemp(tmpl);
    EXPECT_TRUE(dir != nullptr);
    if (!dir) return;

    const std::string root(dir);
    const std::string sub = root + "/sub";
    EXPECT_TRUE(::mkdir(sub.c_str(), 0755) == 0);

    // Create a 256 KiB deterministic binary payload
    const size_t kSize = 256u * 1024u;
    std::vector<uint8_t> payload(kSize);
    for (size_t i = 0; i < kSize; ++i) {
        payload[i] = static_cast<uint8_t>((i * 31u + 17u) & 0xFFu);
    }
    const std::string fpath = sub + "/payload.bin";
    {
        std::ofstream ofs(fpath, std::ios::binary);
        ofs.write(reinterpret_cast<const char *>(payload.data()),
                  static_cast<std::streamsize>(payload.size()));
    }

    const std::string uri = "rclone://:local:" + root;
    std::string detected;
    std::string err;
    auto fs = unionfs_backends::open_posix_image_fs(
        uri, "rclone", /*readonly=*/true, &detected, &err);
    if (!fs) {
        std::fprintf(stderr, "open_posix_image_fs(%s) failed: %s\n", uri.c_str(), err.c_str());
    }
    EXPECT_TRUE(fs != nullptr);
    if (fs) {
        EXPECT_TRUE(detected == "rclone");
        EXPECT_TRUE(fs->is_readonly());

        // 1. readdir("/")
        std::vector<plyfs::PosixDirEntry> root_entries;
        EXPECT_TRUE(fs->readdir("/", &root_entries) == 0);
        bool found_sub = false;
        for (const auto &e : root_entries) {
            if (e.name == "sub" && e.is_dir) found_sub = true;
        }
        EXPECT_TRUE(found_sub);

        // 2. stat("/sub/payload.bin")
        plyfs::PosixStat st{};
        EXPECT_TRUE(fs->stat("/sub/payload.bin", &st) == 0);
        EXPECT_TRUE(!st.is_dir);
        EXPECT_TRUE(st.size == kSize);

        // 3. Random-access reads (head, middle, tail)
        void *fh = nullptr;
        EXPECT_TRUE(fs->open("/sub/payload.bin", /*writeable=*/false, &fh) == 0);
        EXPECT_TRUE(fh != nullptr);
        if (fh) {
            uint8_t buf[4096]{};
            size_t got = 0;

            EXPECT_TRUE(fs->read(fh, buf, 1024, 0, &got) == 0);
            EXPECT_TRUE(got == 1024);
            EXPECT_TRUE(std::memcmp(buf, payload.data(), 1024) == 0);

            EXPECT_TRUE(fs->read(fh, buf, 4096, 131072, &got) == 0);
            EXPECT_TRUE(got == 4096);
            EXPECT_TRUE(std::memcmp(buf, payload.data() + 131072, 4096) == 0);

            const size_t tail_off = kSize - 100u;
            EXPECT_TRUE(fs->read(fh, buf, 256, tail_off, &got) == 0);
            EXPECT_TRUE(got == 100);
            EXPECT_TRUE(std::memcmp(buf, payload.data() + tail_off, 100) == 0);

            EXPECT_TRUE(fs->close(fh) == 0);
        }

        // 4. Write operations must fail closed with -EROFS
        void *wfh = nullptr;
        EXPECT_TRUE(fs->open("/sub/payload.bin", /*writeable=*/true, &wfh) == EROFS);
        EXPECT_TRUE(fs->mkdir("/newdir", 0755) == EROFS);
        EXPECT_TRUE(fs->unlink("/sub/payload.bin") == EROFS);

        fs.reset();
    }

    ::unlink(fpath.c_str());
    ::rmdir(sub.c_str());
    ::rmdir(root.c_str());
}

} // namespace

int main() {
    test_uri_parser();
    test_live_rclone_e2e();

    if (g_failures != 0) {
        std::fprintf(stderr, "test_rclone_backend: %d failure(s)\n", g_failures);
        return 1;
    }
    std::printf("test_rclone_backend: ALL PASS\n");
    return 0;
}
