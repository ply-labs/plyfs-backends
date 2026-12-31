# plyfs-backends

> Cross-Platform Multi-FS VFS & Zero-Extraction Archive / Disk-Image / Remote Block Engines for `plyfs` (Pure MIT)

[English](README.md) | [中文](README.zh-CN.md)

[Website](https://ply-labs.github.io) | [Core CLI](https://github.com/ply-labs/plyfs) | [CLI Guide](https://github.com/ply-labs/plyfs/blob/main/docs/CLI.md) | [Security](SECURITY.md) | [Contributing](CONTRIBUTING.md) | [Changelog](CHANGELOG.md)

> **Looking for ready-to-run CLI tools (`plyfs` / `plyfs.exe`) and prebuilt MIT / Full-GPL archives?** Head directly to [**plyfs Releases**](https://github.com/ply-labs/plyfs/releases). This repository (`plyfs-backends`) holds the pure-MIT C++ parser library linking `plyfs::plyfs`.

![plyfs Live Demo (Animated WebP)](assets/demo-wave1.webp)

`plyfs-backends` packages pure-permissive (MIT / BSD / 0BSD / Unlicense) read-only filesystem and container engines linking `plyfs::plyfs`, without WinFsp, Dokany, DwarFS, `ntfs-3g`, or `fuse2fs`.

## 25+ Formats, Licenses & Maturity Matrix

| Category | Format | Engine Component | License | Platforms | Maturity |
|---|---|---|---|---|---|
| **Host Core** | VFS Path Sanitizer | `plyfs` | MIT | Win / Linux / macOS | **Fuzzed** (1M) |
| **Container** | GPT / MBR Partitions | `common/partition_container` | MIT | Win / Linux / macOS | **Fuzzed** (1M) |
| **Container** | QEMU QCOW2 | `common/virtual_disk_container` | MIT | Win / Linux / macOS | **Fuzzed** (1M) |
| **Container** | VHD Fixed & Dynamic | `common/virtual_disk_container` | MIT | Win / Linux / macOS | **Fuzzed** (2×1M) |
| **Container** | VHDX (read/write 1.0) | `common/virtual_disk_container` | MIT | Win / Linux / macOS | **Fuzzed** (1M) |
| **Container** | Seekable Zstd (`.zst`) | `common/virtual_disk_container` | MIT | Win / Linux / macOS | Beta |
| **Container** | Apple UDIF DMG | `common/dmg_container` | MIT | Win / Linux / macOS | **Fuzzed** (1M) |
| **Container** | Android Sparse Image | `common/android_container` | MIT | Win / Linux / macOS | **Fuzzed** (1M) |
| **Container** | Android `super` Dynamic | `common/android_container` | MIT | Win / Linux / macOS | **Fuzzed** (1M) |
| **Container** | HTTP/HTTPS Range Block | `common/http_range_port` | MIT | Win / Linux / macOS | Beta |
| **Crypto** | LUKS2 / BitLocker / VeraCrypt | `common/encrypted_container` | MIT (+ opt. OpenSSL) | Win / Linux / macOS | Experimental |
| **Filesystem** | Apple APFS | `apfs` | MIT | Win / Linux / macOS | **Fuzzed** (1M) |
| **Filesystem** | Linux EROFS | `erofs` | MIT | Win / Linux / macOS | **Fuzzed** (1M) |
| **Filesystem** | Linux F2FS | `f2fs` | MIT | Win / Linux / macOS | **Fuzzed** (1M) |
| **Filesystem** | Linux Btrfs | `btrfs` | MIT | Win / Linux / macOS | **Fuzzed** (1M) |
| **Filesystem** | Linux XFS | `xfs` | MIT | Win / Linux / macOS | **Fuzzed** (1M) |
| **Filesystem** | Linux Ext2 / Ext3 / Ext4-ro | `ext2` | MIT | Win / Linux / macOS | **Fuzzed** (1M) |
| **Filesystem** | exFAT | `exfat` | MIT | Win / Linux / macOS | **Fuzzed** (1M) |
| **Filesystem** | ISO 9660 / Joliet / Rock Ridge | `iso` | MIT | Win / Linux / macOS | **Fuzzed** (1M) |
| **Filesystem** | UDF 1.02–2.60 | `udf` | MIT | Win / Linux / macOS | **Fuzzed** (1M) |
| **Filesystem** | Windows WIM | `wim` | MIT | Win / Linux / macOS | **Fuzzed** (1M) |
| **Filesystem** | Electron ASAR | `asar` | MIT | Win / Linux / macOS | **Fuzzed** (1M) |
| **Filesystem** | FAT32 / FAT16 (writable on Win) | `fat` | MIT | Win / Linux / macOS | Beta (RO) · Experimental (`--rw` Win) |
| **Filesystem** | SquashFS (v4.0: `gzip`/`xz`/`lz4`/`zstd`) | `squashfs` | MIT | Win / Linux / macOS | Beta |
| **Archive** | Writable ZIP (`Store`/`Deflate`/`Zstd`, ZIP64) | `zip` | MIT | Win / Linux / macOS | Beta (RO) · Experimental (`--rw`) |
| **Archive** | TAR / `.tar.{gz,zst,xz,bz2}` | `tar` / `archive_basic` | MIT | Win / Linux / macOS | Beta |
| **Remote FS** | SFTP / SSHFS (`sftp://`) | `sftp` (+ `libssh2`) | MIT (+ BSD-3-Clause `libssh2`) | Win / Linux / macOS | Beta (RO) · Experimental (`--rw`) |
| **Plugin ABI** | Dynamic `.so` External Plugins (`plyfs_posix_plugin_v1`) | `common/posix_plugin_loader` | MIT | Linux / macOS | Beta |
| **VCS FS** | Git Tree / Pack (detached clock + stat priming) | `git-backend` | MIT | Win / Linux | Beta |
| **Optional GPL** | DwarFS / NTFS / Ext4-rw | `plyfs-plugins-gpl` repo | GPLv2+ / GPLv3 / LGPLv3 | Windows | Beta |

> **Chained mounts & dynamic plugins work out of the box**: e.g., `HTTPS Range -> QCOW2 -> GPT -> Ext2` or `Compressed DMG -> GPT -> APFS`, unified by `common/posix_image_factory.cpp` with automatic `.so` plugin discovery via `PLYFS_PLUGIN_DIR` and standard plugin directories.

## Build Against Installed `plyfs` (Linux / macOS)

> Standalone `plyfs-backends` builds target POSIX hosts (Linux/macOS); on Windows, backends are built as part of the full Windows runtime (`CMakeLists.runtime.txt` in `plyfs`).

```bash
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_PREFIX_PATH=/usr/local
cmake --build build
ctest --test-dir build --output-on-failure
```

## 2-Line Compound Image Playground (14 KB Demo)

This repo bundles [`assets/demo-qcow2-iso.qcow2`](assets/demo-qcow2-iso.qcow2) (`QCOW2 v3 -> GPT -> ISO9660`). With the [`plyfs`](https://github.com/ply-labs/plyfs/releases) runtime installed (`irm https://ply-labs.github.io/install.ps1 | iex` or `scoop bucket add plyfs https://github.com/ply-labs/scoop-bucket && scoop install plyfs` on Windows, `curl -fsSL https://ply-labs.github.io/install.sh | sh` on Linux):

```bash
plyfs inspect assets/demo-qcow2-iso.qcow2                       # Windows / Linux / macOS (zero driver/FUSE needed)
plyfs mount assets/demo-qcow2-iso.qcow2#part=1 /tmp/plyfs-mnt   # Linux FUSE3
mount -t plyfs assets/demo-qcow2-iso.qcow2 /tmp/plyfs-mnt       # Linux standard mount(8) / /etc/fstab (mount.plyfs)
```

## Write Your Own 50-Line Backend

Implement `plyfs::PosixFsOps` and wrap with `plyfs::PosixBackendAdapter` (or export `plyfs_posix_plugin_v1` in a shared `.so` placed in `PLYFS_PLUGIN_DIR` for zero-recompile discovery on Linux/macOS); see the standalone template in `plyfs/examples/custom-fs-plugin/minimal_fs_plugin.cpp`.

## Vote on the Wave-2 Roadmap

With **CowGit + WinFsp FSMonitor v2 + `.plyenv` DwarFS snapshots**, **Seekable Zstd**, **writable ZIP/VHDX/FAT32**, and **Modern SFTP/SSHFS** shipped in `v0.7.2`, vote in GitHub Discussions on what to prioritize next: **PlyFS Desktop GUI**, **macOS `FSKit`**, **solid-archive (`7z`/`RAR5`) fast random-read**, or additional filesystems!
