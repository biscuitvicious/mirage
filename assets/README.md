# Mirage Test Assets

Rootfs tarballs and cached extractions live under `assets/rootfs/` and are **not**
committed to git (everything in `assets/` except this README is gitignored).

- **Alpine minirootfs** (`alpine-minirootfs-3.25.1-<arch>.tar.gz`): fetched on
  demand from `dl-cdn.alpinelinux.org` and verified against pinned SHA-256
  digests by `gauntlet::AlpineTar` / `gauntlet::RootfsTar`,
  `scripts/fetch-alpine.sh [x86_64|aarch64|all]`, and
  `scripts/android-test-runner.sh`.
- **External distro rootfs images** (`ubuntu-noble`, `fedora-43`, `archlinux`,
  `voidlinux`, or `<distro>/<release>`): fetched on demand from
  `images.linuxcontainers.org` (`meta/1.0/index-system` + `SHA256SUMS`) and
  extracted once into `assets/rootfs/extracted/<name>-<arch>/` by
  `gauntlet::RootfsTar` or `scripts/fetch-rootfs.sh <distro|all> [arch]`.

## Environment Overrides

- `MIRAGE_ASSETS_DIR` — overrides the root `assets/` directory.
- `MIRAGE_ROOTFS_DIR` — overrides `assets/rootfs/` (if a pre-extracted
  `<MIRAGE_ROOTFS_DIR>/<distro>/` directory exists, `RootfsTar::ensure_extracted()`
  reuses it directly without downloading).
- `MIRAGE_ALPINE_TAR_PATH` — overrides the Alpine tarball path explicitly.
