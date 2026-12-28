# Gauntlet Test Assets

Alpine Linux minirootfs tarballs (`alpine-minirootfs-3.23.4-*.tar.gz`) are **not**
committed to git. They are fetched on demand from `dl-cdn.alpinelinux.org` and
verified against pinned SHA-256 checksums:

- Automatically when `gauntlet::AlpineTar::install_in` runs on a non-Android host.
- Automatically by `scripts/android-test-runner.sh` before syncing to Android.
- Manually via `scripts/fetch-alpine.sh [x86_64|aarch64|all]`.

Downloaded tarballs are gitignored (`*.tar.gz`).
