# Mirage

Rootless container runtime for Android (Termux). Uses `ptrace` + seccomp-bpf to virtualize the filesystem — no root or kernel namespaces required.

## Usage

```bash
mirage -b ./alpine:/ -s -- /bin/ash
```

Mount syntax: `-b <host>:<guest>:<mode>`. Use `-s` to pass through `/dev`, `/proc`, `/sys`. Mounts are ordered; later shadows earlier.

## Build

```bash
cargo build                                # host
cargo build --target aarch64-linux-android # Android
cargo test                                # all tests
```

## License

MIT
