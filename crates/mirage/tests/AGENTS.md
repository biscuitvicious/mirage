# E2E Tests

> Integration tests using the Gauntlet harness. Tests CoW, whiteout, rename, mount semantics, threading, and real-world scenarios.

## Structure

All E2E integration tests compile into a single Cargo integration test binary (`e2e.rs`, with `#[path = "e2e/<category>.rs"]` submodules) so shared helpers and the `GAUNTLET_ENV` fixture live in one place and Android/CI only links and pushes one test binary.

| File | Focus |
|------|-------|
| `e2e.rs` | Crate root: `define_gauntlet_env!()`, `define_gauntlet_test_template!()`, `define_gauntlet_lib_test_template!()`, `define_gauntlet_bin_test_template!()`, `define_alpine_test_template!()`, and the 12 subsystem `mod` declarations |
| `e2e/bench.rs` | Benchmark tests (ignored by default): `io_loop` / `mixed` / `tar_stress` workloads on blocking and async `run_async` pump paths (`bench::`) |
| `e2e/bootstrap.rs` | Bootstrap hygiene (root-jail exec, inherited-fd, large payload), shell/execve/shebang parsing, non-UTF-8 args/env, `--clear-env`, scratch dynamic growth |
| `e2e/fds_and_ipc.rs` | `close_range`, `dup2`/`dup3`, synthetic FDs, lower FD CoW protection, `AF_UNIX` bind/connect/dgram/`SCM_RIGHTS`, inotify/fanotify watchers |
| `e2e/fs_metadata.rs` | `stat`/`statx`/`statfs`/`fstatfs`, `xattr`, `access`/`faccessat`, `chmod`/`fchmod`/`fchmodat2`/`chown`/`fchown`/`lchown`/`utimensat`/`futimens`/`truncate`/`ftruncate`/`link`/`mknod`/`fallocate` |
| `e2e/fs_paths.rs` | `open`/`openat`/`openat2`/`O_TMPFILE`/`AT_EMPTY_PATH`, `readdir`/`lseek`/`getdents`, symlinks, `readlink`, `chdir`/`getcwd`, relative workdir, non-UTF-8 paths |
| `e2e/identity.rs` | UID/GID, `getresuid`/`getresgid`, `getgroups`, `setfsuid`/`setfsgid`, `setuid`/`setgid`, virtual `chown`/SUID, UTS/`--hostname`/`sethostname`/`/proc/sys/kernel/*`, rlimits, seccomp filter/bypass |
| `e2e/mounts.rs` | Identity, bind, file bind, empty, absent, shadow, scratch, `/proc`, `--rootfs`, mount-point/ancestor invariants, root RO integrity, VFS cache coherency |
| `e2e/overlay.rs` | CoW, whiteouts, opaque dirs, multi-generation snapshots, `:absent` layers, `NAME_MAX`/`.wh.` escaping, copy-up metadata/hardlinks/inodes, overlay rename/rmdir/unlink |
| `e2e/process.rs` | Process API (Phases 5–10, M4): `Stdio`, `Child`, `output()`, `stream_output()`/`stream_lines()`, `pipe()`, `start_many()`, `run_async`/`spawn_async`, `run_in_guest`/`spawn_in_guest` closures, guest buffer `EFAULT` |
| `e2e/real_world.rs` | Real-world Alpine scenario tests (`alpine_test` template; includes ignored network/long-running tests) |
| `e2e/stress.rs` | Deep nesting, batch ops, fork/mmap race, distributed heavy filesystem stress tests |
| `e2e/threading.rs` | Multi-threaded fork/clone/`clone3`, non-leader `execve`, `vfork`, `exit_group`, signals, worker exit readdir preservation, concurrent exec stress |

## Test Pattern

```rust
define_gauntlet_env!();
define_gauntlet_test_template!();

#[apply(gauntlet_test)]
fn test_cow_workflow(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        write(overlay.lower("read_only.txt"), "I am immutable")?;
        Ok(())
    });
    let work = gauntlet.overlay("/work");

    gauntlet.run_sh("echo modified > /work/read_only.txt").ok();
    assert!(work.upper("read_only.txt").exists());
}
```

## Test Variants

Each `#[apply(gauntlet_test)]` generates **9 cases** (host) — the merged default matrix shared by the mount/VFS suite *and* the process-API suite:
1. `host_passthru` × `bin`/`lib` — no mounts, passthrough
2. `host_bind` × `bin`/`lib` — bind mount host root
3. `host_overlay` × `bin`/`lib` — overlay mount host root
4. `alpine_bind_lib` — bind of the Alpine minirootfs (foreign-userland: musl `/bin/sh`), library backend
5. `host_overlay_bpf_off` — overlay, seccomp disabled, binary backend
6. `host_overlay_bpf_off_lib` — overlay, seccomp disabled, library backend

On-device (`remote_exec = "adb"`): 7 alpine-only cases (bind/overlay × bpf on/off binary + `alpine_bind_lib`, `alpine_overlay_lib`, `alpine_overlay_bpf_off_lib`).

The `lib` backend exercises the embedded library in-process (`Mirage::run` in the test thread); `bin` runs the `mirage` CLI. Library-only tests (process API and in-guest closures) use `#[apply(gauntlet_lib_test)]` (5 host / 3 adb variants), and binary-only tests (e.g. `test_seccomp_bpf_filter`, which asserts on TCP-forwarded logs) use `#[apply(gauntlet_bin_test)]` (5 host / 2 adb variants). Additional seccomp-disabled coverage lives in the `alpine_overlay_bpf_off` case of `alpine_test` (used by `e2e/real_world.rs`).

Alpine tests need rootfs at path in `Alpine::new()` (defaults to `/dev/shm`). Missing = skipped.

## Kernel-Gated Syscall Tests

The suite runs on Android 11 (kernel 5.4) through current kernels. Syscalls
missing on old kernels return ENOSYS, so tests that exercise them early-return
(skip) when the guest kernel predates them:

- `gauntlet::caps::kernel_release()` parses `caps::host_uname()[2]` into a padded
  `[major, minor, patch]` once per process.
- `gauntlet::caps::supports_close_range()` — Linux 5.9+ (`close_range`).
- `gauntlet::caps::supports_openat2()` — Linux 5.6+ (`openat2`).
- `gauntlet::caps::supports_fchmodat2()` — Linux 6.6+ (`fchmodat2`).

Only tests *about* those syscalls use them as their subject. Tests that merely
need a "syscall the seccomp filter traces" use a universally available one
(e.g. `test_seccomp_bpf_filter` probes with `fstat`), so a kernel-gated syscall
is never used as a probe.

## Post-Execution Inspection

```rust
let report = gauntlet.run_sh("cmd").ok();
report.stdout(|o| o.contains("expected").not_contains("unexpected"));
report.stderr(|e| e.contains("error"));
report.contains("text in either stream");
report.overlay("/work", |ov| {
    ov.upper("file.txt").content_trimmed("new");
    ov.has_whiteout("gone.txt");
});
report.capture.stdout.line();
report.capture.stdout.single_match_single_capture(r"FD: (\d+)");
```

In-guest syscall probes use `gauntlet_probe!(&gauntlet, |probe| { ... })?` (from `gauntlet::probe`), which expands `mirage::register_guest_entrypoint!` directly at the caller's line.

## Bootstrap Hygiene Tests (`test_bootstrap_*`)

Regression tests for the posix_spawn bootstrap, in `e2e/bootstrap.rs`:

- `test_bootstrap_root_jail_exec_does_not_leak` — a `/` bind root jail (`root_jail()`
  helper: empty tmp dir at `/` + `/proc`,`/dev`,`/sys` identity + scout bind at
  `/.mirage/bin/scout`). If the trampoline's host-path exec ever reaches the
  hypervisor it is rewritten into the jail → ENOENT. Guards the `is_trampoline_exec`
  skip in the execve-wait loop.
- `test_bootstrap_root_jail_rejects_host_path_command` — host path as guest command
  fails cleanly at startup with `Startup failed at [Execve]` (error-pipe protocol).
- `test_bootstrap_guest_execve_under_root_jail` — guest-initiated `exec` of the
  bind-mounted scout resolves through VFS (execve-handler companion).
- `test_bootstrap_no_inherited_pipe_fds` — guest fd table (`echo /proc/self/fd/*`)
  must be identical across seccomp modes/backends and match a bare `/bin/sh`.
  Guards the sync-pipe close in the common child path.

To prove a test catches its bug, revert the corresponding fix and expect a failure.

## Commands

```bash
# All e2e tests (x86_64 only — ptrace fails under QEMU)
cargo test --workspace --test e2e --target x86_64-unknown-linux-gnu

# Single test with output
cargo test --test e2e test_cow_workflow -- --nocapture

# Single subsystem
cargo test --test e2e stress::
cargo test --test e2e threading::

# Benchmarks (ignored by default)
cargo test --workspace --test e2e -- bench:: --ignored
```

## Conventions

- Use `#[track_caller]` on validation methods so panics point to test line, not harness internals.
- `Command` is `#[must_use]` — execution only in `.ok()` / `.err()` / `.exit(n)`.
- Use `gauntlet.overlay("/work")` for post-test filesystem assertions.
