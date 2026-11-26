# E2E Tests

> Integration tests using the Gauntlet harness. Tests CoW, whiteout, rename, mount semantics, threading, and real-world scenarios.

## Structure

| File | Focus |
|------|-------|
| `e2e_gauntlet.rs` | CoW, whiteout, rename, mount semantics, symlinks, permissions, bootstrap hygiene (root-jail exec, inherited-fd), UTS virtualization (`--hostname` across `uname -n`, `hostname`, `$HOSTNAME`) — the mount/VFS suite on the shared `gauntlet_test` template |
| `e2e_process.rs` | Process API (Phases 5-8): `Stdio` redirection, `start()`/`Child` handle, `output()` capture, `stream_output()`/`stream_lines()` streaming, `pipe()` pipelines (text flow, MB-scale, early-close SIGPIPE, EOF propagation), `start_many()` multiplexed guests (per-child statuses, loop-serviced streams, MB output, clean batch failure), `run_in_guest`/`spawn_in_guest` closures (env→result round-trip, read through a bind mount, CoW write through an overlay, piped stdout, panic→error, unknown-entry fail-fast, multithreaded embedder, byte-level `uname` UTS fields: `nodename` NUL termination and passthrough fields, virtual `nodename`/`domainname` byte placement, exact 64-byte boundary, `getdomainname(3)`, `sethostname`/`setdomainname` `EPERM`/`EINVAL`/`EFAULT`/embedded-NUL/empty-name/fork-inheritance semantics) — on the **same** shared `gauntlet_test` template, skipping the binary-backend cases (embedder API is in-process only) |
| `e2e_stress.rs` | Deep nesting, batch ops, stress tests |
| `e2e_threading.rs` | Multi-threaded fork/clone scenarios |
| `e2e_real_world.rs` | Real-world scenario tests |
| `e2e_bench.rs` | Benchmark tests (ignored by default): io_loop / mixed / tar_stress workloads, each on the blocking path and (Phase 11) on the async `run_async` pump path |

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
    let runner = gauntlet.runner();
    let work = runner.overlay("/work");

    runner.sh("echo modified > /work/read_only.txt").ok();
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

The `lib` backend exercises the embedded library in-process (`Mirage::run` in the test thread); `bin` runs the `mirage` CLI. The process-API tests (`e2e_process.rs`) skip the binary-backend cases via `if !gauntlet.is_library() { return Ok(()); }` — the embedder API only exists in-process; the binary backend keeps full coverage through the report-terminator suites. Additional seccomp-disabled coverage lives in the `alpine_overlay_bpf_off` case of `alpine_test` (used by `e2e_real_world.rs`).

Alpine tests need rootfs at path in `Alpine::new()` (defaults to `/dev/shm`). Missing = skipped.

## Kernel-Gated Syscall Tests

The suite runs on Android 11 (kernel 5.4) through current kernels. Syscalls
missing on old kernels return ENOSYS, so tests that exercise them early-return
(skip) when the guest kernel predates them:

- `guest_kernel_release()` parses `get_host_uname()[2]` into a padded
  `[major, minor, patch]` once per process.
- `guest_supports_close_range()` — Linux 5.9+ (`close_range`).
- `guest_supports_openat2()` — Linux 5.6+ (`openat2`).

Only tests *about* those syscalls use them as their subject. Tests that merely
need a "syscall the seccomp filter traces" use a universally available one
(e.g. `test_seccomp_bpf_filter` probes with `fstat`), so a kernel-gated syscall
is never used as a probe.

## Post-Execution Inspection

```rust
let report = runner.sh("cmd").ok();
report.stdout(|o| o.contains("expected"));
report.stderr(|e| e.contains("error"));
report.contains("text in either stream");
report.capture.stdout.line();
report.capture.stdout.single_match_single_capture(r"FD: (\d+)");
```

## Bootstrap Hygiene Tests (`test_bootstrap_*`)

Regression tests for the posix_spawn bootstrap, in the `Bootstrap hygiene` section
at the end of `e2e_gauntlet.rs`:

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
cargo test --workspace --test e2e_gauntlet --target x86_64-unknown-linux-gnu

# Single test with output
cargo test test_cow_workflow -- --nocapture

# Stress tests
cargo test --test e2e_stress

# Threading tests
cargo test --test e2e_threading
```

## Conventions

- Use `#[track_caller]` on validation methods so panics point to test line, not harness internals.
- `Command` is `#[must_use]` — execution only in `.ok()` / `.err()` / `.exit(n)`.
- Use `runner.overlay("/work")` for post-test filesystem assertions.
