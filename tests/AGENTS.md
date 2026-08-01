# E2E Tests

> Integration tests using the Gauntlet harness. Tests CoW, whiteout, rename, mount semantics, threading, and real-world scenarios.

## Structure

| File | Focus |
|------|-------|
| `e2e_gauntlet.rs` | CoW, whiteout, rename, mount semantics, symlinks, permissions |
| `e2e_stress.rs` | Deep nesting, batch ops, stress tests |
| `e2e_threading.rs` | Multi-threaded fork/clone scenarios |
| `e2e_real_world.rs` | Real-world scenario tests |
| `e2e_bench.rs` | Benchmark tests (ignored by default) |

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

Each `#[apply(gauntlet_test)]` generates 7 cases (3 mounts × 2 execution backends seccomp-on + 1 `host_overlay` seccomp-off):
1. `host_passthru` × `bin`/`lib` — no mounts, passthrough
2. `host_bind` × `bin`/`lib` — bind mount host root
3. `host_overlay` × `bin`/`lib` — overlay mount host root
4. `host_overlay_bpf_off` — overlay mount host root with seccomp disabled

The `lib` backend exercises the embedded library via the `librunner` helper binary (`Mirage::run`); `bin` runs the `mirage` CLI. `gauntlet_bin_test` (binary only) and `gauntlet_lib_test` (library only) provide 3-case templates for backend-specific assertions. Additional seccomp-disabled coverage lives in the `alpine_overlay_bpf_off` case of `alpine_test`.

Alpine tests need rootfs at path in `Alpine::new()` (defaults to `/dev/shm`). Missing = skipped.

## Post-Execution Inspection

```rust
let report = runner.sh("cmd").ok();
report.stdout(|o| o.contains("expected"));
report.stderr(|e| e.contains("error"));
report.contains("text in either stream");
report.capture.stdout.line();
report.capture.stdout.single_match_single_capture(r"FD: (\d+)");
```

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
