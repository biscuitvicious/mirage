# Gauntlet Test Harness Redesign

## TODO

- [x] **Phase 1: Scout Rename** (owner: maintainer)
- [x] **Phase 2: DRY Infrastructure** (owner: assistant)
- [x] **Phase 3: Type-State Gauntlet + Self-Contained Command** (owner: assistant)
- [x] **Phase 4: IntoArgs + Refined API** (owner: assistant)
- [x] **Phase 5: Gauntlet Unit Test Suite** (owner: assistant)
- [x] **Phase 6: Cleanup & Documentation** (owner: assistant)

---

## Goal

Redesign the Gauntlet test harness with type-state architecture, separating
environment configuration (`Gauntlet<Template>`) from command execution
(`Gauntlet<Frozen>`), replacing the borrowed `Exec<'a>` type with a
self-contained `Command`, and renaming test-helper to scout throughout.

## Why

### Problems with the current design

1. **No phase separation.** `Gauntlet` exposes configuration methods
   (`with_basic_tmp_overlay_mount`, `with_workdir`) and command methods
   (`sh`, `cmd`, `helper_sh`) on the same type. Nothing prevents calling
   `.sh()` before mounts are fully configured, or calling `with_mount()`
   after commands have already been issued against a different mount set.

2. **Borrowed `Exec<'a>`.** `Exec` holds `&'a Gauntlet<'a>` — a
   self-referential borrow that ties the Exec's lifetime to the Gauntlet.
   This forces sequential command creation (create → run → next), which is
   correct behavior, but the compiler can't enforce it — you can create two
   `Exec`s from the same `&Gauntlet` and the lifetimes won't catch misuse.

3. **Two-step execution.** `.run()` produces `CommandStatusInspector`,
   which must then be validated with `.ok()` / `.err()` / `.exit()`. The
   `#[must_use]` annotation on `CommandStatusInspector` helps, but it's a
   lint, not a hard error. Nothing prevents writing `gauntlet.sh("...").run();`
   and silently discarding the exit code.

4. **Scattered `CommandInvocation` construction.** `Exec::run()` calls
   `self.runner.mirage()` which builds a `CommandInvocation` — an extra
   intermediate type that just clones Gauntlet fields. The `mirage()` method
   is public but should never be called directly.

5. **Duplicated boilerplate.** The `GAUNTLET_ENV` static, `atexit` hook,
   and 10-variant `gauntlet_test` template are copy-pasted across 4 test files
   (~37 lines each). The `/proc`, `/dev`, `/sys`, `/tmp` mount block is repeated
   in 5 root constructors.

6. **Naming.** `TestHelper` is vague. `CommandStatusInspector` and
   `CommandResultInspector` are verbose. `Exec` conflates the command builder
   with the Unix `exec` syscall family.

### What the redesign achieves

- **Type-state pattern**: `Gauntlet<Template>` (configuring) → `.freeze()` →
  `Gauntlet<Frozen>` (executing). The compiler enforces that configuration
  happens before execution and cannot interleave.

- **Self-contained `Command`**: No lifetime parameter. Clones its state from
  `Gauntlet<Frozen>` at creation time. No back-reference to the Gauntlet.
  The frozen gauntlet can be reused for multiple commands.

- **Execution IS validation**: `.ok()` / `.err()` / `.exit(n)` on `Command`
  both execute the mirage subprocess AND validate the exit code in one step.
  There is no separate `.run()` method. There is no way to execute a command
  without asserting its exit code.

- **`Report`**: Merges `CommandStatusInspector` + `CommandResultInspector`
  into a single type returned by the terminators. Chainable inspection via
  `.stdout()`, `.stderr()`, `.log()`, `.overlay()`, `.contains()`.

- **Scout**: Renamed from test-helper. `Scout` (the struct), `scout/`
  (the crate), `/.mirage/bin/scout` (the mount point). Clearer purpose.

- **`IntoArgs`**: Accepts both `&str` (whitespace-split) and arrays. Used by
  `.scout(args)`, `.cmd(program, args)`, and `.args()`.

- **DRY macros**: `define_gauntlet_env!()` and `define_gauntlet_test_template!()`
  exported from the gauntlet crate, eliminating 4x duplication.

---

## Design Decisions

### Type-state markers: zero-sized types, no trait

```rust
pub struct Template;
pub struct Frozen;

pub struct Gauntlet<'a, State = Template> {
    mounts: Vec<Mount>,
    tmp: GauntletTemp,
    env: &'a GauntletEnv,
    envs: HashMap<String, String>,
    workdir: Option<String>,
    _state: PhantomData<State>,
}
```

`Template` and `Frozen` are zero-sized marker types. No trait needed —
methods are gated via `impl Gauntlet<'_, Template>` and
`impl Gauntlet<'_, Frozen>` blocks. The default `State = Template` means
existing constructor return types don't change (they already return
`Gauntlet` which is `Gauntlet<Template>`).

### freeze(self) / thaw(self) — consuming transitions

```rust
impl<'a> Gauntlet<'a, Template> {
    pub fn freeze(self) -> Gauntlet<'a, Frozen> {
        Gauntlet {
            mounts: self.mounts,
            tmp: self.tmp,
            env: self.env,
            envs: self.envs,
            workdir: self.workdir,
            _state: PhantomData,
        }
    }
}

impl<'a> Gauntlet<'a, Frozen> {
    pub fn thaw(self) -> Gauntlet<'a, Template> {
        Gauntlet {
            mounts: self.mounts,
            tmp: self.tmp,
            env: self.env,
            envs: self.envs,
            workdir: self.workdir,
            _state: PhantomData,
        }
    }
}
```

Both take `self` by value — the old state is consumed. `TempDir` ownership
moves with the struct. No `Arc`, no shared state. The Gauntlet is always
owned by exactly one binding.

### No Arc<RunContext>

Initially considered `Arc<RunContext>` for coexistence of frozen gauntlets
(e.g., original + probe variant). Rejected because:

- The Gauntlet is only ever used by one command builder chain at a time.
- rstest does NOT share the Gauntlet across `#[case]` variants — each case
  constructs a fresh instance. They share only the `GauntletEnv` (LazyLock).
- Commands are always consumed by `.ok()` before the next one is created —
  sequential, single-threaded.
- `TempDir` ownership transfers cleanly via `freeze()`/`thaw()`.

### Command is 'static — no lifetime parameter

```rust
pub struct Command {
    tmp_dir_path: PathBuf,
    mirage_cmd_path: PathBuf,
    mounts: Vec<Mount>,
    envs: HashMap<String, String>,
    workdir: Option<String>,
    run_counter: Arc<AtomicU32>,
    cmd: String,
    args: Vec<String>,
    cmd_mounts: Vec<Mount>,
    cmd_envs: HashMap<String, String>,
    cmd_workdir: Option<String>,
}
```

Wait — actually the Command needs a run counter to generate unique output
file paths. But we said no Arc. Let's reconsider.

The run counter lives on `Gauntlet<Frozen>` as an `AtomicU32`. When
`Gauntlet<Frozen>` creates a `Command` via `.sh()` / `.cmd()` / `.scout()`,
the Command gets its run ID immediately via `fetch_add(1)`. The Command then
owns its own `run_file_base_path` (a `PathBuf`). No need to share the counter.

Actually, `GauntletTemp` owns the `run_name_builder` (a `FixedWidthCounter`)
which generates sequential paths. The Command needs a path, not the counter.
Solution: `Gauntlet<Frozen>.sh()` calls `self.tmp.run_file_base_path()` to
get the next unique path, and stores it in the Command. No Arc needed.

But `GauntletTemp` needs to be mutable for `run_file_base_path()` (it
increments the counter). And `Gauntlet<Frozen>.sh()` takes `&self`. Options:

1. Use `Cell<FixedWidthCounter>` in `GauntletTemp` (single-threaded, no
   interior mutability needed beyond Cell).
2. Use `RefCell<FixedWidthCounter>` in `GauntletTemp`.
3. Use `AtomicU32` for the counter in `GauntletTemp`.

Since the test harness is single-threaded and `GauntletTemp` is never shared,
`Cell<FixedWidthCounter>` is the simplest. Or we could make
`FixedWidthCounter` use `Cell` internally. Or just use `RefCell`.

For the plan, the exact interior mutability strategy is an implementation
detail. The key point: no Arc, no shared ownership.

### Terminators: execution + validation in one call

```rust
impl Command {
    pub fn ok(self) -> Report { ... }
    pub fn err(self) -> Report { ... }
    pub fn exit(self, n: i32) -> Report { ... }
}
```

Each terminator:
1. Spawns the mirage subprocess
2. Tees stdout/stderr to capture files + live output
3. Waits for completion
4. Validates the exit code (panics on mismatch)
5. Returns `Report` for further inspection

There is no `.run()` method. There is no way to execute without validation.
The `Command` type itself is `#[must_use]` as an additional safety net.

### Report: merged inspection chain

```rust
pub struct Report {
    mounts: Vec<Mount>,
    envs: HashMap<String, String>,
    bin: PathBuf,
    args: Vec<String>,
    cmd: String,
    cmd_args: Vec<String>,
    cmd_mounts: Vec<Mount>,
    exit_code: Option<i32>,
    stdout: OutputInspector,
    stderr: OutputInspector,
    log: OutputInspector,
}
```

Replaces both `CommandStatusInspector` (exit code validation) and
`CommandResultInspector` (output inspection). The `Display` impl and all
inspection methods (`.stdout()`, `.stderr()`, `.log()`, `.overlay()`,
`.contains()`, `.contains_all()`, `.print_timings()`) move directly to
`Report`.

The `OutputCheck` builder pattern is preserved — `.stdout(|o| o.contains("foo"))`
still works.

### IntoArgs trait

```rust
pub trait IntoArgs {
    fn into_args(self) -> Vec<String>;
}

impl IntoArgs for &str { /* split_whitespace */ }
impl IntoArgs for String { /* split_whitespace */ }
impl IntoArgs for Vec<String> { /* identity */ }
impl<const N: usize> IntoArgs for [&str; N] { /* collect */ }
impl IntoArgs for Vec<&str> { /* collect */ }
```

Used by:
- `Gauntlet<Frozen>.scout(args: impl IntoArgs)` — direct scout invocation
- `Gauntlet<Frozen>.cmd(program: impl AsRef<str>, args: impl IntoArgs)` —
  binary + inline args
- `Command.args(args: impl IntoArgs)` — additional args after creation

`.sh(script)` does NOT use `IntoArgs` — the script is a single string body,
not whitespace-separated arguments.

### Scout dual syntax

Two different methods on different types:

1. **`Gauntlet<Frozen>.scout(args)`** — creates a `Command` that runs the
   scout binary directly with the given args. Equivalent to
   `.cmd("/.mirage/bin/scout", args).mount(scout_mount)`.

2. **`Command.scout()`** — adds the scout mount to an existing command.
   The command runs something else, with scout available inside the jail.
   Equivalent to `.mount(scout_mount)`.

This replaces the old `helper_sh()` / `helper_cmd()` pattern. Tests that
want to run scout directly use `.scout(args)`. Tests that want scout
available inside a shell script use `.sh("script").scout()`.

### Entry methods carry primary args inline

```rust
// On Gauntlet<Frozen>:
fn sh(&self, script: impl AsRef<str>) -> Command;
fn cmd(&self, program: impl AsRef<str>, args: impl IntoArgs) -> Command;
fn scout(&self, args: impl IntoArgs) -> Command;
```

Then chain `.env()`, `.mount()`, `.workdir()`, `.bpf_off()`,
then terminate with `.ok()` / `.err()` / `.exit()`.

### DRY macros

```rust
// In gauntlet crate, new module: fixtures.rs

/// Defines the `GAUNTLET_ENV` LazyLock static with atexit cleanup.
/// Usage: `define_gauntlet_env!();`
#[macro_export]
macro_rules! define_gauntlet_env {
    () => {
        static GAUNTLET_ENV: ::std::sync::LazyLock<::gauntlet::GauntletEnv> =
            ::std::sync::LazyLock::new(|| {
                extern "C" fn cleanup_gauntlet() {
                    GAUNTLET_ENV.cleanup();
                }
                unsafe { ::libc::atexit(cleanup_gauntlet); }

                ::gauntlet::GauntletEnv {
                    base_dir: ::gauntlet::BaseDir::new(env!("CARGO_WORKSPACE_DIR")),
                    tmp_dir: env!("CARGO_TARGET_TMPDIR").into(),
                    mirage_cmd_path: env!("CARGO_BIN_EXE_mirage").into(),
                    scout: ::gauntlet::Scout::new("/dev/shm"),
                    alpine: ::gauntlet::Alpine::new("/dev/shm"),
                }
            });
    };
}

/// Defines the 10-variant gauntlet_test template (5 variants × 2 seccomp modes).
#[macro_export]
macro_rules! define_gauntlet_test_template {
    () => { ... };
}

/// Defines the 4-variant alpine_test template (2 variants × 2 seccomp modes).
#[macro_export]
macro_rules! define_alpine_test_template {
    () => { ... };
}
```

Each test file becomes:
```rust
use gauntlet::*;
use rstest::rstest;
use rstest_reuse::{self, *};

define_gauntlet_env!();
define_gauntlet_test_template!();
```

Instead of ~37 lines of boilerplate.

### add_standard_mounts() extraction

5 root constructors (`with_host_identity_root`, `with_host_overlay_root`,
`with_alpine_bind_root`, `with_alpine_bind_rw_root`,
`with_alpine_overlay_root`) all contain the same block:

```rust
for sys_mnt in ["/proc", "/dev", "/sys"] {
    self.mounts.push(Mount { ... Identity ... });
}
self.mounts.push(Mount { ... /tmp bind ... });
```

Extract to:
```rust
fn add_standard_mounts(&mut self) {
    for sys_mnt in ["/proc", "/dev", "/sys"] {
        self.mounts.push(Mount {
            mount_point: PathBuf::from(sys_mnt),
            implementation: MountImplementation::Identity {
                mode: MountMode::DefaultReadWrite,
            },
        });
    }
    let tmp_host_path = self.tmp.create_mnt_pt_dir("/tmp", "bind");
    self.mounts.push(Mount {
        mount_point: PathBuf::from("/tmp"),
        implementation: MountImplementation::Bind {
            path: tmp_host_path,
            mode: MountMode::DefaultReadWrite,
        },
    });
}
```

### with_tmp_identity_mount(self) → (Self, PathBuf)

Change `add_tmp_identity_mount(&mut self) → PathBuf` to a consuming builder
method. Eliminates `mut gauntlet` in test function parameters.

### freeze() placement convention

```rust
// Config present — chain freeze off the last builder call
fn test_foo(gauntlet: Gauntlet) {
    let gauntlet = gauntlet.with_mount(...).freeze();
    gauntlet.sh("...").ok();
}

// No config — standalone freeze
fn test_bar(gauntlet: Gauntlet) {
    let gauntlet = gauntlet.freeze();
    gauntlet.sh("...").ok();
}

// with_tmp_identity_mount returns (Self, PathBuf) — destructure then freeze
fn test_baz(gauntlet: Gauntlet) {
    let (gauntlet, tmp) = gauntlet.with_tmp_identity_mount();
    let gauntlet = gauntlet.freeze();
    gauntlet.sh("...").ok();
}
```

---

## Current Architecture

### Types and their roles

| Type | File | Role |
|------|------|------|
| `Gauntlet<'a>` | `gauntlet/src/lib.rs` | Test orchestrator: mounts, temp dirs, env vars, workdir. Single type for both configuration and execution. |
| `GauntletEnv` | `gauntlet/src/lib.rs` | Shared environment: base dir, tmp dir, mirage binary path, TestHelper, Alpine rootfs. Lives in a `LazyLock` static. |
| `GauntletTemp` | `gauntlet/src/lib.rs` | Temp directory management: `TempDir`, run file naming, mount point dir creation. Owned by `Gauntlet`. |
| `Exec<'a>` | `gauntlet/src/command.rs` | Command builder. Holds `&'a Gauntlet<'a>` (borrowed back-reference), cmd, args, per-command mounts/envs/workdir. |
| `CommandInvocation<'a>` | `gauntlet/src/command.rs` | Execution engine. Holds `&'a GauntletTemp`, cloned mounts/envs, mirage path. Created by `Gauntlet::mirage()`, called by `Exec::run()`. |
| `CommandStatusInspector<'a>` | `gauntlet/src/output.rs` | Exit code validator. `#[must_use]`. `.ok()` / `.err()` / `.exit(n)` consume and produce `CommandResultInspector`. |
| `CommandResultInspector<'a>` | `gauntlet/src/output.rs` | Output inspection. `.stdout()` / `.stderr()` / `.log()` / `.overlay()` / `.contains()` / `.print_timings()`. Holds `Exec<'a>`. |
| `TestHelper` | `gauntlet/src/test_helper.rs` | Embedded binary manager. Lazy-extracts the test-helper binary to a temp file. Provides `.sh()` and `.cmd()` convenience methods. |
| `OutputInspector` | `gauntlet/src/output.rs` | Single output stream (stdout/stderr/log). Reads from capture file, provides `.line()`, `.contains()`, `.captures()`, `.content()`. |
| `OutputCheck<'a>` | `gauntlet/src/output.rs` | Builder for output validation within `.stdout()` / `.stderr()` closures. Accumulates failures, panics on first error. |

### Execution flow (current)

```
test function
  → Gauntlet::host_bind(&GAUNTLET_ENV)        // constructor, returns Gauntlet
  → gauntlet.with_basic_tmp_overlay_mount(...) // config builder, returns Self
  → gauntlet.sh("script")                      // creates Exec<'a> borrowing &Gauntlet
  → .run()                                     // calls self.runner.mirage().run(self)
  │   → Gauntlet::mirage()                     // creates CommandInvocation cloning Gauntlet fields
  │   → CommandInvocation::run(exec)           // spawns mirage, tees output, waits
  │   → returns CommandStatusInspector         // wraps exit code + CommandResultInspector
  → .ok()                                      // validates exit code == 0, returns CommandResultInspector
  → .stdout(|o| o.contains("foo"))            // inspects output, returns self
```

### Execution flow (after redesign)

```
test function
  → Gauntlet::host_bind(&GAUNTLET_ENV)        // constructor, returns Gauntlet<Template>
  → .with_basic_tmp_overlay_mount(...)         // config builder, returns Self (Template)
  → .freeze()                                  // consumes Template, returns Frozen
  → .sh("script")                              // creates Command (clones state, no lifetime)
  → .ok()                                      // spawns mirage + validates exit 0, returns Report
  → .stdout(|o| o.contains("foo"))            // inspects output, returns self
```

### Test file structure (current, ~37 lines of boilerplate per file)

```rust
// e2e_gauntlet.rs, e2e_stress.rs, e2e_threading.rs (identical):
static GAUNTLET_ENV: LazyLock<GauntletEnv> = LazyLock::new(|| -> GauntletEnv {
    extern "C" fn cleanup_gauntlet() { GAUNTLET_ENV.cleanup(); }
    unsafe { libc::atexit(cleanup_gauntlet); }

    const BASE_DIR: &str = env!("CARGO_WORKSPACE_DIR");
    const TMP_DIR: &str = env!("CARGO_TARGET_TMPDIR");
    const MIRAGE_CMD_PATH: &str = env!("CARGO_BIN_EXE_mirage");
    const TEST_HELPER_TMP_DIR: &str = "/dev/shm";
    const ALPINE_ROOTFS_TMP_DIR: &str = "/dev/shm";

    GauntletEnv {
        base_dir: BaseDir::new(BASE_DIR),
        tmp_dir: TMP_DIR.into(),
        mirage_cmd_path: MIRAGE_CMD_PATH.into(),
        scout: TestHelper::new(TEST_HELPER_TMP_DIR),
        alpine: Alpine::new(ALPINE_ROOTFS_TMP_DIR),
    }
});

#[template]
#[rstest]
#[case::host_passthru_w_sc(Gauntlet::host_passthru(&GAUNTLET_ENV))]
#[case::host_bind_w_sc(Gauntlet::host_bind(&GAUNTLET_ENV))]
#[case::host_overlay_w_sc(Gauntlet::host_overlay(&GAUNTLET_ENV))]
#[case::alpine_bind_w_sc(Gauntlet::alpine_bind(&GAUNTLET_ENV))]
#[case::alpine_overlay_w_sc(Gauntlet::alpine_overlay(&GAUNTLET_ENV))]
#[case::host_passthru_wo_sc(Gauntlet::host_passthru(&GAUNTLET_ENV).bpf_off())]
#[case::host_bind_wo_sc(Gauntlet::host_bind(&GAUNTLET_ENV).bpf_off())]
#[case::host_overlay_wo_sc(Gauntlet::host_overlay(&GAUNTLET_ENV).bpf_off())]
#[case::alpine_bind_wo_sc(Gauntlet::alpine_bind(&GAUNTLET_ENV).bpf_off())]
#[case::alpine_overlay_wo_sc(Gauntlet::alpine_overlay(&GAUNTLET_ENV).bpf_off())]
fn gauntlet_test(#[case] gauntlet: Gauntlet) -> Result<()> { Ok(()) }
```

### Test file structure (after, ~3 lines)

```rust
define_gauntlet_env!();
define_gauntlet_test_template!();
```

### Typical test function (current)

```rust
#[apply(gauntlet_test)]
fn test_cow_workflow(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        write(overlay.lower("read_only.txt"), "I am immutable")?;
        Ok(())
    });

    gauntlet.sh("touch /work/created_in_guest.txt").run().ok();
    gauntlet.sh("echo 'modified content' > /work/read_only.txt").run().ok();

    Ok(())
}
```

### Typical test function (after)

```rust
#[apply(gauntlet_test)]
fn test_cow_workflow(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        write(overlay.lower("read_only.txt"), "I am immutable")?;
        Ok(())
    }).freeze();

    gauntlet.sh("touch /work/created_in_guest.txt").ok();
    gauntlet.sh("echo 'modified content' > /work/read_only.txt").ok();

    Ok(())
}
```

---

## Findings

### Codebase inventory

| File | Lines | Role |
|------|-------|------|
| `test-harness/gauntlet/src/lib.rs` | 758 | Gauntlet, GauntletEnv, GauntletTemp, mount builders, root constructors |
| `test-harness/gauntlet/src/command.rs` | 327 | Exec, CommandInvocation, spawn logic, tee threads |
| `test-harness/gauntlet/src/output.rs` | 1295 | CommandStatusInspector, CommandResultInspector, OutputInspector, OutputCheck |
| `test-harness/gauntlet/src/test_helper.rs` | 121 | TestHelper — embedded binary, mount, sh/cmd helpers |
| `test-harness/gauntlet/src/mount.rs` | ~200 | Mount, MountMode, OverlayLayer types |
| `test-harness/gauntlet/src/alpine.rs` | ~100 | Alpine rootfs management |
| `tests/e2e_gauntlet.rs` | 3740 | ~96 test functions, main gauntlet test suite |
| `tests/e2e_stress.rs` | 694 | 6 stress tests |
| `tests/e2e_threading.rs` | 170 | 5 threading tests |
| `tests/e2e_real_world.rs` | 410 | 6 real-world scenario tests |

### Test function patterns

Most test functions follow one of these patterns:

**Pattern A: No config, straight to commands** (~30% of tests)
```rust
fn test_foo(gauntlet: Gauntlet) {
    gauntlet.sh("...").run().ok();
}
```
→ Becomes: `let gauntlet = gauntlet.freeze(); gauntlet.sh("...").ok();`

**Pattern B: Config then commands** (~55% of tests)
```rust
fn test_foo(gauntlet: Gauntlet) {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| { ... });
    gauntlet.sh("...").run().ok();
}
```
→ Becomes: `let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |o| { ... }).freeze(); gauntlet.sh("...").ok();`

**Pattern C: Identity mount (mut gauntlet)** (~5% of tests)
```rust
fn test_foo(mut gauntlet: Gauntlet) {
    let tmp = gauntlet.add_tmp_identity_mount(MountMode::ReadWrite);
    gauntlet.sh("...").run().ok();
}
```
→ Becomes: `let (gauntlet, tmp) = gauntlet.with_tmp_identity_mount(MountMode::ReadWrite); let gauntlet = gauntlet.freeze(); gauntlet.sh("...").ok();`

**Pattern D: Config + thaw cycle** (~10% of tests — complex multi-phase)
```rust
fn test_foo(gauntlet: Gauntlet) {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |o| { ... });
    gauntlet.sh("...").run().ok();
    // inspect overlay, then add more mounts
    // (currently just adds more commands, doesn't reconfigure)
}
```
→ Becomes: `let gauntlet = gauntlet.with_basic_tmp_overlay_mount(...).freeze(); gauntlet.sh("...").ok();`
(No thaw needed in most cases — if reconfiguration is needed, thaw → configure → freeze.)

### Sys mount duplication

5 root constructors contain this identical block:
```rust
for sys_mnt in ["/proc", "/dev", "/sys"] {
    self.mounts.push(Mount {
        mount_point: PathBuf::from(sys_mnt),
        implementation: MountImplementation::Identity {
            mode: MountMode::DefaultReadWrite,
        },
    });
}
let tmp_host_path = self.tmp.create_mnt_pt_dir("/tmp", "bind");
self.mounts.push(Mount {
    mount_point: PathBuf::from("/tmp"),
    implementation: MountImplementation::Bind {
        path: tmp_host_path,
        mode: MountMode::DefaultReadWrite,
    },
});
```

That's ~15 lines duplicated 5 times = 75 lines → extracted to one 15-line method.

---

## Phase Details

### Phase 1: Scout Rename (owner: maintainer)

**Scope**: Rename only. Zero behavior change.

- Rename `test-harness/test-helper/` → `test-harness/scout/`
- Rename `test-harness/gauntlet/src/test_helper.rs` → `scout.rs`
- Rename `TestHelper` → `Scout`
- Rename env var `TEST_HELPER_BIN_PATH` → `SCOUT_BIN_PATH`
- Rename mount path `/.mirage/bin/test-helper` → `/.mirage/bin/scout`
- Rename `helper_sh()` / `helper_cmd()` → `scout_sh()` / `scout_cmd()`
  (temporary names, refined to `.scout(args)` in Phase 4)
- Update all test file references
- Update `Cargo.toml` workspace members and dependency paths
- Update `build.rs` env var names
- Update `GAUNTLET_ENV` field name: `test_helper` → `scout`

**Commit**: `Rename test-helper → scout across workspace`

### Phase 2: DRY Infrastructure (owner: assistant)

**Scope**: Eliminate duplicated boilerplate. Zero behavior change.

- Add `test-harness/gauntlet/src/fixtures.rs`:
  - `define_gauntlet_env!()` macro (LazyLock + atexit + GauntletEnv construction)
  - `define_gauntlet_test_template!()` macro (10-variant template)
  - `define_alpine_test_template!()` macro (4-variant template)
- Update all 4 test files to use macros
- Extract `Gauntlet::add_standard_mounts(&mut self)` for `/proc`/`/dev`/`/sys`/`/tmp` block
- Change `add_tmp_identity_mount(&mut self) → PathBuf` to
  `with_tmp_identity_mount(self, mode: MountMode) → (Self, PathBuf)`
- Propagate init closure errors properly
  (replace `unwrap_or_else(|_| panic!(...))` with
  `unwrap_or_else(|e| panic!("...: {e:?}"))`)

**Commit**: `Extract shared gauntlet fixtures macros and DRY mount setup`

### Phase 3: Type-State Gauntlet + Self-Contained Command (owner: assistant)

**Scope**: The big migration. Two transformations in one pass over ~113 tests.

**Type-state changes:**
- Add `Template` / `Frozen` zero-sized marker types
- Add `State` generic parameter to `Gauntlet<'a, State = Template>` with `PhantomData<State>`
- Gate configuration methods to `impl Gauntlet<'_, Template>`:
  - `with_host_passthrough_root`, `with_host_identity_root`, `with_host_overlay_root`
  - `with_alpine_bind_root`, `with_alpine_bind_rw_root`, `with_alpine_overlay_root`
  - `with_basic_tmp_overlay_mount`, `with_tmp_overlay_mount`, `with_tmp_bind_mount`
  - `with_bind_mount`, `with_identity_mount`, `with_tmp_identity_mount`
  - `bpf_off`, `with_keep_tmp_dir`, `with_workdir`
  - `with_env`
- Gate command methods to `impl Gauntlet<'_, Frozen>`:
  - `sh`, `cmd`, `scout_sh`, `scout_cmd`
- Gate inspection methods to `impl<State> Gauntlet<'_, State>` (both phases):
  - `overlay`, `lower`, `upper`, `bind`, `identity`, `mount`
  - `root`, `is_root_jail`
- Add `Gauntlet<Template>::freeze(self) → Gauntlet<'a, Frozen>`
- Add `Gauntlet<Frozen>::thaw(self) → Gauntlet<'a, Template>`
- Root constructors (`host_passthru`, `host_bind`, etc.) return
  `Gauntlet<Template>` (unchanged due to default parameter)

**Command changes:**
- New `Command` type — no lifetime parameter, owns cloned state
- New `Report` type — replaces `CommandStatusInspector` + `CommandResultInspector`
- `Command.ok()` / `.err()` / `.exit(n)` — execute AND validate (no separate `.run()`)
- `Report` inherits all inspection methods from `CommandResultInspector`
- Remove `Exec<'a>`, `CommandInvocation<'a>`, `CommandStatusInspector<'a>`
- Remove `Gauntlet::mirage()` method

**Test migration (both transformations in one pass):**
1. Add `.freeze()` after last config call (or standalone `let gauntlet = gauntlet.freeze();`)
2. Change `.run().ok()` → `.ok()`, `.run().err()` → `.err()`, `.run().exit(n)` → `.exit(n)`

**freeze() placement convention:**
```rust
// Config present — chain freeze off last builder call
let gauntlet = gauntlet.with_mount(...).freeze();

// No config — standalone
let gauntlet = gauntlet.freeze();

// Tuple destructuring — destructure then freeze
let (gauntlet, tmp) = gauntlet.with_tmp_identity_mount();
let gauntlet = gauntlet.freeze();
```

**Interior mutability for run counter:**
`GauntletTemp` needs `run_file_base_path()` to work through `&self` (since
`Gauntlet<Frozen>.sh()` borrows `&self`). The `FixedWidthCounter` field will
use `Cell` or `RefCell` for interior mutability. Single-threaded, no contention.

**Commit**: `Introduce type-state Gauntlet<Template>/<Frozen> with self-contained Command`

### Phase 4: IntoArgs + Refined API (owner: assistant)

**Scope**: Polish the command entry points with ergonomic arg handling.

- Add `IntoArgs` trait with impls for `&str`, `String`, `Vec<String>`,
  `[&str; N]`, `Vec<&str>`
- Update `Gauntlet<Frozen>.cmd(program, args: impl IntoArgs)` — inline args
- Add `Gauntlet<Frozen>.scout(args: impl IntoArgs)` — direct scout invocation
- Add `Command.scout()` — mount-only (adds scout binary to the jail)
- Remove `scout_sh()` / `scout_cmd()` — replaced by `.scout(args)` and `.sh(...).scout()`
- Update scout tests:
  - `gauntlet.scout_sh("openat /foo O_RDONLY")` → `gauntlet.scout("openat /foo O_RDONLY")`
  - `gauntlet.scout_cmd().arg("access").arg("/foo")` → `gauntlet.scout(["access", "/foo"])`

**Commit**: `Add IntoArgs trait and refined scout/cmd/sh entry-point API`

### Phase 5: Gauntlet Unit Test Suite (owner: assistant)

**Scope**: Write comprehensive `#[cfg(test)] mod tests` for the gauntlet library itself.

- `lib.rs`: type-state transitions (freeze/thaw), consuming builders, mount accumulation, env/workdir propagation, TempDir cleanup
- `command.rs`: argument building, env var merging, mount merging, workdir precedence
- `output.rs`: Truncation policies, OutputContent categorization, OutputInspector line/captures/contains, Report Display formatting, Capture grouping
- `scout.rs`: binary extraction, mount point construction, sh/cmd method signatures
- `mount.rs`: Mount types, OverlayInspector, cmd_mnt_arg_specs formatting

**Commit**: `Add comprehensive unit test suite for gauntlet test harness`

### Phase 6: Cleanup & Documentation (owner: assistant)

**Scope**: Remove dead code, update documentation, final verification.

- Remove any deprecated/unused types or methods
- Update `AGENTS.md`:
  - New Gauntlet type-state architecture description
  - Updated "E2E Test Harness" section with new API
  - Updated code examples
- Update `test-harness/gauntlet/src/lib.rs` public exports
- Review remaining `FIXME` comments in gauntlet source
- Run full `./scripts/check-all-the-things`

**Commit**: `Update documentation and clean up after gauntlet redesign`

---

## Post-Phase 6: Direction Change

After completing phases 1-6, we reassessed the type-state design during a major refactor and changed direction. The original design used `Gauntlet<'a, Template>` / `Gauntlet<'a, Frozen>` with consuming `freeze()`/`thaw()` transitions. While this worked, it had a practical issue: test methods that needed post-execution filesystem inspection (overlay paths) had to bind the `Gauntlet` to a variable anyway, negating much of the type-state benefit.

### What Changed

- **Removed type-state pattern entirely**: `Gauntlet` is now a single struct with no lifetime or state type parameters
- **Builder methods take `&self`** instead of `self`: They return a new `Gauntlet` with modifications, keeping the original alive
- **`GauntletTemp` uses `Arc<GauntletTempInner>`**: The temp directory is reference-counted, so it stays alive as long as any `Gauntlet` or `Runner` holds a reference
- **`Runner` has no lifetime parameter**: It owns a cloned `Arc<GauntletTemp>`, so it's fully self-contained
- **`runner()` borrows from `Gauntlet`**: But since `Runner` owns its own `Arc`, the borrow is only needed during construction

### Why This Still Honors the Original Spirit

The original goals were:
1. **Compiler-enforced separation of config vs execution** → Now achieved by the fact that `Runner` (not `Gauntlet`) has `.sh()`, `.cmd()`, `.scout()` methods
2. **Self-contained `Command`** → Still true; `Command` clones everything it needs
3. **Terminators for execution + validation** → Still true; `.ok()`/`.err()`/`.exit(n)` pattern unchanged
4. **Clean test ergonomics** → Improved; simple tests can chain everything, complex tests bind only what they need
5. **Temp dir lifetime tied to test scope** → Now achieved via `Arc` instead of move semantics

The key insight was that the type-state pattern was solving a lifetime problem that `Arc` solves more elegantly, while still providing clear API separation between configuration and execution.

---

## Summary

| Phase | Scope | Tests Touched | Risk |
|-------|-------|---------------|------|
| 1. Scout Rename | Rename only | ~0 logic changes | Low |
| 2. DRY Infrastructure | Macros + helpers | ~0 logic changes | Low |
| 3. Type-State + Command | Merged: freeze/thaw + Command + terminators | ~113 (add `.freeze()`, remove `.run()`) | Medium |
| 4. IntoArgs + Refined API | New arg syntax, scout integration | ~15 scout tests | Low |
| 5. Gauntlet Unit Tests | Comprehensive unit test suite for gauntlet lib | ~0 (new tests) | Low |
| 6. Cleanup & Docs | Dead code, AGENTS.md | ~0 | Low |

Phase 3 is the big migration. Phases 1, 2, 4, 5, and 6 are incremental.
