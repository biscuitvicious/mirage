# Remote ADB E2E Testing Plan

## TODO List

- [x] **Phase 1:** Scout simplification — remove `include_bytes!`, temp file logic; change to path-based
  - [x] 1a. Update `build.rs` to use predictable workspace path
  - [x] 1b. Update `scout.rs` to store path directly
  - [x] Clean build + test suite + commit
- [x] **Phase 2:** Runtime GauntletEnv resolution
  - [x] 2a. Change `BaseDir` to owned path
  - [x] 2b. Change `Alpine` constructor to accept tarball path
  - [x] 2c. Update `define_gauntlet_env!()` for runtime env vars
  - [x] Clean build + test suite + commit
- [x] **Phase 3:** Test template gating with `cfg(remote_exec)`
  - [x] Add conditional `define_gauntlet_test_template!()` macro
  - [x] Clean build + test suite + commit
- [x] **Phase 4:** Custom Cargo runner + bootstrap script
  - [x] Update `.cargo/config.toml`
  - [x] Create `scripts/android-test-helper.sh`
  - [x] Clean build + test suite + commit
- [x] **Phase 5:** Integration verification
  - [x] Verify local tests pass (x86_64)
  - [x] Verify remote alpine tests pass on emulator
  - [x] Fix x86_64-linux-android compilation
  - [x] Commit
- [x] **Phase 6:** Post-run sync back of kept dirs (deferred)

## Goal

Run the existing e2e test suite against an Android emulator or physical device via adb/ssh, with minimal changes to test code. The test binary itself runs on the device; the dev machine only cross-compiles and orchestrates.

## Strategy

- **Phase 1–3:** Pure refactor of the gauntlet harness — local tests continue to work exactly as before.
- **Phase 4–5:** Add a Cargo custom runner + bootstrap script for Android targets.
- **Phase 6:** Polish (sync-back, optimization).

## Core Invariants

1. `scout` is **always** built as a statically-linked musl binary (`<arch>-unknown-linux-musl`) in release mode, regardless of the test target.
2. The test binary runs **on the device**, not on the dev machine.
3. `GauntletEnv` is resolved **at runtime** from environment variables, falling back to compile-time constants for local tests.
4. Only **Alpine** mount strategies are used on Android; host passthrough/bind/overlay are gated out via `cfg(remote_exec)`.

---

## Phase 1: Scout Simplification

### 1a. `build.rs` — Predictable Output Path

**File:** `test-harness/gauntlet/build.rs`

**Changes:**
- Keep the sub-cargo-build logic (musl target, release mode, static linking).
- Change `CARGO_TARGET_DIR` from `OUT_DIR/scout-build` to `<workspace>/target/scout-release`.
- Remove the `copy_binary()` function entirely.
- Set `SCOUT_BIN_PATH` to the **original built binary path**:
  ```
  <workspace>/target/scout-release/<arch>-unknown-linux-musl/release/scout
  ```

**Why:** The binary must live at a predictable, discoverable path that both the gauntlet harness and the bootstrap script can reference without parsing volatile `OUT_DIR` hashes.

### 1b. `scout.rs` — Remove Embedding

**File:** `test-harness/gauntlet/src/scout.rs`

**Changes:**
- Remove `SCOUT_BYTES` and `include_bytes!`.
- Remove `host_cmd_sync: Mutex<Option<TempPath>>`.
- Remove `create()`, `release()`, `try_host_cmd_path()`.
- Change constructor to accept the host binary path directly:
  ```rust
  pub fn new(host_cmd_path: impl AsRef<Path>) -> Self
  ```
- `host_cmd_path()` returns the stored `PathBuf` directly.
- Update tests to match the simplified API.

**Impact on callers:**
- `define_gauntlet_env!()` changes from:
  ```rust
  Scout::new(SCOUT_TMP_DIR)
  ```
  to:
  ```rust
  Scout::new(PathBuf::from(env!("SCOUT_BIN_PATH")))
  ```

---

## Phase 2: Runtime GauntletEnv Resolution

### 2a. `BaseDir` — Owned Path

**File:** `test-harness/gauntlet/src/lib.rs`

**Changes:**
- Change `BaseDir` from storing `&'static str` to `PathBuf` (or `String`).
- Update constructor: `BaseDir::new(path: impl Into<PathBuf>)`.

### 2b. `Alpine` — Runtime Tarball Path

**File:** `test-harness/gauntlet/src/alpine.rs`

**Changes:**
- Change `Alpine::new(tmp_dir)` to `Alpine::new(tar_path, tmp_dir)`.
- Remove hardcoded `ALPINE_TAR_PATH` usage inside `Alpine`; the tarball path is now injected.
- `ALPINE_TAR_PATH` constant remains exported for convenience but is used by `define_gauntlet_env!()`.

### 2c. `define_gauntlet_env!()` — Runtime-First Resolution

**File:** `test-harness/gauntlet/src/fixtures.rs`

**Changes:**
Refactor the macro to read env vars at runtime, falling back to compile-time constants:

```rust
static GAUNTLET_ENV: LazyLock<GauntletEnv> = LazyLock::new(|| {
    let base_dir = env::var("MIRAGE_BASE_DIR")
        .unwrap_or_else(|_| env!("CARGO_WORKSPACE_DIR").into());
    let tmp_dir = env::var("MIRAGE_TMP_DIR")
        .unwrap_or_else(|_| env!("CARGO_TARGET_TMPDIR").into());
    let mirage_cmd = env::var("MIRAGE_BIN_PATH")
        .unwrap_or_else(|_| env!("CARGO_BIN_EXE_mirAGE").into());
    let scout_path = env::var("MIRAGE_SCOUT_PATH")
        .unwrap_or_else(|_| env!("SCOUT_BIN_PATH").into());
    let alpine_tar = env::var("MIRAGE_ALPINE_TAR_PATH")
        .unwrap_or_else(|| {
            let arch = std::env::consts::ARCH;
            format!("{}/test-harness/gauntlet/assets/alpine-minirootfs-3.23.2-{}.tar.gz",
                base_dir, arch)
        });

    GauntletEnv {
        base_dir: BaseDir::new(base_dir),
        tmp_dir: tmp_dir.into(),
        mirage_cmd_path: mirage_cmd.into(),
        scout: Scout::new(scout_path.into()),
        alpine: Alpine::new(alpine_tar.into(), tmp_dir.into()),
    }
});
```

**Remote execution:** The bootstrap script exports these vars before invoking the test binary on device:
```bash
export MIRAGE_BASE_DIR=/data/local/tmp/mirage-test
export MIRAGE_TMP_DIR=/data/local/tmp/mirage-test/tmp
export MIRAGE_BIN_PATH=/data/local/tmp/mirage-test/mirage
export MIRAGE_SCOUT_PATH=/data/local/tmp/mirage-test/scout
export MIRAGE_ALPINE_TAR_PATH=/data/local/tmp/mirage-test/alpine-rootfs.tar.gz
```

---

## Phase 3: Test Template Gating

**File:** `test-harness/gauntlet/src/fixtures.rs`

**Changes:**
Add a `cfg(remote_exec)` gated version of `define_gauntlet_test_template!()` that only generates Alpine variants:

```rust
#[cfg(not(remote_exec))]
#[macro_export]
macro_rules! define_gauntlet_test_template { /* 10 variants */ }

#[cfg(remote_exec)]
#[macro_export]
macro_rules! define_gauntlet_test_template {
    () => {
        #[template]
        #[rstest]
        #[case::alpine_bind_bpf_on(::gauntlet::Gauntlet::alpine_bind(&GAUNTLET_ENV))]
        #[case::alpine_overlay_bpf_on(::gauntlet::Gauntlet::alpine_overlay(&GAUNTLET_ENV))]
        #[case::alpine_bind_bpf_off(::gauntlet::Gauntlet::alpine_bind(&GAUNTLET_ENV).bpf_off())]
        #[case::alpine_overlay_bpf_off(::gauntlet::Gauntlet::alpine_overlay(&GAUNTLET_ENV).bpf_off())]
        fn gauntlet_test(#[case] gauntlet: ::gauntlet::Gauntlet) {}
    };
}
```

**Test files:** No changes needed — `#[apply(gauntlet_test)]` adapts automatically.

---

## Phase 4: Cargo Runner + Bootstrap Script

### 4a. `.cargo/config.toml`

**Changes:**
```toml
[target.aarch64-linux-android]
rustflags = ["--cfg", 'remote_exec="adb"']
runner = "scripts/android-test-helper.sh"
```

For `aarch64-unknown-linux-musl`, the runner is selected conditionally (either QEMU for CI or the Android helper for device testing). This can be done via an env var override or a separate config profile.

### 4b. `scripts/android-test-helper.sh`

**New file.**

Responsibilities:
1. **Determine target** from the test binary path.
2. **Set up device paths:**
   ```
   /data/local/tmp/mirage-test/
   /data/local/tmp/mirage-test/tmp/
   /data/local/tmp/mirage-test/tests/
   ```
3. **Sync artifacts:** Push `mirage`, `scout`, `alpine-rootfs.tar.gz`, and the test binary to the device. (MVP: always push. Optimize later with checksum cache.)
4. **Make binaries executable.**
5. **Run the test binary** on device with the `MIRAGE_*` env vars exported.
6. **Forward output and exit code** back to Cargo.

```bash
#!/bin/bash
set -e

TEST_BINARY="$1"; shift
TARGET=$(basename "$(dirname "$(dirname "$TEST_BINARY")")")

DEVICE="${MIRAGE_DEVICE_SERIAL:-}"
REMOTE_HOST="${MIRAGE_REMOTE_HOST:-}"
ADB="adb ${DEVICE:+-s $DEVICE}"
[ -n "$REMOTE_HOST" ] && ADB="ssh $REMOTE_HOST $ADB"

DEVICE_BASE="/data/local/tmp/mirage-test"
DEVICE_TMP="$DEVICE_BASE/tmp"
DEVICE_TESTS="$DEVICE_BASE/tests"

# Create dirs
$ADB shell "mkdir -p $DEVICE_TMP $DEVICE_TESTS"

# Sync artifacts (MVP: always push)
$ADB push "target/$TARGET/release/mirage" "$DEVICE_BASE/mirage"
$ADB push "$(env SCOUT_BIN_PATH)" "$DEVICE_BASE/scout"  # or resolved path
$ADB push "test-harness/gauntlet/assets/alpine-rootfs-3.23.2-aarch64.tar.gz" "$DEVICE_BASE/alpine-rootfs.tar.gz"
$ADB push "$TEST_BINARY" "$DEVICE_TESTS/"

# Make executable
$ADB shell "chmod 755 $DEVICE_BASE/mirage $DEVICE_BASE/scout $DEVICE_TESTS/$(basename "$TEST_BINARY")"

# Run
$ADB shell "\
  export MIRAGE_BASE_DIR=$DEVICE_BASE && \
  export MIRAGE_TMP_DIR=$DEVICE_TMP && \
  export MIRAGE_BIN_PATH=$DEVICE_BASE/mirage && \
  export MIRAGE_SCOUT_PATH=$DEVICE_BASE/scout && \
  export MIRAGE_ALPINE_TAR_PATH=$DEVICE_BASE/alpine-rootfs.tar.gz && \
  cd $DEVICE_BASE && \
  ./tests/$(basename "$TEST_BINARY") $@"
```

---

## Phase 5: Integration Verification

**Checklist:**
1. `cargo test --workspace --lib` passes (local unit tests).
2. `cargo test --test e2e_gauntlet` passes locally (x86_64, 10 variants).
3. `cargo test --test e2e_gauntlet --target aarch64-linux-android` deploys and runs on emulator (4 alpine variants).
4. `test_cow_workflow` passes remotely.

---

## Phase 6: Post-Run Sync Back (Deferred)

After the test binary finishes, the runner script checks for preserved gauntlet temp dirs on the device and syncs them back:

```bash
# After test exits
LOCAL_SYNC="tests/tmp/android-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$LOCAL_SYNC"

for dir in $($ADB shell "ls $DEVICE_TMP | grep '^gauntlet-'"); do
    $ADB pull "$DEVICE_TMP/$dir" "$LOCAL_SYNC/"
done

$ADB shell "rm -rf $DEVICE_TMP/gauntlet-*"
```

This only syncs dirs that were preserved (kept by `KEEP_GAUNTLET_TMP` or from panics), since the device-side `GauntletTemp` Drop impl already cleans up non-preserved dirs.

---

## Files to Touch

| Phase | File | Change |
|-------|------|--------|
| 1 | `test-harness/gauntlet/build.rs` | Predictable workspace target dir |
| 1 | `test-harness/gauntlet/src/scout.rs` | Remove embedding, simplify to path holder |
| 2 | `test-harness/gauntlet/src/lib.rs` | `BaseDir` owned path |
| 2 | `test-harness/gauntlet/src/alpine.rs` | Accept tarball path in constructor |
| 2 | `test-harness/gauntlet/src/fixtures.rs` | Runtime env resolution |
| 3 | `test-harness/gauntlet/src/fixtures.rs` | `cfg(remote_exec)` template gating |
| 4 | `.cargo/config.toml` | Add runner + rustflags |
| 4 | `scripts/android-test-helper.sh` | New bootstrap script |
| 5 | `tests/e2e_gauntlet.rs` | Verify no changes needed |

---

## Open Items

1. **Temp dir naming with test function names:** The user wants to include the test filename and function/case name in the gauntlet temp directory. This requires either `module_path!()` (which may or may not capture rstest case names depending on expansion details) or threading names through the gauntlet template. **Deferred to Phase 6+.**
2. **Checksum-based lazy sync:** Replace always-push with sha256/md5 comparison in the bootstrap script. **Deferred to Phase 6.**
3. **Signal forwarding:** Ctrl-C handling during remote test execution. **Deferred to Phase 6.**
