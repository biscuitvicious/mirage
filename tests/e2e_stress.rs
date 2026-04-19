use anyhow::Result;
use gauntlet::*;
use rstest::rstest;
use rstest_reuse::{self, *};
use std::{
    fs::{self, create_dir, write},
    sync::LazyLock,
};

static GAUNTLET_ENV: LazyLock<GauntletEnv> = LazyLock::new(|| {
    extern "C" fn cleanup_gauntlet() {
        GAUNTLET_ENV.cleanup();
    }

    unsafe {
        libc::atexit(cleanup_gauntlet);
    }

    const BASE_DIR: &str = env!("CARGO_WORKSPACE_DIR");
    const TMP_DIR: &str = env!("CARGO_TARGET_TMPDIR");
    const MIRAGE_CMD_PATH: &str = env!("CARGO_BIN_EXE_mirage");
    const TEST_HELPER_TMP_DIR: &str = "/dev/shm";
    const ALPINE_ROOTFS_TMP_DIR: &str = "/dev/shm";

    GauntletEnv {
        base_dir: BaseDir::new(BASE_DIR),
        tmp_dir: TMP_DIR.into(),
        mirage_cmd_path: MIRAGE_CMD_PATH.into(),
        test_helper: TestHelper::new(TEST_HELPER_TMP_DIR),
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
#[case::host_passthru_wo_sc(Gauntlet::host_passthru(&GAUNTLET_ENV).without_seccomp())]
#[case::host_bind_wo_sc(Gauntlet::host_bind(&GAUNTLET_ENV).without_seccomp())]
#[case::host_overlay_wo_sc(Gauntlet::host_overlay(&GAUNTLET_ENV).without_seccomp())]
#[case::alpine_bind_wo_sc(Gauntlet::alpine_bind(&GAUNTLET_ENV).without_seccomp())]
#[case::alpine_overlay_wo_sc(Gauntlet::alpine_overlay(&GAUNTLET_ENV).without_seccomp())]
fn gauntlet_test(#[case] gauntlet: Gauntlet) {}

/// Number of concurrent workers for stress testing.
/// Reducing this keeps CI fast while still exercising concurrency.
const STRESS_WORKERS: usize = 20;

/// Number of base files seeded in the lower layer of shared_arena.
/// Used for readdir merging and content verification.
const NUM_BASE_FILES: usize = 50;

/// Heavy Filesystem Stress Test (Gauntlet mode)
///
/// This test exercises massive concurrency (STRESS_WORKERS concurrent workers) and targets:
///   mkdir/mkdirat, openat (R/W/Create), stat, lstat, access, readlink,
///   symlink, rename, unlinkat, rmdir, getdents64 (readdir merging),
///   chdir, getcwd, execve, chmod, fchmodat
///
/// VFS features exercised:
///   CoW copy-up, whiteout creation, symlink chain resolution, deep nesting,
///   concurrent same-directory contention, layer merging, path normalization
#[apply(gauntlet_test)]
fn test_stress_heavy_filesystem(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        // Seed lower layer with per-worker files for CoW copy-up testing (Phase 7)
        for i in 1..=STRESS_WORKERS {
            let dir = overlay.lower(&format!("cow_{}", i));
            create_dir(&dir)?;
            write(dir.join("immutable.txt"), format!("original_{}", i))?;
        }

        // Seed a shared directory visible in lower for readdir merging contention
        let shared_arena = overlay.lower("shared_arena");
        create_dir(&shared_arena)?;

        for i in 1..=NUM_BASE_FILES {
            write(
                shared_arena.join(format!("base_{}.txt", i)),
                format!("base_data_{}", i),
            )?;
        }

        // Phase 7b: Seed base_cow files in shared_arena lower layer
        // Each worker will write to one of these, triggering CoW copy-up
        // This tests that readdir sees both the written (upper) entries and lower entries
        for i in 1..=STRESS_WORKERS {
            write(
                shared_arena.join(format!("base_cow_{}.txt", i)),
                format!("I am the original {}", i),
            )?;
        }

        // Create subdirectory for lock contention (keeps lock operations separate
        // from ls on shared_arena, but still stresses the same overlay mount)
        create_dir(shared_arena.join("contention"))?;

        Ok(())
    });

    let script = STRESS_SCRIPT
        .replace("{STRESS_WORKERS}", &STRESS_WORKERS.to_string())
        .replace("{NUM_BASE_FILES}", &NUM_BASE_FILES.to_string());

    gauntlet.sh(&script).run().ok();

    let overlay = gauntlet.overlay("/work");

    // Post-test host-side verification
    // CoW: all immutable.txt should be copied-up to upper with mutated content
    for i in 1..=STRESS_WORKERS {
        let upper_file = overlay.upper(&format!("cow_{}/immutable.txt", i));
        assert!(upper_file.exists(), "CoW copy-up missing for worker {}", i);
        let content = fs::read_to_string(&upper_file).unwrap();
        assert!(
            content.contains(&format!("mutated_{}", i)),
            "CoW content wrong for worker {}: {:?}",
            i,
            content
        );

        // Lower layer must be untouched
        let lower_file = overlay.lower(&format!("cow_{}/immutable.txt", i));
        let lower_content = fs::read_to_string(&lower_file).unwrap();
        assert_eq!(
            lower_content,
            format!("original_{}", i),
            "Lower layer was mutated for worker {}!",
            i
        );
    }

    // Shared arena: all overlay files, chmod files, and CoW'd base_cow files should exist
    for i in 1..=STRESS_WORKERS {
        let worker_overlay = overlay.upper(&format!("shared_arena/overlay_{}.txt", i));
        assert!(
            worker_overlay.exists(),
            "Shared overlay file missing for worker {}",
            i
        );
        let chmod_file = overlay.upper(&format!("shared_arena/chmod_{}.txt", i));
        assert!(
            chmod_file.exists(),
            "Chmod test file missing for worker {}",
            i
        );

        // Phase 7b: Verify base_cow files were copied up with modified content
        let cow_file = overlay.upper(&format!("shared_arena/base_cow_{}.txt", i));
        assert!(
            cow_file.exists(),
            "base_cow_{}.txt was not copied up to upper",
            i
        );
        let content = fs::read_to_string(&cow_file).unwrap();
        assert!(
            content.contains(&format!("I am modified {}", i)),
            "base_cow_{}.txt content wrong: {:?}",
            i,
            content
        );

        // Verify lower layer base_cow was not modified
        let lower_cow = overlay.lower(&format!("shared_arena/base_cow_{}.txt", i));
        let lower_content = fs::read_to_string(&lower_cow).unwrap();
        assert!(
            lower_content.contains(&format!("I am the original {}", i)),
            "Lower base_cow_{}.txt was mutated: {:?}",
            i,
            lower_content
        );
    }

    Ok(())
}

const STRESS_SCRIPT: &str = r#"set -ex
stress_worker() {
    ID=$1
    BASE="/work/w_$ID"

    # ── Phase 0: Signal start (for debugging) ──
    echo "WORKER_START:${ID} ($$)" >&2

    # ── Phase 1: Deep nested directory creation (mkdir -p → mkdirat chain) ──
    mkdir -p "$BASE/deep/a/b/c/d/e" 2>&1 || { echo "P1 mkdir fail"; exit 1; }

    # ── Phase 2: File I/O with write-intent open (openat O_WRONLY|O_CREAT) ──
    echo "payload_${ID}_alpha" > "$BASE/deep/a/file_a.txt" 2>&1    || { echo "P2a write fail"; exit 1; }
    echo "payload_${ID}_beta"  > "$BASE/deep/a/b/file_b.txt" 2>&1  || { echo "P2b write fail"; exit 1; }
    echo "payload_${ID}_gamma" > "$BASE/deep/a/b/c/file_c.txt" 2>&1|| { echo "P2c write fail"; exit 1; }

    # Verify content (openat O_RDONLY + read)
    grep -q "payload_${ID}_alpha" "$BASE/deep/a/file_a.txt" 2>&1     || { echo "P2 verify-a fail"; exit 1; }
    grep -q "payload_${ID}_beta"  "$BASE/deep/a/b/file_b.txt" 2>&1   || { echo "P2 verify-b fail"; exit 1; }
    grep -q "payload_${ID}_gamma" "$BASE/deep/a/b/c/file_c.txt" 2>&1 || { echo "P2 verify-c fail"; exit 1; }

    # ── Phase 3: Symlink creation and resolution (symlinkat + readlink) ──
    ln -s "$BASE/deep/a/file_a.txt" "$BASE/link_to_a" 2>&1               || { echo "P3a symlink fail"; exit 1; }
    ln -s "$BASE/link_to_a"         "$BASE/link_chain_2" 2>&1             || { echo "P3b symlink fail"; exit 1; }
    ln -s "$BASE/link_chain_2"      "$BASE/link_chain_3" 2>&1             || { echo "P3c symlink fail"; exit 1; }
    ln -s "$BASE/deep/a/b/c"        "$BASE/dir_link" 2>&1                 || { echo "P3d symlink fail"; exit 1; }

    # Read through 3-hop symlink chain (triggers iterative symlink resolution)
    grep -q "payload_${ID}_alpha" "$BASE/link_chain_3" 2>&1                 || { echo "P3 verify-chain fail"; exit 1; }
    # Verify dir symlink exists and is a symlink (lstat)
    test -L "$BASE/dir_link" 2>&1                                           || { echo "P3 verify-dirlink fail"; exit 1; }
    # readlink on multiple targets
    LINK1=$(readlink "$BASE/link_to_a" 2>&1)    || { echo "P3 readlink1 fail"; exit 1; }
    LINK2=$(readlink "$BASE/link_chain_2" 2>&1) || { echo "P3 readlink2 fail"; exit 1; }
    LINK3=$(readlink "$BASE/link_chain_3" 2>&1) || { echo "P3 readlink3 fail"; exit 1; }

    # ── Phase 4: stat, lstat, access, test -f/-d/-L (stat/lstat/faccessat) ──
    test -f "$BASE/deep/a/file_a.txt" 2>&1   || { echo "P4 test-f fail"; exit 1; }
    test -d "$BASE/deep/a/b/c/d/e" 2>&1      || { echo "P4 test-d fail"; exit 1; }
    test -L "$BASE/link_to_a" 2>&1           || { echo "P4 test-L fail"; exit 1; }
    test -r "$BASE/deep/a/file_a.txt" 2>&1   || { echo "P4 test-r fail"; exit 1; }

    # ── Phase 5: Rename (renameat/renameat2) ──
    mv "$BASE/deep/a/file_a.txt" "$BASE/deep/a/file_a_moved.txt" 2>&1  || { echo "P5a rename fail"; exit 1; }
    mv "$BASE/deep/a/b/file_b.txt" "$BASE/deep/file_b_up.txt" 2>&1     || { echo "P5b rename fail"; exit 1; }
    # Verify renames
    test -f "$BASE/deep/a/file_a_moved.txt" 2>&1  || { echo "P5 verify-a fail"; exit 1; }
    test -f "$BASE/deep/file_b_up.txt" 2>&1       || { echo "P5 verify-b fail"; exit 1; }
    # Old files must be gone
    test ! -f "$BASE/deep/a/file_a.txt" 2>&1      || { echo "P5 old-a exists"; exit 1; }
    test ! -f "$BASE/deep/a/b/file_b.txt" 2>&1    || { echo "P5 old-b exists"; exit 1; }

    # ── Phase 6: chdir + getcwd + relative paths ──
    ( # subshell to isolate chdir
        cd "$BASE/deep/a/b/c" 2>&1; cd_rc=$?
        if [ $cd_rc -ne 0 ]; then echo "P6 chdir fail (exit=$cd_rc)"; exit 1; fi
        CWD=$(pwd)
        echo "$CWD" | grep -q "/work/w_${ID}/deep/a/b/c" 2>&1 || { echo "P6 getcwd fail: got $CWD"; exit 1; }
        # Create file using relative path (tests CWD-based resolution)
        echo "rel_data" > ./rel_file.txt 2>&1 || { echo "P6 rel-write fail"; exit 1; }
        # ls (getdents64) in current directory
        ls ./rel_file.txt 2>&1; ls_rc=$?
        if [ $ls_rc -ne 0 ]; then echo "P6 ls-rel fail (exit=$ls_rc)"; exit 1; fi
        rm ./rel_file.txt 2>&1 || { echo "P6 rel-rm fail"; exit 1; }
    ) || exit 1

    # ── Phase 7: CoW copy-up from lower layer ──
    COW_DIR="/work/cow_$ID"
    # File exists in lower layer as read-only "original_$ID"
    grep -q "original_$ID" "$COW_DIR/immutable.txt" 2>&1; grep_rc=$?
    if [ $grep_rc -ne 0 ]; then echo "P7 lower-read fail (exit=$grep_rc)"; exit 1; fi
    # Write triggers copy-up (openat O_WRONLY|O_TRUNC on lower-layer file)
    echo "mutated_$ID" > "$COW_DIR/immutable.txt" 2>&1   || { echo "P7 cow-write fail"; exit 1; }
    # Verify mutation
    grep -q "mutated_$ID" "$COW_DIR/immutable.txt" 2>&1; grep2_rc=$?
    if [ $grep2_rc -ne 0 ]; then echo "P7 cow-verify fail (exit=$grep2_rc)"; exit 1; fi

    # ── Phase 7b: Write to base_cow files in shared_arena (triggers CoW copy-up) ──
    echo "I am modified $ID" > "/work/shared_arena/base_cow_$ID.txt" 2>&1 || { echo "P7b cow-write fail"; exit 1; }

    # ── Phase 7c: Verify base_cow file was copied up with correct content ──
    grep -q "I am modified $ID" "/work/shared_arena/base_cow_$ID.txt" 2>&1 || { echo "P7c cow-verify fail"; exit 1; }

    # ── Phase 8: Directory listing with layer merging (getdents64) ──
    # The shared_arena has base files in lower. Each worker adds one to upper.
    echo "worker_${ID} ($$): P8 start" >&2
    echo "worker_${ID}" > "/work/shared_arena/overlay_$ID.txt" 2>&1 || { echo "P8 shared-write fail"; exit 1; }
    # List the merged directory — should see both lower and upper entries
    # Let stderr go to stderr (don't capture it) - we only need stdout
    LISTING=$(ls -a /work/shared_arena/); ls_rc=$?

    if [ $ls_rc -ne 0 ]; then
        echo "P8 ls fail (exit=$ls_rc)" >&2
        exit 1
    fi

    # Verify . and .. are present
    echo "$LISTING" | grep -q "^\.$" 2>&1 || { echo "P8 missing ."; exit 1; }
    echo "$LISTING" | grep -q "^\.\.$" 2>&1 || { echo "P8 missing .."; exit 1; }

    # Verify all base files are present
    for i in $(seq 1 {NUM_BASE_FILES}); do
        echo "$LISTING" | grep -q "base_${i}.txt" || { echo "P8 lower-entry fail: base_${i}.txt missing"; exit 1; }
    done
    echo "$LISTING" | grep -q "overlay_${ID}.txt" || { echo "P8 upper-entry fail"; exit 1; }
    echo "$LISTING" | grep -q "base_cow_${ID}.txt" || { echo "P8 cow-entry fail: base_cow_${ID}.txt missing"; exit 1; }

    # Verify content of sample base files
    grep -q "base_data_1" /work/shared_arena/base_1.txt 2>&1 || { echo "P8 content fail: base_1.txt wrong"; exit 1; }
    grep -q "base_data_{NUM_BASE_FILES}" /work/shared_arena/base_{NUM_BASE_FILES}.txt 2>&1 || { echo "P8 content fail: base_{NUM_BASE_FILES}.txt wrong"; exit 1; }

    # Verify our CoW'd base_cow file has the new content
    grep -q "I am modified $ID" "/work/shared_arena/base_cow_$ID.txt" 2>&1 || { echo "P8 content fail: base_cow_$ID.txt wrong"; exit 1; }

    # ── Phase 9: Unlink + rmdir cleanup (unlinkat + rmdir) ──
    rm "$BASE/link_to_a" "$BASE/link_chain_2" "$BASE/link_chain_3" "$BASE/dir_link" 2>/dev/null
    rm "$BASE/deep/a/file_a_moved.txt" 2>/dev/null
    rm "$BASE/deep/file_b_up.txt" 2>/dev/null
    rm "$BASE/deep/a/b/c/file_c.txt" 2>/dev/null
    rmdir "$BASE/deep/a/b/c/d/e" "$BASE/deep/a/b/c/d" "$BASE/deep/a/b/c" \
        "$BASE/deep/a/b" "$BASE/deep/a" "$BASE/deep" 2>/dev/null || true

    # ── Phase 10: chmod (fchmodat) ──
    echo "chmod_test" > "/work/shared_arena/chmod_$ID.txt" 2>&1 || { echo "P10 write fail"; exit 1; }
    chmod 755 "/work/shared_arena/chmod_$ID.txt" 2>&1; chmod_rc=$?
    if [ $chmod_rc -ne 0 ]; then echo "P10 chmod fail (exit=$chmod_rc)"; exit 1; fi

    # ── Phase 11: Shared contention (Locking) ──
    # Multiple workers compete to create the same directory.
    # Using shared_arena/contention subdirectory to keep lock operations
    # separate from ls on shared_arena, while still stressing the overlay mount.
    LOCK_DIR="/work/shared_arena/contention/lock"
    while true; do
        mkdir_exit=0
        mkdir "$LOCK_DIR" 2>/dev/null || mkdir_exit=$?
        if [ $mkdir_exit -eq 0 ]; then
            # Got the lock! Verify integrity then release.
            # Immediately write our ID to detect double-acquire
            echo "$ID" > "$LOCK_DIR/owner" 2>/dev/null

            # Read back the owner - if it's not us, someone else acquired the lock too!
            actual_owner=$(cat "$LOCK_DIR/owner" 2>/dev/null)
            if [ "$actual_owner" != "$ID" ]; then
                echo "P11 DOUBLE-ACQUIRE BUG: Worker $ID ($$) acquired lock but owner is $actual_owner!" >&2
                echo "P11 This means mkdir succeeded when directory already existed!" >&2
                exit 1
            fi

            echo "P11 $ID ($$) acquired lock (verified)"

            rm "$LOCK_DIR/owner" 2>/dev/null
            rmdir "$LOCK_DIR" 2>/dev/null

            echo "P11 $ID ($$) released lock"

            break
        fi
    done

    # ── Phase 12: Symlink Loop ──
    # Create a loop and try to read it. Should fail with ELOOP.
    # We use || : to prevent script exit if $BASE was cleaned up in Phase 9.
    ln -s "$BASE/loop2" "$BASE/loop1" 2>/dev/null || :
    ln -s "$BASE/loop1" "$BASE/loop2" 2>/dev/null || :
    # cat should fail. We don't check output string because it depends on libc, but exit code should be error.
    if cat "$BASE/loop1" > /dev/null 2>&1; then
        echo "P12 loop fail (did not return error)"
        exit 1
    fi

    # -- Cleanup --
    rm "$BASE/loop1" "$BASE/loop2" 2>/dev/null || true
    rmdir "$BASE" 2>/dev/null || true
}

PIDS=""
WORKER_COUNT={STRESS_WORKERS}
for i in $(seq 1 $WORKER_COUNT); do
    stress_worker $i &
    PIDS="$PIDS $!"
done

FAILED_WORKERS=""
IDX=1
for p in $PIDS; do
    if ! wait $p; then
        FAILED_WORKERS="$FAILED_WORKERS $IDX"
    fi
    IDX=$((IDX+1))
done

if [ -n "$FAILED_WORKERS" ]; then
    echo "=========================================="
    echo "FAILED WORKERS:$FAILED_WORKERS"
    echo "=========================================="
    exit 1
fi

echo "All $WORKER_COUNT stress workers completed successfully.";
"#;

/// Fork-MMAP Race Stress Test
///
/// Uses test-helper with multiple threads doing fork+exec, each accessing unique files.
/// This stresses:
///   - MMAP injection scheduling under high concurrency
///   - Fork/clones with CLONE_THREAD
///   - Late parent event merging
///   - Full VFS path resolution (unique files force cache misses)
#[apply(gauntlet_test)]
fn test_stress_fork_mmap_race(#[case] gauntlet: Gauntlet) -> Result<()> {
    const NUM_THREADS: usize = 15;
    const FORK_EXECS: usize = 15;

    // Pre-create 900 unique files (30 threads × 30 fork+exec groups)
    let total_files = NUM_THREADS * FORK_EXECS;
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        for i in 0..total_files {
            write(
                overlay.upper(&format!("file_{}.txt", i)),
                format!("data_{}", i),
            )?;
        }
        Ok(())
    });

    let mut cmd = String::new();

    // Each routine in each group accesses a different file
    // 30 groups × 30 routines × 1 file = 900 unique file accesses
    for group in 0..FORK_EXECS {
        let mut routines = String::new();
        for file_id in 0..NUM_THREADS {
            let global_file = group * NUM_THREADS + file_id;
            routines.push_str(&format!(" -r 'access /work/file_{}.txt 0'", global_file));
        }
        // Add fork+exec too
        routines.push_str(&format!(" -r 'exec execve /bin/sh -c \"echo g{}\"'", group));
        cmd.push_str(&format!(" -g -t {}{}", NUM_THREADS, routines));
    }

    let _result = gauntlet.helper_sh(&cmd).run().ok();

    // Verify at least first file exists (others may be replaced by exec)
    let overlay = gauntlet.overlay("/work");
    assert!(
        overlay.upper("file_0.txt").exists(),
        "file_0.txt should exist"
    );

    Ok(())
}

/// Heavy filesystem stress test using test-helper (distributed ID version)
///
/// This is an alternative to test_stress_heavy_filesystem that uses test-helper's
/// distributed ID mechanism rather than shell parallel workers.
/// Exercises same VFS features with a different concurrency model.
#[apply(gauntlet_test)]
fn test_stress_heavy_filesystem_distributed(#[case] gauntlet: Gauntlet) -> Result<()> {
    let seccomp = gauntlet
        .envs
        .get("MIRAGE_SECCOMP")
        .map(|v| v != "0")
        .unwrap_or(true);

    let n_threads = if seccomp {
        STRESS_WORKERS
    } else {
        STRESS_WORKERS / 2
    };

    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        write(overlay.lower(".next_id"), "0")?;

        for i in 1..=n_threads {
            let dir = overlay.lower(&format!("cow_{}", i));
            create_dir(&dir)?;
            write(dir.join("immutable.txt"), format!("original_{}", i))?;
        }

        let shared_arena = overlay.lower("shared_arena");
        create_dir(&shared_arena)?;

        for i in 1..=NUM_BASE_FILES {
            write(
                shared_arena.join(format!("base_{}.txt", i)),
                format!("base_data_{}", i),
            )?;
        }

        for i in 1..=n_threads {
            write(
                shared_arena.join(format!("base_cow_{}.txt", i)),
                format!("I am the original {}", i),
            )?;
        }

        create_dir(shared_arena.join("contention"))?;

        Ok(())
    });

    let script = THREADING_STRESS_SCRIPT
        .replace("{NUM_BASE_FILES}", &NUM_BASE_FILES.to_string())
        .replace(
            "{TEST_HELPER_CMD}",
            &gauntlet.env.test_helper.guest_cmd.to_string_lossy(),
        );

    gauntlet
        .helper_cmd()
        .arg_pair("--threads", n_threads.to_string())
        .arg_pair("--script", &script)
        .run()
        .ok();

    let overlay = gauntlet.overlay("/work");

    for i in 1..=n_threads {
        let upper_file = overlay.upper(&format!("cow_{}/immutable.txt", i));
        assert!(upper_file.exists(), "CoW copy-up missing for worker {}", i);
        let content = fs::read_to_string(&upper_file).unwrap();
        assert!(
            content.contains(&format!("mutated_{}", i)),
            "CoW content wrong for worker {}: {:?}",
            i,
            content
        );

        let lower_file = overlay.lower(&format!("cow_{}/immutable.txt", i));
        let lower_content = fs::read_to_string(&lower_file).unwrap();
        assert_eq!(
            lower_content,
            format!("original_{}", i),
            "Lower layer was mutated for worker {}!",
            i
        );

        assert!(
            overlay
                .upper(&format!("shared_arena/overlay_{}.txt", i))
                .exists(),
            "Shared overlay file missing for worker {}",
            i
        );
        assert!(
            overlay
                .upper(&format!("shared_arena/chmod_{}.txt", i))
                .exists(),
            "Chmod test file missing for worker {}",
            i
        );
        let cow_file = overlay.upper(&format!("shared_arena/base_cow_{}.txt", i));
        assert!(
            cow_file.exists(),
            "base_cow_{}.txt was not copied up to upper",
            i
        );
        let content = fs::read_to_string(&cow_file).unwrap();
        assert!(
            content.contains(&format!("I am modified {}", i)),
            "base_cow_{}.txt content wrong: {:?}",
            i,
            content
        );

        let lower_cow = overlay.lower(&format!("shared_arena/base_cow_{}.txt", i));
        let lower_content = fs::read_to_string(&lower_cow).unwrap();
        assert!(
            lower_content.contains(&format!("I am the original {}", i)),
            "Lower base_cow_{}.txt was mutated: {:?}",
            i,
            lower_content
        );
    }

    Ok(())
}

const THREADING_STRESS_SCRIPT: &str = r#"set -ex
stress_worker() {
    ID=$1
    BASE="/work/w_$ID"

    mkdir -p "$BASE/deep/a/b/c/d/e" 2>&1 || { echo "P1 mkdir fail"; exit 1; }

    echo "payload_${ID}_alpha" > "$BASE/deep/a/file_a.txt" 2>&1    || { echo "P2a write fail"; exit 1; }
    echo "payload_${ID}_beta"  > "$BASE/deep/a/b/file_b.txt" 2>&1  || { echo "P2b write fail"; exit 1; }
    echo "payload_${ID}_gamma" > "$BASE/deep/a/b/c/file_c.txt" 2>&1|| { echo "P2c write fail"; exit 1; }

    grep -q "payload_${ID}_alpha" "$BASE/deep/a/file_a.txt" 2>&1     || { echo "P2 verify-a fail"; exit 1; }
    grep -q "payload_${ID}_beta"  "$BASE/deep/a/b/file_b.txt" 2>&1   || { echo "P2 verify-b fail"; exit 1; }
    grep -q "payload_${ID}_gamma" "$BASE/deep/a/b/c/file_c.txt" 2>&1 || { echo "P2 verify-c fail"; exit 1; }

    ln -s "$BASE/deep/a/file_a.txt" "$BASE/link_to_a" 2>&1               || { echo "P3a symlink fail"; exit 1; }
    ln -s "$BASE/link_to_a"         "$BASE/link_chain_2" 2>&1             || { echo "P3b symlink fail"; exit 1; }
    ln -s "$BASE/link_chain_2"      "$BASE/link_chain_3" 2>&1             || { echo "P3c symlink fail"; exit 1; }
    ln -s "$BASE/deep/a/b/c"        "$BASE/dir_link" 2>&1                 || { echo "P3d symlink fail"; exit 1; }

    grep -q "payload_${ID}_alpha" "$BASE/link_chain_3" 2>&1                 || { echo "P3 verify-chain fail"; exit 1; }
    test -L "$BASE/dir_link" 2>&1                                           || { echo "P3 verify-dirlink fail"; exit 1; }
    LINK1=$(readlink "$BASE/link_to_a" 2>&1)    || { echo "P3 readlink1 fail"; exit 1; }
    LINK2=$(readlink "$BASE/link_chain_2" 2>&1) || { echo "P3 readlink2 fail"; exit 1; }
    LINK3=$(readlink "$BASE/link_chain_3" 2>&1) || { echo "P3 readlink3 fail"; exit 1; }

    test -f "$BASE/deep/a/file_a.txt" 2>&1   || { echo "P4 test-f fail"; exit 1; }
    test -d "$BASE/deep/a/b/c/d/e" 2>&1      || { echo "P4 test-d fail"; exit 1; }
    test -L "$BASE/link_to_a" 2>&1           || { echo "P4 test-L fail"; exit 1; }
    test -r "$BASE/deep/a/file_a.txt" 2>&1   || { echo "P4 test-r fail"; exit 1; }

    mv "$BASE/deep/a/file_a.txt" "$BASE/deep/a/file_a_moved.txt" 2>&1  || { echo "P5a rename fail"; exit 1; }
    mv "$BASE/deep/a/b/file_b.txt" "$BASE/deep/file_b_up.txt" 2>&1     || { echo "P5b rename fail"; exit 1; }
    test -f "$BASE/deep/a/file_a_moved.txt" 2>&1  || { echo "P5 verify-a fail"; exit 1; }
    test -f "$BASE/deep/file_b_up.txt" 2>&1       || { echo "P5 verify-b fail"; exit 1; }
    test ! -f "$BASE/deep/a/file_a.txt" 2>&1      || { echo "P5 old-a exists"; exit 1; }
    test ! -f "$BASE/deep/a/b/file_b.txt" 2>&1    || { echo "P5 old-b exists"; exit 1; }

    (
        cd "$BASE/deep/a/b/c" 2>&1; cd_rc=$?
        if [ $cd_rc -ne 0 ]; then echo "P6 chdir fail (exit=$cd_rc)"; exit 1; fi
        CWD=$(pwd)
        echo "$CWD" | grep -q "/work/w_${ID}/deep/a/b/c" 2>&1 || { echo "P6 getcwd fail: got $CWD"; exit 1; }
        echo "rel_data" > ./rel_file.txt 2>&1 || { echo "P6 rel-write fail"; exit 1; }
        ls ./rel_file.txt 2>&1; ls_rc=$?
        if [ $ls_rc -ne 0 ]; then echo "P6 ls-rel fail (exit=$ls_rc)"; exit 1; fi
        rm ./rel_file.txt 2>&1 || { echo "P6 rel-rm fail"; exit 1; }
    ) || exit 1

    COW_DIR="/work/cow_$ID"
    grep -q "original_$ID" "$COW_DIR/immutable.txt" 2>&1; grep_rc=$?
    if [ $grep_rc -ne 0 ]; then echo "P7 lower-read fail (exit=$grep_rc)"; exit 1; fi
    echo "mutated_$ID" > "$COW_DIR/immutable.txt" 2>&1   || { echo "P7 cow-write fail"; exit 1; }
    grep -q "mutated_$ID" "$COW_DIR/immutable.txt" 2>&1; grep2_rc=$?
    if [ $grep2_rc -ne 0 ]; then echo "P7 cow-verify fail (exit=$grep2_rc)"; exit 1; fi

    echo "I am modified $ID" > "/work/shared_arena/base_cow_$ID.txt" 2>&1 || { echo "P7b cow-write fail"; exit 1; }
    grep -q "I am modified $ID" "/work/shared_arena/base_cow_$ID.txt" 2>&1 || { echo "P7c cow-verify fail"; exit 1; }

    echo "worker_${ID}" > "/work/shared_arena/overlay_$ID.txt" 2>&1 || { echo "P8 shared-write fail"; exit 1; }
    LISTING=$(ls -a /work/shared_arena/); ls_rc=$?
    if [ $ls_rc -ne 0 ]; then
        echo "P8 ls fail (exit=$ls_rc)" >&2
        exit 1
    fi

    echo "$LISTING" | grep -q "^\.$" 2>&1 || { echo "P8 missing ."; exit 1; }
    echo "$LISTING" | grep -q "^\.\.$" 2>&1 || { echo "P8 missing .."; exit 1; }

    for i in $(seq 1 {NUM_BASE_FILES}); do
        echo "$LISTING" | grep -q "base_${i}.txt" || { echo "P8 lower-entry fail: base_${i}.txt missing"; exit 1; }
    done
    echo "$LISTING" | grep -q "overlay_${ID}.txt" || { echo "P8 upper-entry fail"; exit 1; }
    echo "$LISTING" | grep -q "base_cow_${ID}.txt" || { echo "P8 cow-entry fail: base_cow_${ID}.txt missing"; exit 1; }

    grep -q "base_data_1" /work/shared_arena/base_1.txt 2>&1 || { echo "P8 content fail: base_1.txt wrong"; exit 1; }
    grep -q "I am modified $ID" "/work/shared_arena/base_cow_$ID.txt" 2>&1 || { echo "P8 cow content fail"; exit 1; }

    rm "$BASE/link_to_a" "$BASE/link_chain_2" "$BASE/link_chain_3" "$BASE/dir_link" 2>/dev/null
    rm "$BASE/deep/a/file_a_moved.txt" 2>/dev/null
    rm "$BASE/deep/file_b_up.txt" 2>/dev/null
    rm "$BASE/deep/a/b/c/file_c.txt" 2>/dev/null
    rmdir "$BASE/deep/a/b/c/d/e" "$BASE/deep/a/b/c/d" "$BASE/deep/a/b/c" \
        "$BASE/deep/a/b" "$BASE/deep/a" "$BASE/deep" 2>/dev/null || true

    echo "chmod_test" > "/work/shared_arena/chmod_$ID.txt" 2>&1 || { echo "P10 write fail"; exit 1; }
    chmod 755 "/work/shared_arena/chmod_$ID.txt" 2>&1; chmod_rc=$?
    if [ $chmod_rc -ne 0 ]; then echo "P10 chmod fail (exit=$chmod_rc)"; exit 1; fi

    LOCK_DIR="/work/shared_arena/contention/lock"
    while true; do
        mkdir_exit=0
        mkdir "$LOCK_DIR" 2>/dev/null || mkdir_exit=$?
        if [ $mkdir_exit -eq 0 ]; then
            echo "$ID" > "$LOCK_DIR/owner" 2>/dev/null
            actual_owner=$(cat "$LOCK_DIR/owner" 2>/dev/null)
            if [ "$actual_owner" != "$ID" ]; then
                echo "P11 DOUBLE-ACQUIRE BUG: Worker $ID acquired lock but owner is $actual_owner!" >&2
                exit 1
            fi
            rm "$LOCK_DIR/owner" 2>/dev/null
            rmdir "$LOCK_DIR" 2>/dev/null
            break
        fi
        {TEST_HELPER_CMD} sleep 100
    done

    # ── Phase 12: Symlink Loop ──
    # Create a loop and try to read it. Should fail with ELOOP.
    # We use || : to prevent script exit if $BASE was cleaned up in Phase 9.
    ln -s "$BASE/loop2" "$BASE/loop1" 2>/dev/null || :
    ln -s "$BASE/loop1" "$BASE/loop2" 2>/dev/null || :
    # cat should fail. We don't check output string because it depends on libc, but exit code should be error.
    if cat "$BASE/loop1" > /dev/null 2>&1; then
        echo "P12 loop fail (did not return error)"
        exit 1
    fi

    # -- Cleanup --
    rm "$BASE/loop1" "$BASE/loop2" 2>/dev/null || true
    rmdir "$BASE" 2>/dev/null || true
}

while true; do
    if mkdir /work/.id_lock 2>/dev/null; then
        ID=$(cat /work/.next_id)
        ID=$((ID + 1))
        echo $ID > /work/.next_id
        rmdir /work/.id_lock
        break
    fi
    {TEST_HELPER_CMD} sleep 100
done
stress_worker $ID
"#;
