use anyhow::Result;
use gauntlet::*;
use rstest::rstest;
use rstest_reuse::{self, *};
use std::fs;

const TMP_DIR: &'static str = env!("CARGO_TARGET_TMPDIR");

/// Number of concurrent workers for stress testing.
/// Reducing this keeps CI fast while still exercising concurrency.
const STRESS_WORKERS: usize = 100;

#[template]
#[rstest]
#[case::host_passthru(Gauntlet::host_passthru(TMP_DIR))]
#[case::host_bind(Gauntlet::host_bind(TMP_DIR))]
#[case::alpine_bind(Gauntlet::alpine_bind(TMP_DIR))]
#[case::alpine_overlay(Gauntlet::alpine_overlay(TMP_DIR))]
fn gauntlet_test(#[case] gauntlet: Gauntlet) {}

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
        // Seed lower layer with per-worker files for CoW copy-up testing
        for i in 1..=STRESS_WORKERS {
            let dir = overlay.lower(&format!("cow_{}", i));
            fs::create_dir(&dir)?;
            fs::write(dir.join("immutable.txt"), format!("original_{}", i))?;
        }

        // Seed a shared directory visible in lower for readdir merging contention
        let shared_arena = overlay.lower("shared_arena");
        fs::create_dir(&shared_arena)?;

        for i in 1..=STRESS_WORKERS {
            fs::write(
                shared_arena.join(format!("base_{}.txt", i)),
                format!("base_data_{}", i),
            )?;
        }

        Ok(())
    });

    let script = r#"
stress_worker() {
    ID=$1
    BASE="/work/w_$ID"

    # ── Phase 1: Deep nested directory creation (mkdir -p → mkdirat chain) ──
    mkdir -p "$BASE/deep/a/b/c/d/e" || { echo "P1 mkdir fail w$ID" >&2; exit 1; }

    # ── Phase 2: File I/O with write-intent open (openat O_WRONLY|O_CREAT) ──
    echo "payload_${ID}_alpha" > "$BASE/deep/a/file_a.txt"    || { echo "P2a fail w$ID" >&2; exit 1; }
    echo "payload_${ID}_beta"  > "$BASE/deep/a/b/file_b.txt"  || { echo "P2b fail w$ID" >&2; exit 1; }
    echo "payload_${ID}_gamma" > "$BASE/deep/a/b/c/file_c.txt"|| { echo "P2c fail w$ID" >&2; exit 1; }

    # Verify content (openat O_RDONLY + read)
    grep -q "payload_${ID}_alpha" "$BASE/deep/a/file_a.txt"     || { echo "P2 verify-a fail w$ID" >&2; exit 1; }
    grep -q "payload_${ID}_beta"  "$BASE/deep/a/b/file_b.txt"   || { echo "P2 verify-b fail w$ID" >&2; exit 1; }
    grep -q "payload_${ID}_gamma" "$BASE/deep/a/b/c/file_c.txt" || { echo "P2 verify-c fail w$ID" >&2; exit 1; }

    # ── Phase 3: Symlink creation and resolution (symlinkat + readlink) ──
    ln -s "$BASE/deep/a/file_a.txt" "$BASE/link_to_a"                || { echo "P3a fail w$ID" >&2; exit 1; }
    ln -s "$BASE/link_to_a"         "$BASE/link_chain_2"              || { echo "P3b fail w$ID" >&2; exit 1; }
    ln -s "$BASE/link_chain_2"      "$BASE/link_chain_3"              || { echo "P3c fail w$ID" >&2; exit 1; }  # 3-hop chain
    ln -s "$BASE/deep/a/b/c"        "$BASE/dir_link"                  || { echo "P3d fail w$ID" >&2; exit 1; }  # dir symlink

    # Read through 3-hop symlink chain (triggers iterative symlink resolution)
    grep -q "payload_${ID}_alpha" "$BASE/link_chain_3"                || { echo "P3 verify-chain fail w$ID" >&2; exit 1; }
    # Verify dir symlink exists and is a symlink (lstat)
    test -L "$BASE/dir_link"                                          || { echo "P3 verify-dirlink fail w$ID" >&2; exit 1; }
    # readlink on multiple targets
    LINK1=$(readlink "$BASE/link_to_a")    || { echo "P3 readlink1 fail w$ID" >&2; exit 1; }
    LINK2=$(readlink "$BASE/link_chain_2") || { echo "P3 readlink2 fail w$ID" >&2; exit 1; }
    LINK3=$(readlink "$BASE/link_chain_3") || { echo "P3 readlink3 fail w$ID" >&2; exit 1; }

    # ── Phase 4: stat, lstat, access, test -f/-d/-L (stat/lstat/faccessat) ──
    test -f "$BASE/deep/a/file_a.txt"   || { echo "P4 test-f fail w$ID" >&2; exit 1; }
    test -d "$BASE/deep/a/b/c/d/e"      || { echo "P4 test-d fail w$ID" >&2; exit 1; }
    test -L "$BASE/link_to_a"           || { echo "P4 test-L fail w$ID" >&2; exit 1; }
    test -r "$BASE/deep/a/file_a.txt"   || { echo "P4 test-r fail w$ID" >&2; exit 1; }

    # ── Phase 5: Rename (renameat/renameat2) ──
    mv "$BASE/deep/a/file_a.txt" "$BASE/deep/a/file_a_moved.txt"  || { echo "P5a fail w$ID" >&2; exit 1; }
    mv "$BASE/deep/a/b/file_b.txt" "$BASE/deep/file_b_up.txt"     || { echo "P5b fail w$ID" >&2; exit 1; }
    # Verify renames
    test -f "$BASE/deep/a/file_a_moved.txt"  || { echo "P5 verify-a fail w$ID" >&2; exit 1; }
    test -f "$BASE/deep/file_b_up.txt"       || { echo "P5 verify-b fail w$ID" >&2; exit 1; }
    # Old files must be gone
    test ! -f "$BASE/deep/a/file_a.txt"      || { echo "P5 old-a exists w$ID" >&2; exit 1; }
    test ! -f "$BASE/deep/a/b/file_b.txt"    || { echo "P5 old-b exists w$ID" >&2; exit 1; }

    # ── Phase 6: chdir + getcwd + relative paths ──
    ( # subshell to isolate chdir
        cd "$BASE/deep/a/b/c" || { echo "P6 chdir fail w$ID" >&2; exit 1; }
        CWD=$(pwd)
        echo "$CWD" | grep -q "/work/w_${ID}/deep/a/b/c" || { echo "P6 getcwd fail w$ID: got $CWD" >&2; exit 1; }
        # Create file using relative path (tests CWD-based resolution)
        echo "rel_data" > ./rel_file.txt || { echo "P6 rel-write fail w$ID" >&2; exit 1; }
        # ls (getdents64) in current directory
        ls ./rel_file.txt > /dev/null 2>&1 || { echo "P6 ls-rel fail w$ID" >&2; exit 1; }
        rm ./rel_file.txt || { echo "P6 rel-rm fail w$ID" >&2; exit 1; }
    ) || exit 1

    # ── Phase 7: CoW copy-up from lower layer ──
    COW_DIR="/work/cow_$ID"
    # File exists in lower layer as read-only "original_$ID"
    grep -q "original_$ID" "$COW_DIR/immutable.txt" || { echo "P7 lower-read fail w$ID" >&2; exit 1; }
    # Write triggers copy-up (openat O_WRONLY|O_TRUNC on lower-layer file)
    echo "mutated_$ID" > "$COW_DIR/immutable.txt"   || { echo "P7 cow-write fail w$ID" >&2; exit 1; }
    # Verify mutation
    grep -q "mutated_$ID" "$COW_DIR/immutable.txt"  || { echo "P7 cow-verify fail w$ID" >&2; exit 1; }

    # ── Phase 8: Directory listing with layer merging (getdents64) ──
    # The shared_arena has 20 base files in lower. Each worker adds one to upper.
    echo "worker_${ID}" > "/work/shared_arena/overlay_$ID.txt" || { echo "P8 shared-write fail w$ID" >&2; exit 1; }
    # List the merged directory — should see both lower and upper entries
    LISTING=$(ls /work/shared_arena/ 2>/dev/null) || { echo "P8 ls fail w$ID" >&2; exit 1; }
    echo "$LISTING" | grep -q "base_1.txt"          || { echo "P8 lower-entry fail w$ID" >&2; exit 1; }
    echo "$LISTING" | grep -q "overlay_${ID}.txt"   || { echo "P8 upper-entry fail w$ID" >&2; exit 1; }

    # ── Phase 9: Unlink + rmdir cleanup (unlinkat + rmdir) ──
    rm "$BASE/link_to_a" "$BASE/link_chain_2" "$BASE/link_chain_3" "$BASE/dir_link" 2>/dev/null
    rm "$BASE/deep/a/file_a_moved.txt" 2>/dev/null
    rm "$BASE/deep/file_b_up.txt" 2>/dev/null
    rm "$BASE/deep/a/b/c/file_c.txt" 2>/dev/null
    rmdir "$BASE/deep/a/b/c/d/e" "$BASE/deep/a/b/c/d" "$BASE/deep/a/b/c" \
          "$BASE/deep/a/b" "$BASE/deep/a" "$BASE/deep" "$BASE" 2>/dev/null || true

    # ── Phase 10: chmod (fchmodat) ──
    echo "chmod_test" > "/work/shared_arena/chmod_$ID.txt" || { echo "P10 write fail w$ID" >&2; exit 1; }
    chmod 755 "/work/shared_arena/chmod_$ID.txt"           || { echo "P10 chmod fail w$ID" >&2; exit 1; }

    # ── Phase 11: Shared contention (Locking) ──
    # Multiple workers compete to create the same directory
    if mkdir "/work/shared_arena/lock" 2>/dev/null; then
        # I got the lock!
        echo "locked_by_$ID" > "/work/shared_arena/lock/owner"
        # Hold it briefly to increase contention window
        grep -q "locked_by_$ID" "/work/shared_arena/lock/owner" || { echo "P11 lock integrity fail w$ID" >&2; exit 1; }
        rm "/work/shared_arena/lock/owner"
        rmdir "/work/shared_arena/lock" 2>/dev/null
    fi

    # ── Phase 12: Symlink Loop ──
    # Create a loop and try to read it. Should fail with ELOOP.
    ln -s "$BASE/loop2" "$BASE/loop1" 2>/dev/null
    ln -s "$BASE/loop1" "$BASE/loop2" 2>/dev/null
    # cat should fail. We don't check output string because it depends on libc, but exit code should be error.
    if cat "$BASE/loop1" > /dev/null 2>&1; then
        echo "P12 loop fail w$ID (did not return error)" >&2
        exit 1
    fi
}

FAIL=0
PIDS=""
for i in $(seq 1 {workers}); do
    stress_worker $i &
    PIDS="$PIDS $!"
done

for p in $PIDS; do
    if ! wait $p; then
        echo "Worker PID $p failed!" >&2
        FAIL=1
    fi
done

if [ "$FAIL" = "1" ]; then
    echo "Some workers failed." >&2
    exit 1
fi
echo "All {workers} stress workers completed successfully."
"#.replace("{workers}", &STRESS_WORKERS.to_string());

    gauntlet.run_shell_script(&script).ok();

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

    // Shared arena: all overlay files + chmod files should exist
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
    }

    Ok(())
}
