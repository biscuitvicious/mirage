use std::fs::write;

use crate::{GAUNTLET_ENV, gauntlet_test};
use gauntlet::{Result, *};
use rstest::rstest;
use rstest_reuse::apply;

const STRESS_WORKERS: usize = if cfg!(target_os = "android") { 5 } else { 10 };

const NUM_BASE_FILES: usize = 50;

fn build_stress_overlay_tree(workers: usize, seed_next_id: bool) -> FsTree {
    let mut tree = FsTree::new().empty_dir("shared_arena/contention");
    if seed_next_id {
        tree = tree.file(".next_id", "0");
    }
    for i in 1..=workers {
        tree = tree
            .file(format!("cow_{i}/immutable.txt"), format!("original_{i}"))
            .file(
                format!("shared_arena/base_cow_{i}.txt"),
                format!("I am the original {i}"),
            );
    }
    for i in 1..=NUM_BASE_FILES {
        tree = tree.file(
            format!("shared_arena/base_{i}.txt"),
            format!("base_data_{i}"),
        );
    }
    tree
}

fn assert_stress_overlay(report: Report, workers: usize) {
    report.overlay("/work", |ov| {
        for i in 1..=workers {
            ov.upper(&format!("cow_{i}/immutable.txt"))
                .exists()
                .contains(&format!("mutated_{i}"));
            ov.lower(&format!("cow_{i}/immutable.txt"))
                .content(&format!("original_{i}"));

            ov.upper(&format!("shared_arena/overlay_{i}.txt")).exists();
            ov.upper(&format!("shared_arena/chmod_{i}.txt")).exists();
            ov.upper(&format!("shared_arena/base_cow_{i}.txt"))
                .exists()
                .contains(&format!("I am modified {i}"));
            ov.lower(&format!("shared_arena/base_cow_{i}.txt"))
                .contains(&format!("I am the original {i}"));
        }
    });
}

fn render_stress_script(dispatch: &str, lock_retry: &str, scout_cmd: &str) -> String {
    format!("set -ex\n{STRESS_WORKER_FN}\n{dispatch}")
        .replace("{LOCK_RETRY}", lock_retry)
        .replace("{STRESS_WORKERS}", &STRESS_WORKERS.to_string())
        .replace("{NUM_BASE_FILES}", &NUM_BASE_FILES.to_string())
        .replace("{SCOUT_CMD}", scout_cmd)
}

#[apply(gauntlet_test)]
fn test_stress_heavy_filesystem(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_mount(
        MountSpec::overlay("/work")
            .lower(build_stress_overlay_tree(STRESS_WORKERS, false))
            .upper_empty(),
    );
    let scout_cmd = gauntlet.env.scout.guest_cmd.to_string_lossy();
    let script = render_stress_script(
        STRESS_MULTI_DISPATCH,
        "sleep 0.1 2>/dev/null || sleep 1",
        &scout_cmd,
    );
    let report = gauntlet.run_sh(&script).scout().ok();
    assert_stress_overlay(report, STRESS_WORKERS);
    Ok(())
}

#[apply(gauntlet_test)]
fn test_stress_fork_mmap_race(#[case] gauntlet: Gauntlet) -> Result<()> {
    const NUM_THREADS: usize = if cfg!(target_os = "android") { 8 } else { 15 };
    const FORK_EXECS: usize = if cfg!(target_os = "android") { 8 } else { 15 };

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

    let mut cmd: Vec<String> = Vec::new();

    for group in 0..FORK_EXECS {
        cmd.extend(["-g", "-t"].map(String::from));
        cmd.push(NUM_THREADS.to_string());
        for file_id in 0..NUM_THREADS {
            let global_file = group * NUM_THREADS + file_id;
            cmd.push("-r".to_string());
            cmd.push(format!("access /work/file_{}.txt 0", global_file));
        }
        cmd.push("-r".to_string());
        cmd.push(format!("exec execve /bin/sh -c \"echo g{}\"", group));
    }

    let report = gauntlet.run_scout(cmd).ok();
    report.overlay("/work", |ov| {
        ov.upper("file_0.txt").exists();
    });

    Ok(())
}

#[apply(gauntlet_test)]
fn test_stress_heavy_filesystem_distributed(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_mount(
        MountSpec::overlay("/work")
            .lower(build_stress_overlay_tree(STRESS_WORKERS, true))
            .upper_empty(),
    );
    let scout_cmd = gauntlet.env.scout.guest_cmd.to_string_lossy();
    let script = render_stress_script(
        STRESS_THREADED_DISPATCH,
        "{SCOUT_CMD} sleep 100",
        &scout_cmd,
    );
    let report = gauntlet
        .run_scout([
            "--threads",
            &STRESS_WORKERS.to_string(),
            "--timeout",
            "120",
            "--script",
            &script,
        ])
        .ok();
    assert_stress_overlay(report, STRESS_WORKERS);
    Ok(())
}

const STRESS_WORKER_FN: &str = r#"stress_worker() {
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

    ( # subshell to isolate chdir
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

    LISTING_PAD="
$LISTING
"

    case "$LISTING_PAD" in
        *"
.
"*) ;;
        *) echo "P8 missing ."; exit 1 ;;
    esac

    case "$LISTING_PAD" in
        *"
..
"*) ;;
        *) echo "P8 missing .."; exit 1 ;;
    esac

    for i in $(seq 1 {NUM_BASE_FILES}); do
        case "$LISTING_PAD" in
            *"
base_${i}.txt
"*) ;;
            *) echo "P8 lower-entry fail: base_${i}.txt missing"; exit 1 ;;
        esac
    done

    case "$LISTING_PAD" in
        *"
overlay_${ID}.txt
"*) ;;
        *) echo "P8 upper-entry fail"; exit 1 ;;
    esac

    case "$LISTING_PAD" in
        *"
base_cow_${ID}.txt
"*) ;;
        *) echo "P8 cow-entry fail: base_cow_${ID}.txt missing"; exit 1 ;;
    esac

    grep -q "base_data_1" /work/shared_arena/base_1.txt 2>&1 || { echo "P8 content fail: base_1.txt wrong"; exit 1; }
    grep -q "base_data_{NUM_BASE_FILES}" /work/shared_arena/base_{NUM_BASE_FILES}.txt 2>&1 || { echo "P8 content fail: base_{NUM_BASE_FILES}.txt wrong"; exit 1; }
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
        # Use raw mkdir(2) via scout: Ubuntu 26.04 uutils mkdir <= 0.5.0 has a
        # TOCTOU bug (`Err(_) if path.is_dir() => Ok(())` without `-p`).
        {SCOUT_CMD} mkdir "$LOCK_DIR" >/dev/null 2>&1 || mkdir_exit=$?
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
        {LOCK_RETRY}
    done

    ln -s "$BASE/loop2" "$BASE/loop1" 2>/dev/null || :
    ln -s "$BASE/loop1" "$BASE/loop2" 2>/dev/null || :
    if cat "$BASE/loop1" > /dev/null 2>&1; then
        echo "P12 loop fail (did not return error)"
        exit 1
    fi

    rm "$BASE/loop1" "$BASE/loop2" 2>/dev/null || true
    rmdir "$BASE" 2>/dev/null || true
}"#;

const STRESS_MULTI_DISPATCH: &str = r#"PIDS=""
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

echo "All $WORKER_COUNT stress workers completed successfully.";"#;

const STRESS_THREADED_DISPATCH: &str = r#"while true; do
    # Use raw mkdir(2) via scout (avoids uutils mkdir <= 0.5.0 TOCTOU bug).
    if {SCOUT_CMD} mkdir /work/.id_lock >/dev/null 2>&1; then
        ID=$(cat /work/.next_id)
        ID=$((ID + 1))
        echo $ID > /work/.next_id
        rmdir /work/.id_lock
        break
    fi
    {SCOUT_CMD} sleep 100
done
stress_worker $ID"#;
