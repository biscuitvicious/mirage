use gauntlet::{Result, *};
use rstest::rstest;
use rstest_reuse::{self, *};
use std::fs::{self, create_dir, write};

define_gauntlet_env!();
define_gauntlet_test_template!();

const STRESS_WORKERS: usize = if cfg!(target_os = "android") { 5 } else { 10 };
const NUM_BASE_FILES: usize = 50;

#[apply(gauntlet_test)]
fn test_stress_heavy_filesystem(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        for i in 1..=STRESS_WORKERS {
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

        for i in 1..=STRESS_WORKERS {
            write(
                shared_arena.join(format!("base_cow_{}.txt", i)),
                format!("I am the original {}", i),
            )?;
        }

        create_dir(shared_arena.join("contention"))?;

        Ok(())
    });

    let script = STRESS_SCRIPT
        .replace("{STRESS_WORKERS}", &STRESS_WORKERS.to_string())
        .replace("{NUM_BASE_FILES}", &NUM_BASE_FILES.to_string())
        .replace(
            "{SCOUT_CMD}",
            &gauntlet.env.scout.guest_cmd.to_string_lossy(),
        );

    let runner = gauntlet.runner();

    runner.sh_ref(&script).scout().ok();

    let overlay = runner.overlay("/work");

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

        let lower_file = overlay.lower(&format!("cow_{}/immutable.txt", i));
        let lower_content = fs::read_to_string(&lower_file).unwrap();
        assert_eq!(
            lower_content,
            format!("original_{}", i),
            "Lower layer was mutated for worker {}!",
            i
        );
    }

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

const STRESS_SCRIPT: &str = r#"set -ex
stress_worker() {
    ID=$1
    BASE="/work/w_$ID"

    echo "WORKER_START:${ID} ($$)" >&2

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

    echo "worker_${ID} ($$): P8 start" >&2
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

    grep -q "I am modified $ID" "/work/shared_arena/base_cow_$ID.txt" 2>&1 || { echo "P8 content fail: base_cow_$ID.txt wrong"; exit 1; }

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
        sleep 0.1 2>/dev/null || sleep 1
    done

    ln -s "$BASE/loop2" "$BASE/loop1" 2>/dev/null || :
    ln -s "$BASE/loop1" "$BASE/loop2" 2>/dev/null || :
    if cat "$BASE/loop1" > /dev/null 2>&1; then
        echo "P12 loop fail (did not return error)"
        exit 1
    fi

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

    let runner = gauntlet.runner();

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

    let _result = runner.scout(cmd).ok();

    let overlay = runner.overlay("/work");
    assert!(
        overlay.upper("file_0.txt").exists(),
        "file_0.txt should exist"
    );

    Ok(())
}

#[apply(gauntlet_test)]
fn test_stress_heavy_filesystem_distributed(#[case] gauntlet: Gauntlet) -> Result<()> {
    let n_threads = STRESS_WORKERS;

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

    let runner = gauntlet.runner();

    let script = THREADING_STRESS_SCRIPT
        .replace("{NUM_BASE_FILES}", &NUM_BASE_FILES.to_string())
        .replace(
            "{SCOUT_CMD}",
            &gauntlet.env.scout.guest_cmd.to_string_lossy(),
        );

    runner
        .scout([
            "--threads",
            &n_threads.to_string(),
            "--timeout",
            "120",
            "--script",
            &script,
        ])
        .ok();

    let overlay = runner.overlay("/work");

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
        # Use raw mkdir(2) via scout (avoids uutils mkdir <= 0.5.0 TOCTOU bug).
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
        {SCOUT_CMD} sleep 100
    done

    ln -s "$BASE/loop2" "$BASE/loop1" 2>/dev/null || :
    ln -s "$BASE/loop1" "$BASE/loop2" 2>/dev/null || :
    if cat "$BASE/loop1" > /dev/null 2>&1; then
        echo "P12 loop fail (did not return error)"
        exit 1
    fi

    rm "$BASE/loop1" "$BASE/loop2" 2>/dev/null || true
    rmdir "$BASE" 2>/dev/null || true
}

while true; do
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
stress_worker $ID
"#;
