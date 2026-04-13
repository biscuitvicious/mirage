use anyhow::Result;
use rstest::rstest;
use rstest_reuse::{self, *};
use std::{
    fs::{self, create_dir, write},
    sync::LazyLock,
};

use gauntlet::*;

static GAUNTLET_ENV: LazyLock<GauntletEnv> = LazyLock::new(|| -> GauntletEnv {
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
#[case::host_passthru(Gauntlet::host_passthru(&GAUNTLET_ENV))]
#[case::host_bind(Gauntlet::host_bind(&GAUNTLET_ENV))]
#[case::host_overlay(Gauntlet::host_overlay(&GAUNTLET_ENV))]
#[case::alpine_bind(Gauntlet::alpine_bind(&GAUNTLET_ENV))]
#[case::alpine_overlay(Gauntlet::alpine_overlay(&GAUNTLET_ENV))]
#[case::host_passthru_no_seccomp(Gauntlet::host_passthru(&GAUNTLET_ENV).without_seccomp())]
#[case::host_bind_no_seccomp(Gauntlet::host_bind(&GAUNTLET_ENV).without_seccomp())]
#[case::host_overlay_no_seccomp(Gauntlet::host_overlay(&GAUNTLET_ENV).without_seccomp())]
#[case::alpine_bind_no_seccomp(Gauntlet::alpine_bind(&GAUNTLET_ENV).without_seccomp())]
#[case::alpine_overlay_no_seccomp(Gauntlet::alpine_overlay(&GAUNTLET_ENV).without_seccomp())]
fn gauntlet_test(#[case] gauntlet: Gauntlet) -> Result<()> {
    Ok(())
}

#[apply(gauntlet_test)]
fn test_simple_single_threaded_with_prefix(#[case] gauntlet: Gauntlet) -> Result<()> {
    gauntlet
        .helper_sh("--prefix-output --threads 1 --routine \"access / 0\"")
        .run()
        .ok()
        .stdout(|o| o.contains("group-1|thread-1: access(/, 0) = 0"));

    Ok(())
}

#[apply(gauntlet_test)]
fn test_simple_no_prefix(#[case] gauntlet: Gauntlet) -> Result<()> {
    gauntlet
        .helper_sh("--threads 1 --routine \"access / 0\"")
        .run()
        .ok()
        .stdout(|o| o.contains("access(/, 0) = 0"))
        .stdout(|o| {
            o.validate("Should not contain thread prefix", |t| {
                !t.contains("group-1|thread-1:")
            })
        });

    Ok(())
}

#[apply(gauntlet_test)]
fn test_ls_root(#[case] gauntlet: Gauntlet) -> Result<()> {
    gauntlet
        .helper_sh("-p --threads 1 --script \"ls /\"")
        .run()
        .ok()
        .stdout(|o| o.contains("group-1|thread-1:"));

    Ok(())
}

#[apply(gauntlet_test)]
fn test_two_threads_parallel(#[case] gauntlet: Gauntlet) -> Result<()> {
    gauntlet
        .helper_sh("-p --threads 2 --routine \"access / 0\"")
        .run()
        .ok()
        .stdout(|o| o.contains("group-1|thread-1: access(/, 0) = 0"))
        .stdout(|o| o.contains("group-1|thread-2: access(/, 0) = 0"));

    Ok(())
}

#[apply(gauntlet_test)]
fn test_shell_spawn_threaded(#[case] gauntlet: Gauntlet) -> Result<()> {
    gauntlet
        .helper_sh("-p --threads 2 --script \"echo hello\"")
        .run()
        .ok()
        .stdout(|o| o.contains("group-1|thread-1: hello"))
        .stdout(|o| o.contains("group-1|thread-2: hello"));

    Ok(())
}

#[apply(gauntlet_test)]
fn test_threading_stress(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |o| {
        fs::write(o.lower("child_a"), "hello world")?;

        Ok(())
    });

    let n_threads = 100_usize;
    let n_width = n_threads.ilog10() as usize + 1;

    let result = gauntlet
        .helper_sh(format!(
            r#"-p \
            -g -t {n_threads} -s 'ls -a1d /.mirage /bin /etc /work' \
            -g -t {n_threads} -s 'touch /work/child_a' -r 'fstat /work/child_a' \
            -g -t {n_threads} -s 'mkdir -p /work/dir1 /work/dir2' -s 'touch /work/dir1/item' \
            "#
        ))
        .run()
        .ok();

    assert!(matches!(result.stderr.content(), OutputContent::Empty));

    let mut lines = result.stdout.read_lines_ok().collect::<Vec<_>>();
    lines.sort_by_key(|l| l.split(':').next().unwrap().to_string());

    let ino = lines
        .iter()
        .next_back()
        .unwrap()
        .split(' ')
        .nth(3)
        .unwrap()
        .split('=')
        .nth(1)
        .unwrap();

    let mut expected_lines = Vec::new();
    for i in 1..=n_threads {
        expected_lines.push(format!("group-1|thread-{:0n_width$}: /.mirage", i));
        expected_lines.push(format!("group-1|thread-{:0n_width$}: /bin", i));
        expected_lines.push(format!("group-1|thread-{:0n_width$}: /etc", i));
        expected_lines.push(format!("group-1|thread-{:0n_width$}: /work", i));
    }

    for i in 1..=n_threads {
        expected_lines.push(format!(
            "group-2|thread-{:0n_width$}: fstat(/work/child_a) ok: ino={ino} mode=100644 size=11",
            i
        ));
    }

    assert_eq!(lines, expected_lines);

    Ok(())
}

const THREADING_STRESS_NUM_WORKERS: usize = 20;
const THREADING_STRESS_NUM_BASE_FILES: usize = 50;

const THREADING_STRESS_SCRIPT: &str = r#"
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
        "$BASE/deep/a/b" "$BASE/deep/a" "$BASE/deep" "$BASE" 2>/dev/null || true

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

    ln -s "$BASE/loop2" "$BASE/loop1" 2>/dev/null
    ln -s "$BASE/loop1" "$BASE/loop2" 2>/dev/null
    if cat "$BASE/loop1" > /dev/null 2>&1; then
        echo "P12 loop fail (did not return error)"
        exit 1
    fi
}

while true; do
    if mkdir /work/.id_lock 2>/dev/null; then
        ID=$(cat /work/.next_id)
        ID=$((ID + 1))
        echo $ID > /work/.next_id
        rmdir /work/.id_lock
        break
    fi
    # Wait longer between retries to reduce syscall volume significantly.
    # High ptrace/seccomp overhead makes fast retry loops extremely expensive.
    {TEST_HELPER_CMD} sleep 100
done
stress_worker $ID
"#;

#[apply(gauntlet_test)]
fn test_threading_stress_heavy_filesystem(#[case] gauntlet: Gauntlet) -> Result<()> {
    let seccomp = gauntlet
        .envs
        .get("MIRAGE_SECCOMP")
        .map(|v| v != "0")
        .unwrap_or(true);

    let n_threads = if seccomp {
        THREADING_STRESS_NUM_WORKERS
    } else {
        THREADING_STRESS_NUM_WORKERS / 2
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

        for i in 1..=THREADING_STRESS_NUM_BASE_FILES {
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
        .replace(
            "{NUM_BASE_FILES}",
            &THREADING_STRESS_NUM_BASE_FILES.to_string(),
        )
        .replace(
            "{TEST_HELPER_CMD}",
            &gauntlet.env.test_helper.guest_cmd.to_string_lossy(),
        );

    //let gauntlet = gauntlet.with_keep_tmp_dir().with_lazytail("threading_e2e");

    gauntlet
        .helper_cmd()
        .arg_pair("--threads", &n_threads.to_string())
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
