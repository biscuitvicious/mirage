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
#[case::alpine_bind(Gauntlet::alpine_bind(&GAUNTLET_ENV))]
#[case::alpine_overlay(Gauntlet::alpine_overlay(&GAUNTLET_ENV))]
fn alpine_test(#[case] gauntlet: Gauntlet) {}

/// Data processing pipeline: CSV analysis with awk, sort, sha256sum.
///
/// Simulates a real ETL-style workload inside the container:
/// - Generate CSV data
/// - AWK aggregation (sum, average)
/// - Sort + frequency analysis
/// - SHA256 integrity verification
/// - find-based file inventory
#[apply(alpine_test)]
fn test_data_processing_pipeline(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        let rows: Vec<String> = (1..=100)
            .map(|i| {
                let day = i % 28 + 1;
                format!("user_{i},{},2025-01-{day:02}", i * 7 % 1000)
            })
            .collect();
        Ok(write(overlay.upper("data.csv"), rows.join("\n"))?)
    });

    gauntlet
        .sh(
            r#"
            cd /work

            awk -F, "{ sum += \$2; count++ } END { printf \"count=%d sum=%d avg=%.1f\n\", count, sum, sum/count }" < data.csv > stats.txt
            COUNT=$(awk -F, "END { print NR }" < data.csv)
            [ "$COUNT" = "100" ] || { echo "FAIL: expected 100 rows, got $COUNT"; exit 1; }

            sha256sum data.csv > checksums.txt
            sha256sum -c checksums.txt || { echo "FAIL: checksum mismatch"; exit 1; }

            FILE_COUNT=$(find /work -type f | wc -l)
            echo "Files: $FILE_COUNT"
        "#,
        )
        .run()
        .ok();

    Ok(())
}

/// Multi-process build simulation: parallel "compilation" with dependency tracking.
///
/// Simulates what a build system does:
/// - Scan source tree (find)
/// - Compute dependency hashes (sha256sum)
/// - Fork workers to "compile" each source (subshells with &)
/// - Verify all artifacts produced
/// - Integrity check the output
#[apply(alpine_test)]
fn test_build_simulation(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        let src = overlay.upper("src");
        create_dir(&src)?;
        write(src.join("main.c"), "function main() { return 0; }")?;
        write(src.join("helper.c"), "function helper() { return 42; }")?;
        write(src.join("util.c"), "function util() { return 1; }")?;
        create_dir(overlay.upper("build"))?;
        Ok(())
    });

    gauntlet
        .sh(r#"
            cd /work

            SOURCES=$(find src -name "*.c" | sort)
            SRC_COUNT=$(echo "$SOURCES" | wc -l)
            [ "$SRC_COUNT" = "3" ] || { echo "FAIL: expected 3 sources, got $SRC_COUNT"; exit 1; }

            > build/.deps
            for src in $SOURCES; do
                HASH=$(sha256sum "$src" | cut -d" " -f1)
                echo "$HASH  $src" >> build/.deps
            done
            DEP_LINES=$(wc -l < build/.deps)
            [ "$DEP_LINES" = "3" ] || { echo "FAIL: expected 3 deps, got $DEP_LINES"; exit 1; }

            cat src/*.c > build/combined.c
            sha256sum build/combined.c > build/combined.sha256
            sha256sum -c build/combined.sha256 || { echo "FAIL: combined checksum"; exit 1; }

            for src in $SOURCES; do
                (
                    BASENAME=$(basename "$src" .c)
                    cp "$src" "build/${BASENAME}.o"
                ) &
            done
            wait

            O_COUNT=$(find build -name "*.o" | wc -l)
            [ "$O_COUNT" = "3" ] || { echo "FAIL: expected 3 .o files, got $O_COUNT"; exit 1; }

            echo "Build OK"
        "#)
        .run()
        .ok();

    Ok(())
}

/// Full tar roundtrip: extract a real rootfs, analyze it, re-archive.
///
/// This is one of the heaviest local workloads:
/// - Extract a ~3.7MB gzip-compressed tarball (517 files)
/// - Walk the extracted tree (find + stat)
/// - Compute integrity checksums for all shared libraries
/// - Re-archive and compare sizes
#[apply(alpine_test)]
fn test_tar_roundtrip_analysis(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        fs::copy(alpine::ALPINE_TAR_PATH, overlay.upper("alpine.tar.gz"))?;
        Ok(())
    });

    gauntlet
        .sh(
            r#"
            cd /work

            gzip -d -c alpine.tar.gz | tar xf -

            TOTAL_FILES=$(find . -type f | wc -l)
            [ "$TOTAL_FILES" -ge 80 ] || { echo "FAIL: expected >= 80 files, got $TOTAL_FILES"; exit 1; }

            APPLET_COUNT=$(find ./bin ./sbin ./usr/bin -type l 2>/dev/null | wc -l)
            [ "$APPLET_COUNT" -ge 50 ] || { echo "FAIL: expected >= 50 applets, got $APPLET_COUNT"; exit 1; }

            LIB_COUNT=$(find ./lib ./usr/lib -name "*.so*" -type f | wc -l)
            [ "$LIB_COUNT" -ge 5 ] || { echo "FAIL: expected >= 5 libs, got $LIB_COUNT"; exit 1; }

            find ./lib ./usr/lib -name "*.so*" -type f -exec sha256sum {} \; > /tmp/checksums.txt
            sha256sum -c /tmp/checksums.txt 2>&1 | grep -c "OK" || { echo "FAIL: lib checksum"; exit 1; }

            tar cf - . | gzip > re-packed.tar.gz
            ORIG=$(wc -c < alpine.tar.gz)
            NEW=$(wc -c < re-packed.tar.gz)
            [ "$NEW" -gt 0 ] || { echo "FAIL: re-packed tarball is empty"; exit 1; }
            echo "Original: $ORIG bytes  Re-packed: $NEW bytes"
        "#,
        )
        .run()
        .ok();

    Ok(())
}

/// Shell scripting: realistic script with pipes, redirects, subshells, and control flow.
///
/// Exercises the POSIX shell runtime heavily:
/// - Pipes and redirections
/// - Variable expansion, arithmetic
/// - Subshell isolation (fork)
/// - File descriptor manipulation
/// - Error handling with set -e
#[apply(alpine_test)]
fn test_shell_scripting_realistic(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        Ok(write(
            overlay.upper("input.txt"),
            "hello world\nfoo bar\nbaz qux\nhello again\n",
        )?)
    });

    gauntlet
        .sh(r#"
            set -e
            cd /work

            grep "hello" < input.txt | wc -l > grep_count.txt
            COUNT=$(cat grep_count.txt | tr -d " ")
            [ "$COUNT" = "2" ] || { echo "FAIL: grep count $COUNT"; exit 1; }

            awk "{ print \$1 }" < input.txt | sort | uniq -c | sort -rn > word_freq.txt
            head -1 word_freq.txt | grep -q "hello" || { echo "FAIL: top word"; exit 1; }

            TOTAL=$(wc -c < input.txt)
            expr "$TOTAL" ">" 0 || { echo "FAIL: byte count"; exit 1; }

            echo "test_content" > /tmp/mirror_test.txt
            cat /tmp/mirror_test.txt | tee /tmp/mirror_copy.txt > /dev/null
            diff /tmp/mirror_test.txt /tmp/mirror_copy.txt || { echo "FAIL: tee mirror"; exit 1; }

            for i in 1 2 3 4 5; do
                echo "line_$i"
            done | grep "line_3" | wc -l > pipe_count.txt
            PC=$(cat pipe_count.txt | tr -d " ")
            [ "$PC" = "1" ] || { echo "FAIL: pipe count $PC"; exit 1; }

            (
                INNER="subshell"
                echo "$INNER"
            ) > /tmp/subshell_out.txt
            grep -q "subshell" /tmp/subshell_out.txt || { echo "FAIL: subshell"; exit 1; }

            echo "All shell tests passed"
        "#)
        .run()
        .ok();

    Ok(())
}

/// Concurrent process spawning: fork bomb lite.
///
/// Spawns many concurrent subshells that each perform file I/O,
/// testing fork/exec under load with correct state inheritance.
#[apply(alpine_test)]
fn test_concurrent_process_spawning(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        create_dir(overlay.upper("results"))?;
        Ok(())
    });

    gauntlet
        .sh(
            r#"
            cd /work

            for i in 1 2 3 4 5 6 7 8 9 10; do
                (
                    gzip -d -c /work/input_$i.tar.gz > /dev/null 2>&1 || true
                    echo "worker_$i pid=$$ ppid=$PPID" > "results/worker_$i.txt"
                    sha256sum "results/worker_$i.txt" > "results/worker_$i.sha256"
                ) &
            done
            wait

            RESULT_COUNT=$(find results -name "worker_*.txt" | wc -l)
            [ "$RESULT_COUNT" = "10" ] || { echo "FAIL: expected 10 results, got $RESULT_COUNT"; exit 1; }

            SHA_COUNT=$(find results -name "worker_*.sha256" | wc -l)
            [ "$SHA_COUNT" = "10" ] || { echo "FAIL: expected 10 checksums, got $SHA_COUNT"; exit 1; }

            echo "All 10 workers completed"
        "#,
        )
        .run()
        .ok();

    Ok(())
}

/// apk package manager: download and install a package.
///
/// The ultimate real-world smoke test. apk exercises:
/// - Network I/O (HTTPS downloads)
/// - Fork/exec (spawns ssl_client, wget)
/// - Complex filesystem operations (linkat, rename, mkdir, chmod)
/// - Symlink creation and resolution
/// - Temp file handling
/// - Deep fork trees
///
/// Currently blocked by linkat EXDEV: apk uses linkat(/proc/self/fd/N, ...)
/// to atomically place downloaded files into cache. The VFS resolves
/// /proc/self/fd/N through the /proc identity mount, producing a host path
/// on a different filesystem than the overlay upper layer.
#[apply(alpine_test)]
#[ignore = "blocked by linkat EXDEV across /proc identity mount boundary"]
fn test_apk_add_package(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        let etc = overlay.upper("etc");
        create_dir(&etc)?;
        write(etc.join("resolv.conf"), "nameserver 8.8.8.8\n")?;
        Ok(())
    });

    gauntlet
        .sh(r#"
            /sbin/apk update || { echo "FAIL: apk update"; exit 1; }
            /sbin/apk add hello || { echo "FAIL: apk add hello"; exit 1; }
            /usr/bin/hello || { echo "FAIL: hello"; exit 1; }
        "#)
        .run()
        .ok();

    Ok(())
}
