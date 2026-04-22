use std::{
    fs::{self, create_dir, write},
    path::Path,
    sync::LazyLock,
};

use anyhow::Result;
use rstest::rstest;
use rstest_reuse::{self, *};

use gauntlet::*;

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
#[case::alpine_bind_rw_w_sc(Gauntlet::alpine_bind_rw(&GAUNTLET_ENV))]
#[case::alpine_overlay_w_sc(Gauntlet::alpine_overlay(&GAUNTLET_ENV))]
#[case::alpine_bind_rw_wo_sc(Gauntlet::alpine_bind_rw(&GAUNTLET_ENV).without_seccomp())]
#[case::alpine_overlay_wo_sc(Gauntlet::alpine_overlay(&GAUNTLET_ENV).without_seccomp())]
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

            find ./lib ./usr/lib -name "*.so*" -type f -exec sha256sum {} \; > checksums.txt
            sha256sum -c checksums.txt 2>&1 | grep -c "OK" || { echo "FAIL: lib checksum"; exit 1; }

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
            cd /work

            grep "hello" < input.txt | wc -l > grep_count.txt
            COUNT=$(cat grep_count.txt | tr -d " ")
            [ "$COUNT" = "2" ] || { echo "FAIL: grep count $COUNT"; exit 1; }

            awk "{ print \$1 }" < input.txt | sort | uniq -c | sort -rn > word_freq.txt
            head -1 word_freq.txt | grep -q "hello" || { echo "FAIL: top word"; exit 1; }

            TOTAL=$(wc -c < input.txt)
            expr "$TOTAL" ">" 0 || { echo "FAIL: byte count"; exit 1; }

            echo "test_content" > mirror_test.txt
            cat mirror_test.txt | tee mirror_copy.txt > /dev/null
            diff mirror_test.txt mirror_copy.txt || { echo "FAIL: tee mirror"; exit 1; }

            for i in 1 2 3 4 5; do
                echo "line_$i"
            done | grep "line_3" | wc -l > pipe_count.txt
            PC=$(cat pipe_count.txt | tr -d " ")
            [ "$PC" = "1" ] || { echo "FAIL: pipe count $PC"; exit 1; }

            (
                INNER="subshell"
                echo "$INNER"
            ) > subshell_out.txt
            grep -q "subshell" subshell_out.txt || { echo "FAIL: subshell"; exit 1; }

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
#[apply(alpine_test)]
fn test_apk_add_package(#[case] gauntlet: Gauntlet) -> Result<()> {
    gauntlet
        .sh(r#"
            apk update
            apk upgrade

            apk add curl
            curl --version

            apk add npm
            npm --version
        "#)
        .run()
        .ok()
        .stdout(|o| o.matches(r#"curl [\d.]+"#).matches(r#"\d+\.\d+\.\d+"#));

    Ok(())
}

/// npm package manager: download and install a package.
///
/// The ultimate real-world smoke test. npm exercises:
/// - Network I/O (HTTPS downloads)
/// - Fork/exec (spawns ssl_client, wget)
/// - Complex filesystem operations (linkat, rename, mkdir, chmod)
/// - Symlink creation and resolution
/// - Temp file handling
/// - Deep fork trees
#[apply(alpine_test)]
#[ignore] // Too slow for regular CI, run manually at will
fn test_npm_install_gemini(#[case] gauntlet: Gauntlet) -> Result<()> {
    gauntlet
        .sh(r#"
            apk add npm

            npm install -g @google/gemini-cli
            echo -n "Gemini Version: " && gemini --version
        "#)
        .run()
        .ok()
        .stdout(|o| o.matches(r#"Gemini Version: 0\.[\d.]+"#));

    Ok(())
}

/// The Ultimate Trophy Test: Self-hosting
///
/// Builds a Rust application inside Mirage. This exercises nearly every
/// subsystem: deep fork trees, complex filesystem I/O, network (via apk),
/// and compiler toolchain execution.
///
/// Ignored by default due to its size and time requirements.
#[apply(alpine_test)]
#[ignore] // Too slow for regular CI, run manually at will
fn test_self_hosting_trophy(#[case] gauntlet: Gauntlet) -> Result<()> {
    gauntlet
        .sh(r#"
            apk update
            apk add cargo build-base

            mkdir -p /tmp/hello-world/src
            cat > /tmp/hello-world/src/main.rs <<EOF
            fn main() {
                println!("Hello from mirage-built rust!");
            }
EOF
            cat > /tmp/hello-world/Cargo.toml <<EOF
[package]
name = "hello-world"
version = "0.1.0"
edition = "2024"
EOF
            cd /tmp/hello-world
            cargo build

            ./target/debug/hello-world
        "#)
        .run()
        .ok()
        .stdout(|o| o.matches(r#"Hello from mirage-built rust!"#));

    Ok(())
}

#[apply(alpine_test)]
fn test_tar_roundtrip(#[case] gauntlet: Gauntlet) -> anyhow::Result<()> {
    let alpine_tar = Path::new(gauntlet::alpine::ALPINE_TAR_PATH);
    assert!(alpine_tar.exists());

    const TAR_GUEST_PATH: &str = "/.mirage/alpine.tar.gz";

    let gauntlet = gauntlet
        .with_tmp_bind_mount("/work", MountMode::DefaultReadWrite, |_| Ok(()))
        .with_bind_mount(TAR_GUEST_PATH, alpine_tar, MountMode::ReadOnly);

    let script = r#"
FILES_A=$(tar -tvzf TARBED | wc -l)

mkdir -p /work/rt/alpine
cd /work/rt/alpine
tar -xvzf TARBED
FILES_B=$(find . -type f | wc -l)
tar -cvzf /work/rt/alpine.tar.gz .
FILES_C=$(tar -tvzf /work/rt/alpine.tar.gz | wc -l)
[ "$FILES_A" -eq "$FILES_C" ] || { echo "ROUNDTRIP MISMATCH iter=$FILES_A vs $FILES_C"; exit 1; }

rm -rf /work/rt
echo "tar_roundtrip: roundtrip OK ($FILES_A files each)"
"#
    .replace("TARBED", TAR_GUEST_PATH);

    gauntlet.sh(&script).run().ok();

    Ok(())
}
