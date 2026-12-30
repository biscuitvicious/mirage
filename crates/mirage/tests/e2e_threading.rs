use std::fs::{self};

use gauntlet::Result;
use rstest::rstest;
use rstest_reuse::{self, *};

use gauntlet::*;

define_gauntlet_env!();
define_gauntlet_test_template!();

#[apply(gauntlet_test)]
fn test_simple_single_threaded_with_prefix(#[case] gauntlet: Gauntlet) -> Result<()> {
    gauntlet
        .runner()
        .scout([
            "--prefix-output",
            "--threads",
            "1",
            "--routine",
            "access / 0",
        ])
        .ok()
        .stdout(|o| o.contains("group-1|thread-1: access(/, 0) = 0"));

    Ok(())
}

#[apply(gauntlet_test)]
fn test_simple_no_prefix(#[case] gauntlet: Gauntlet) -> Result<()> {
    gauntlet
        .runner()
        .scout(["--threads", "1", "--routine", "access / 0"])
        .ok()
        .stdout(|o| o.line("access(/, 0) = 0"));

    Ok(())
}

#[apply(gauntlet_test)]
fn test_ls_root(#[case] gauntlet: Gauntlet) -> Result<()> {
    gauntlet
        .runner()
        .scout(["-p", "--threads", "1", "--script", "ls /"])
        .ok()
        .stdout(|o| o.contains("group-1|thread-1:"));

    Ok(())
}

#[apply(gauntlet_test)]
fn test_two_threads_parallel(#[case] gauntlet: Gauntlet) -> Result<()> {
    gauntlet
        .runner()
        .scout(["-p", "--threads", "2", "--routine", "access / 0"])
        .ok()
        .stdout(|o| o.contains("group-1|thread-1: access(/, 0) = 0"))
        .stdout(|o| o.contains("group-1|thread-2: access(/, 0) = 0"));

    Ok(())
}

#[apply(gauntlet_test)]
fn test_shell_spawn_threaded(#[case] gauntlet: Gauntlet) -> Result<()> {
    gauntlet
        .runner()
        .scout(["-p", "--threads", "2", "--script", "echo hello"])
        .ok()
        .stdout(|o| o.contains("group-1|thread-1: hello"))
        .stdout(|o| o.contains("group-1|thread-2: hello"));

    Ok(())
}

#[apply(gauntlet_test)]
fn test_threading_stress(#[case] gauntlet: Gauntlet) -> Result<()> {
    let n_threads = if cfg!(target_os = "android") {
        30_usize
    } else {
        50_usize
    };
    let n_width = n_threads.ilog10() as usize + 1;

    let result = gauntlet
        .with_basic_tmp_overlay_mount("/work", |o| {
            fs::write(o.lower("child_a"), "hello world")?;

            Ok(())
        })
        .runner()
        .scout([
            "-p",
            "-g",
            "-t",
            &n_threads.to_string(),
            "-s",
            "ls -a1d /.mirage /bin /etc /work",
            "-g",
            "-t",
            &n_threads.to_string(),
            "-s",
            "touch /work/child_a",
            "-r",
            "fstat /work/child_a",
            "-g",
            "-t",
            &n_threads.to_string(),
            "-s",
            "mkdir -p /work/dir1 /work/dir2",
            "-s",
            "touch /work/dir1/item",
        ])
        .ok();

    assert_eq!(result.capture.stderr.content(), OutputContent::Empty);

    let mut lines = result.capture.stdout.read_lines_ok().collect::<Vec<_>>();
    lines.sort_by_key(|l| l.split(':').next().unwrap().to_string());

    // Extract ino and mode from actual output (umask differs per platform)
    let last_line = lines.iter().next_back().unwrap();
    let parts: Vec<&str> = last_line.split(' ').collect();
    let ino = parts[3].split('=').nth(1).unwrap();
    let mode = parts[4].split('=').nth(1).unwrap();

    let mut expected_lines = Vec::new();
    for i in 1..=n_threads {
        expected_lines.push(format!("group-1|thread-{:0n_width$}: /.mirage", i));
        expected_lines.push(format!("group-1|thread-{:0n_width$}: /bin", i));
        expected_lines.push(format!("group-1|thread-{:0n_width$}: /etc", i));
        expected_lines.push(format!("group-1|thread-{:0n_width$}: /work", i));
    }

    for i in 1..=n_threads {
        expected_lines.push(format!(
            "group-2|thread-{:0n_width$}: fstat(/work/child_a) ok: ino={ino} mode={mode} size=11",
            i
        ));
    }

    assert_eq!(lines, expected_lines);

    Ok(())
}
