use std::fs::{self};

use anyhow::Result;
use rstest::rstest;
use rstest_reuse::{self, *};

use gauntlet::*;

define_gauntlet_env!();
define_gauntlet_test_template!();

#[apply(gauntlet_test)]
fn test_simple_single_threaded_with_prefix(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.freeze();
    gauntlet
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
    let gauntlet = gauntlet.freeze();
    gauntlet
        .scout(["--threads", "1", "--routine", "access / 0"])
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
    let gauntlet = gauntlet.freeze();
    gauntlet
        .scout(["-p", "--threads", "1", "--script", "ls /"])
        .ok()
        .stdout(|o| o.contains("group-1|thread-1:"));

    Ok(())
}

#[apply(gauntlet_test)]
fn test_two_threads_parallel(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.freeze();
    gauntlet
        .scout(["-p", "--threads", "2", "--routine", "access / 0"])
        .ok()
        .stdout(|o| o.contains("group-1|thread-1: access(/, 0) = 0"))
        .stdout(|o| o.contains("group-1|thread-2: access(/, 0) = 0"));

    Ok(())
}

#[apply(gauntlet_test)]
fn test_shell_spawn_threaded(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.freeze();
    gauntlet
        .scout(["-p", "--threads", "2", "--script", "echo hello"])
        .ok()
        .stdout(|o| o.contains("group-1|thread-1: hello"))
        .stdout(|o| o.contains("group-1|thread-2: hello"));

    Ok(())
}

#[apply(gauntlet_test)]
fn test_threading_stress(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet
        .with_basic_tmp_overlay_mount("/work", |o| {
            fs::write(o.lower("child_a"), "hello world")?;

            Ok(())
        })
        .freeze();

    let n_threads = 50_usize;
    let n_width = n_threads.ilog10() as usize + 1;

    let result = gauntlet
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

    assert!(matches!(
        result.capture.stderr.content(),
        OutputContent::Empty
    ));

    let mut lines = result.capture.stdout.read_lines_ok().collect::<Vec<_>>();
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
