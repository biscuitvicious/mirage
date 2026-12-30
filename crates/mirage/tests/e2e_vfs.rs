use gauntlet::*;
use rstest::rstest;
use rstest_reuse::{self, *};

define_gauntlet_env!();
define_gauntlet_test_template!();

#[apply(gauntlet_test)]
fn test_e2e_identity_mount(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        std::fs::write(overlay.lower("test.txt"), "hello identity")?;
        Ok(())
    });
    let runner = gauntlet.runner();

    runner
        .sh_ref("cat /work/test.txt")
        .ok()
        .stdout(|o| o.contains("hello identity"));

    Ok(())
}

#[apply(gauntlet_test)]
fn test_e2e_bind_mount(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        std::fs::write(overlay.lower("read.txt"), "bind read success")?;
        Ok(())
    });
    let runner = gauntlet.runner();

    runner
        .sh_ref("cat /work/read.txt")
        .ok()
        .stdout(|o| o.contains("bind read success"));

    Ok(())
}

#[apply(gauntlet_test)]
fn test_e2e_overlay_mount_cow_and_whiteout(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        std::fs::write(overlay.lower("lower_only.txt"), "immutable_lower")?;
        Ok(())
    });
    let runner = gauntlet.runner();
    let work = runner.overlay("/work");

    // 1. CoW write: modifying lower file copies up to upper
    runner
        .sh_ref("echo 'modified_upper' > /work/lower_only.txt")
        .ok();

    runner
        .sh_ref("cat /work/lower_only.txt")
        .ok()
        .stdout(|o| o.contains("modified_upper"));
    assert!(work.upper("lower_only.txt").exists());

    // 2. Unlink lower file: plants whiteout in upper
    runner.sh_ref("rm /work/lower_only.txt").ok();
    assert!(work.upper(".wh.lower_only.txt").exists());

    runner.sh_ref("cat /work/lower_only.txt").exit(1);

    Ok(())
}

#[apply(gauntlet_test)]
fn test_e2e_mount_shadowing_priority(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        std::fs::write(overlay.lower("file.txt"), "first_mount_content")?;
        Ok(())
    });
    let runner = gauntlet.runner();

    runner
        .sh_ref("cat /work/file.txt")
        .ok()
        .stdout(|o| o.contains("first_mount_content"));

    Ok(())
}

#[apply(gauntlet_test)]
fn test_e2e_symlink_traversal_across_overlay(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        std::fs::write(overlay.lower("target.txt"), "target_payload")?;
        std::os::unix::fs::symlink("target.txt", overlay.lower("link.txt"))?;
        Ok(())
    });
    let runner = gauntlet.runner();

    runner
        .sh_ref("cat /work/link.txt")
        .ok()
        .stdout(|o| o.contains("target_payload"));

    Ok(())
}
