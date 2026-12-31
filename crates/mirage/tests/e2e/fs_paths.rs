use std::{
    ffi::CStr,
    fs::{self, create_dir, read_to_string, write},
    io,
    os::unix::fs::symlink,
};

use crate::{GAUNTLET_ENV, case_mirage, gauntlet_test, guest_supports_openat2};
use anyhow::anyhow;
use gauntlet::{Result, *};
use mirage::{AccessMode, GuestResult, register_guest_entrypoint};
use rstest::rstest;
use rstest_reuse::apply;

#[apply(gauntlet_test)]
fn test_symlink_traversal(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |overlay| {
        write(overlay.lower("read_only.txt"), "I am immutable")?;

        Ok(())
    });
    let runner = gauntlet.runner();

    // Create a relative symlink in the guest pointing to another guest path
    runner.sh_ref("ln -s read_only.txt /work/link_to_file").ok();

    // Verify shell can resolve and read through the link
    runner
        .sh_ref("cat /work/link_to_file | grep 'immutable'")
        .ok();

    let host_link = runner.upper("/work", "link_to_file");
    assert!(host_link.is_symlink());

    Ok(())
}

#[apply(gauntlet_test)]
fn test_complex_symlink_chain(#[case] gauntlet: Gauntlet) -> Result<()> {
    // /etc/os-release doesn't exist on Android hosts — skip gracefully
    let runner = gauntlet.runner();
    if !runner.root().join("etc/os-release").exists() {
        return Ok(());
    }
    fn read_os_name(path: &str) -> Result<String> {
        Ok(read_to_string(path)?
            .lines()
            .find(|l| l.starts_with("NAME="))
            .and_then(|l| l.strip_prefix("NAME="))
            .map(|v| v.to_string())
            .ok_or_else(|| anyhow!("NAME not found in {}", path))?)
    }

    // Create a chain of symlinks in /work
    //
    // /work/os-link -> /etc/os-release
    // /work/os-link-2 -> /work/os-link
    // /work/os-link-3 -> os-link-2
    let gauntlet = gauntlet.with_tmp_bind_mount("/work", None, |path| {
        symlink("/etc/os-release", path.join("os-link"))?;
        symlink("/work/os-link", path.join("os-link-2"))?;
        symlink("os-link-2", path.join("os-link-3"))?;

        Ok(())
    });
    let runner = gauntlet.runner();

    let expected_os = read_os_name(&runner.root().join("etc/os-release").to_string_lossy())?;

    // Verify mirage can follow the chain
    runner
        .sh_ref(format!("grep 'NAME={}' /work/os-link-3", expected_os))
        .ok();

    Ok(())
}

#[apply(gauntlet_test)]
fn test_openat2_copy_up(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !guest_supports_openat2() {
        return Ok(()); // kernel < 5.6: openat2 returns ENOSYS
    }
    // Scout openat2 takes flags as a decimal integer.
    // 66 = O_RDWR (2) | O_CREAT (64), which triggers copy-up on the lower-layer
    // file.
    gauntlet
        .with_basic_tmp_overlay_mount("/work", |work| {
            write(work.lower("openat2_victim.txt"), "original")?;

            Ok(())
        })
        .runner()
        .scout("openat2 /work/openat2_victim.txt 66".args())
        .ok()
        .overlay("/work", |work| {
            let content = read_to_string(work.upper("openat2_victim.txt"))?;
            assert_eq!(content, "modified");

            Ok(())
        });

    Ok(())
}

/// Test readdir with partial virtualization (layer merging)
#[apply(gauntlet_test)]
fn test_readdir_partial_virtualization(#[case] gauntlet: Gauntlet) -> Result<()> {
    // readdir should show merged contents from both layers
    gauntlet
        .with_basic_tmp_overlay_mount("/work", |_| Ok(()))
        .with_basic_tmp_overlay_mount("/work/mount1", |overlay| {
            // Create files in lower of mount
            write(overlay.lower("lower_file.txt"), "lower")?;

            // Create files in upper of mount
            write(overlay.upper("upper_file.txt"), "upper")?;

            Ok(())
        })
        .runner()
        .sh_ref("ls /work/mount1/")
        .ok()
        .stdout(|o| o.contains_all(&["lower_file.txt", "upper_file.txt"]));

    Ok(())
}

/// Test readdir with transparent fallback - should show host contents
#[apply(gauntlet_test)]
fn test_readdir_transparent_fallback(#[case] gauntlet: Gauntlet) -> Result<()> {
    let (gauntlet, host_path) = gauntlet.with_tmp_identity_mount(AccessMode::ReadWrite);

    write(host_path.join("host_file.txt"), "host")?;

    gauntlet
        .runner()
        .sh_ref(format!("ls {}", host_path.display()))
        .ok()
        .stdout(|o| o.contains("host_file.txt"));

    Ok(())
}

#[apply(gauntlet_test)]
fn test_cwd_priority(#[case] gauntlet: Gauntlet) -> Result<()> {
    gauntlet
        .with_basic_tmp_overlay_mount("/work", |overlay| {
            create_dir(overlay.lower("existing_dir"))?;
            write(overlay.lower("existing_dir/file.txt"), "deep contents")?;

            Ok(())
        })
        .runner()
        .sh_ref("cd /work/existing_dir && cat file.txt")
        .ok();

    Ok(())
}

#[apply(gauntlet_test)]
fn test_openat_nonexistent_returns_enoent(#[case] gauntlet: Gauntlet) -> Result<()> {
    let runner = gauntlet.runner();

    // Root read-only detection doesn't work reliably on Android —
    // skip the unlinkat subtest there.
    let is_android = cfg!(target_os = "android");

    runner
        .scout("openat /nonexistent_file_12345".args())
        .exit(2)
        .stdout(|o| o.contains("ENOENT"));

    if is_android {
        return Ok(());
    }

    let root_is_readonly = gauntlet.is_root_readonly(); // host_passthru is rw

    let expected_unlink_exit = if root_is_readonly { 30 } else { 2 };
    let expected_unlink_str = if root_is_readonly { "EROFS" } else { "ENOENT" };

    runner
        .scout("unlinkat /nonexistent_file_12345".args())
        .exit(expected_unlink_exit)
        .stdout(|o| o.contains(expected_unlink_str));

    Ok(())
}

#[apply(gauntlet_test)]
fn test_readlink_relative_virtualization_leak(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_tmp_bind_mount("/guest_dst", AccessMode::ReadWrite, |host_path| {
        write(host_path.join("file"), "hello")?;
        Ok(())
    });

    let stdout = gauntlet
        .with_tmp_bind_mount("/guest_src", AccessMode::ReadWrite, move |host_path| {
            // Symlink payloads are guest-namespace strings: provision a
            // guest-relative target, which readlink must return verbatim
            // (no host-path leak).
            symlink("../guest_dst/file", host_path.join("link"))?;
            Ok(())
        })
        .runner()
        .sh_ref("readlink /guest_src/link")
        .env_ref("RUST_LOG", "debug")
        .ok()
        .capture
        .stdout
        .line();

    // The guest-relative payload is returned verbatim
    assert_eq!(stdout.trim(), "../guest_dst/file");
    Ok(())
}

#[apply(gauntlet_test)]
fn test_readlink_relative_call_virtualization(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_tmp_bind_mount("/guest_dst", AccessMode::ReadWrite, |host_path| {
        write(host_path.join("file"), "hello")?;
        Ok(())
    });

    // Call readlink with a relative path
    let stdout = gauntlet
        .with_tmp_bind_mount("/guest_src", AccessMode::ReadWrite, move |host_path| {
            symlink("../guest_dst/file", host_path.join("link"))?;
            Ok(())
        })
        .runner()
        .sh_ref("cd /guest_src && readlink link")
        .ok()
        .capture
        .stdout
        .line();

    // We expect the guest relative payload verbatim, NOT an absolute path
    // like /guest_dst/file and NOT a host path
    assert_eq!(stdout.trim(), "../guest_dst/file");
    Ok(())
}

#[apply(gauntlet_test)]
fn test_readlink_relative_resolution_works(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet.with_tmp_bind_mount("/guest_dst", AccessMode::ReadWrite, |host_path| {
        write(host_path.join("file"), "hello")?;
        Ok(())
    });

    // cat will try to open /guest_src/link, whose guest-relative payload must
    // resolve against the link's guest parent directory:
    // /guest_src/../guest_dst/file
    let line = gauntlet
        .with_tmp_bind_mount("/guest_src", AccessMode::ReadWrite, move |host_path| {
            symlink("../guest_dst/file", host_path.join("link"))?;
            Ok(())
        })
        .runner()
        .sh_ref("cat /guest_src/link")
        .ok()
        .capture
        .stdout
        .line();
    assert_eq!(line.trim(), "hello");

    Ok(())
}

/// Comprehensive test for relative directory handling with non-root workdir.
///
/// Sets up a /work bind mount with a seeded directory tree and starts mirage
/// with `-w /work`, then exercises every major path-based syscall through
/// relative paths to verify correct VFS resolution from the CWD.
#[apply(gauntlet_test)]
fn test_relative_workdir(#[case] gauntlet: Gauntlet) -> Result<()> {
    let gauntlet = gauntlet
        .with_tmp_bind_mount("/work", AccessMode::ReadWrite, |host_path| {
            let sub = host_path.join("sub");
            create_dir(&sub)?;
            create_dir(sub.join("deep"))?;
            create_dir(sub.join("deep").join("nested"))?;
            create_dir(host_path.join("other"))?;

            write(host_path.join("root_file.txt"), "root_data")?;
            write(sub.join("sub_file.txt"), "sub_data")?;
            write(sub.join("deep").join("deep_file.txt"), "deep_data")?;
            write(
                sub.join("deep").join("nested").join("leaf.txt"),
                "leaf_data",
            )?;
            write(host_path.join("other").join("sibling.txt"), "sibling_data")?;

            Ok(())
        })
        .with_workdir_ref("/work");
    let runner = gauntlet.runner();

    runner.sh_ref(RELATIVE_WORKDIR_SCRIPT).ok();

    runner.sh_ref(RELATIVE_WORKDIR_VERIFY_SCRIPT).ok();

    Ok(())
}

const RELATIVE_WORKDIR_SCRIPT: &str = r#"set -ex

# ── Phase 1: Verify initial CWD is /work ──
CWD=$(pwd)
echo "CWD=$CWD"
echo "$CWD" | grep -qE "^/work/?$" || { echo "P1: expected CWD=/work, got $CWD"; exit 1; }

# ── Phase 2: Relative file create/read/write ──
echo "hello_rel" > created.txt 2>&1 || { echo "P2a: relative create failed"; exit 1; }
test -f created.txt 2>&1 || { echo "P2b: relative test -f failed"; exit 1; }
CONTENT=$(cat created.txt)
echo "$CONTENT" | grep -q "hello_rel" || { echo "P2c: relative read failed: $CONTENT"; exit 1; }

# Append via relative path
echo "appended" >> created.txt 2>&1 || { echo "P2d: relative append failed"; exit 1; }
grep -q "appended" created.txt 2>&1 || { echo "P2e: relative append verify failed"; exit 1; }

# ── Phase 3: Relative mkdir ──
mkdir newdir 2>&1 || { echo "P3a: mkdir newdir failed"; exit 1; }
mkdir newdir/child 2>&1 || { echo "P3b: mkdir newdir/child failed"; exit 1; }
test -d newdir/child 2>&1 || { echo "P3c: test -d newdir/child failed"; exit 1; }
mkdir -p newdir/a/b/c 2>&1 || { echo "P3d: mkdir -p newdir/a/b/c failed"; exit 1; }
test -d newdir/a/b/c 2>&1 || { echo "P3e: test -d newdir/a/b/c failed"; exit 1; }

# ── Phase 4: Relative path with ./ prefix ──
echo "dot_data" > ./dot_file.txt 2>&1 || { echo "P4a: ./ create failed"; exit 1; }
test -f ./dot_file.txt 2>&1 || { echo "P4b: ./ test -f failed"; exit 1; }
cat ./dot_file.txt | grep -q "dot_data" 2>&1 || { echo "P4c: ./ read failed"; exit 1; }

# ── Phase 5: Relative path traversal with .. ──
# From /work, ../work should bring us back
echo "traverse_data" > traverse.txt 2>&1
cat ../work/traverse.txt | grep -q "traverse_data" 2>&1 || { echo "P5a: ../work traversal failed"; exit 1; }

# Navigate into sub and back via ..
cat sub/../root_file.txt | grep -q "root_data" 2>&1 || { echo "P5b: sub/.. traversal failed"; exit 1; }
cat sub/deep/../../root_file.txt | grep -q "root_data" 2>&1 || { echo "P5c: sub/deep/../.. traversal failed"; exit 1; }
cat sub/deep/nested/../../../root_file.txt | grep -q "root_data" 2>&1 || { echo "P5d: deep ../.. traversal failed"; exit 1; }

# ── Phase 6: Relative access to sibling directories ──
cat other/sibling.txt | grep -q "sibling_data" 2>&1 || { echo "P6a: sibling read failed"; exit 1; }
cp other/sibling.txt newdir/sibling_copy.txt 2>&1 || { echo "P6b: sibling copy failed"; exit 1; }
test -f newdir/sibling_copy.txt 2>&1 || { echo "P6c: sibling copy verify failed"; exit 1; }

# ── Phase 7: Relative stat checks ──
test -f root_file.txt 2>&1 || { echo "P7a: test -f root_file.txt failed"; exit 1; }
test -d sub 2>&1 || { echo "P7b: test -d sub failed"; exit 1; }
test -d sub/deep/nested 2>&1 || { echo "P7c: test -d sub/deep/nested failed"; exit 1; }
test -r root_file.txt 2>&1 || { echo "P7d: test -r failed"; exit 1; }
test -w root_file.txt 2>&1 || { echo "P7e: test -w failed"; exit 1; }
test -s root_file.txt 2>&1 || { echo "P7f: test -s (non-empty) failed"; exit 1; }
test ! -s nonexistent 2>&1 || { echo "P7g: test -s on nonexistent wrong"; exit 1; }

# ── Phase 8: Relative symlink create + readlink + resolve ──
ln -s root_file.txt link_to_root 2>&1 || { echo "P8a: symlink create failed"; exit 1; }
test -L link_to_root 2>&1 || { echo "P8b: test -L failed"; exit 1; }
cat link_to_root | grep -q "root_data" 2>&1 || { echo "P8c: symlink read failed"; exit 1; }
LINK_TARGET=$(readlink link_to_root) 2>&1 || { echo "P8d: readlink failed"; exit 1; }
echo "link_target=$LINK_TARGET"
echo "$LINK_TARGET" | grep -q "root_file.txt" || { echo "P8e: readlink target wrong: $LINK_TARGET"; exit 1; }

# Symlink to directory
ln -s sub link_to_sub 2>&1 || { echo "P8f: dir symlink create failed"; exit 1; }
cat link_to_sub/sub_file.txt | grep -q "sub_data" 2>&1 || { echo "P8g: dir symlink read failed"; exit 1; }
test -d link_to_sub 2>&1 || { echo "P8h: dir symlink test -d failed"; exit 1; }

# Chained symlinks with relative targets
ln -s link_to_root link_chain_2 2>&1 || { echo "P8i: chain symlink 2 failed"; exit 1; }
cat link_chain_2 | grep -q "root_data" 2>&1 || { echo "P8j: chain read failed"; exit 1; }
ln -s link_chain_2 link_chain_3 2>&1 || { echo "P8k: chain symlink 3 failed"; exit 1; }
cat link_chain_3 | grep -q "root_data" 2>&1 || { echo "P8l: chain read 3 failed"; exit 1; }

# Symlink with relative path into subdirectory
ln -s sub/deep/deep_file.txt link_deep 2>&1 || { echo "P8m: deep symlink failed"; exit 1; }
cat link_deep | grep -q "deep_data" 2>&1 || { echo "P8n: deep symlink read failed"; exit 1; }

# Symlink pointing upward via ..
(cd sub && ln -s ../root_file.txt upward_link 2>&1) || { echo "P8o: upward symlink failed"; exit 1; }
cat sub/upward_link | grep -q "root_data" 2>&1 || { echo "P8p: upward symlink read failed"; exit 1; }

# ── Phase 9: Relative rename ──
echo "rename_me" > before_rename.txt 2>&1 || { echo "P9a: create failed"; exit 1; }
mv before_rename.txt after_rename.txt 2>&1 || { echo "P9b: rename failed"; exit 1; }
test -f after_rename.txt 2>&1 || { echo "P9c: renamed file missing"; exit 1; }
test ! -f before_rename.txt 2>&1 || { echo "P9d: old file still exists"; exit 1; }

# Rename across relative subdirectories
echo "move_me" > move_src.txt 2>&1 || { echo "P9e: create move_src failed"; exit 1; }
mv move_src.txt sub/moved_here.txt 2>&1 || { echo "P9f: cross-dir rename failed"; exit 1; }
test -f sub/moved_here.txt 2>&1 || { echo "P9g: cross-dir target missing"; exit 1; }
test ! -f move_src.txt 2>&1 || { echo "P9h: cross-dir src still exists"; exit 1; }

# Rename with .. in path
echo "up_me" > sub/up_me.txt 2>&1 || { echo "P9i: create up_me failed"; exit 1; }
mv sub/up_me.txt ../work/up_renamed.txt 2>&1 || { echo "P9j: upward rename failed"; exit 1; }
test -f ../work/up_renamed.txt 2>&1 || { echo "P9k: upward target missing"; exit 1; }

# ── Phase 10: Relative unlink/rmdir ──
echo "delete_me" > to_delete.txt 2>&1 || { echo "P10a: create to_delete failed"; exit 1; }
rm to_delete.txt 2>&1 || { echo "P10b: rm failed"; exit 1; }
test ! -f to_delete.txt 2>&1 || { echo "P10c: file still exists"; exit 1; }

# rmdir with relative path
mkdir empty_dir 2>&1 || { echo "P10d: mkdir empty_dir failed"; exit 1; }
rmdir empty_dir 2>&1 || { echo "P10e: rmdir failed"; exit 1; }
test ! -d empty_dir 2>&1 || { echo "P10f: dir still exists"; exit 1; }

# rm with relative path into subdir
echo "sub_delete" > sub/to_del.txt 2>&1 || { echo "P10g: create sub/to_del failed"; exit 1; }
rm sub/to_del.txt 2>&1 || { echo "P10h: rm sub failed"; exit 1; }
test ! -f sub/to_del.txt 2>&1 || { echo "P10i: sub file still exists"; exit 1; }

# ── Phase 11: chdir + relative operations from new CWD ──
(
    cd sub 2>&1 || { echo "P11a: cd sub failed"; exit 1; }
    CWD=$(pwd)
    echo "$CWD" | grep -q "/work/sub$" 2>&1 || { echo "P11b: cd CWD wrong: $CWD"; exit 1; }

    # Create file relative to new CWD
    echo "in_sub" > in_sub.txt 2>&1 || { echo "P11c: relative write in sub failed"; exit 1; }
    cat in_sub.txt | grep -q "in_sub" 2>&1 || { echo "P11d: relative read in sub failed"; exit 1; }

    # Access file in deeper dir relative to new CWD
    cat deep/deep_file.txt | grep -q "deep_data" 2>&1 || { echo "P11e: deep relative read failed"; exit 1; }

    # Access parent dir via ..
    cat ../root_file.txt | grep -q "root_data" 2>&1 || { echo "P11f: ../ from sub failed"; exit 1; }

    # Symlink + readlink from sub CWD
    ln -s ../root_file.txt from_parent 2>&1 || { echo "P11g: symlink from sub failed"; exit 1; }
    cat from_parent | grep -q "root_data" 2>&1 || { echo "P11h: symlink read from sub failed"; exit 1; }
    LINK=$(readlink from_parent) 2>&1 || { echo "P11i: readlink from sub failed"; exit 1; }
    echo "$LINK" | grep -q "root_file.txt" || { echo "P11j: readlink target wrong: $LINK"; exit 1; }

    # mkdir relative to new CWD
    mkdir new_in_sub 2>&1 || { echo "P11k: mkdir in sub failed"; exit 1; }
    test -d new_in_sub 2>&1 || { echo "P11l: test -d new_in_sub failed"; exit 1; }

    # Rename within sub CWD
    echo "mv_in_sub" > mv_src.txt 2>&1 || { echo "P11m: create in sub failed"; exit 1; }
    mv mv_src.txt mv_dst.txt 2>&1 || { echo "P11n: rename in sub failed"; exit 1; }
    test -f mv_dst.txt 2>&1 || { echo "P11o: renamed file missing in sub"; exit 1; }
) || exit 1

# ── Phase 12: Deep chdir + nested relative operations ──
(
    cd sub/deep/nested 2>&1 || { echo "P12a: cd deep/nested failed"; exit 1; }
    CWD=$(pwd)
    echo "$CWD" | grep -q "/work/sub/deep/nested$" 2>&1 || { echo "P12b: deep CWD wrong: $CWD"; exit 1; }

    # Read the leaf
    cat leaf.txt | grep -q "leaf_data" 2>&1 || { echo "P12c: leaf read failed"; exit 1; }

    # Create file deep and read it with a relative path that goes up and down
    echo "deep_new" > deep_new.txt 2>&1 || { echo "P12d: deep create failed"; exit 1; }
    cat ../../deep/nested/deep_new.txt | grep -q "deep_new" 2>&1 || { echo "P12e: zigzag read failed"; exit 1; }

    # Access root via multiple ..
    cat ../../../root_file.txt | grep -q "root_data" 2>&1 || { echo "P12f: ../../../ traversal failed"; exit 1; }

    # Access sibling via ../../other
    cat ../../../other/sibling.txt | grep -q "sibling_data" 2>&1 || { echo "P12g: sibling via ../.. failed"; exit 1; }

    # mkdir + rmdir deep via relative
    mkdir rel_deep_dir 2>&1 || { echo "P12h: mkdir in nested failed"; exit 1; }
    rmdir rel_deep_dir 2>&1 || { echo "P12i: rmdir in nested failed"; exit 1; }

    # Symlink upward from deep CWD
    ln -s ../../../root_file.txt deep_up_link 2>&1 || { echo "P12j: deep upward symlink failed"; exit 1; }
    cat deep_up_link | grep -q "root_data" 2>&1 || { echo "P12k: deep upward read failed"; exit 1; }
) || exit 1

# ── Phase 13: ls (getdents64) with relative paths ──
LISTING=$(ls sub/) 2>&1 || { echo "P13a: ls sub/ failed"; exit 1; }
echo "$LISTING" | grep -q "sub_file.txt" || { echo "P13b: ls missing sub_file.txt"; exit 1; }
echo "$LISTING" | grep -q "deep" || { echo "P13c: ls missing deep dir"; exit 1; }

LISTING2=$(ls .) 2>&1 || { echo "P13d: ls . failed"; exit 1; }
echo "$LISTING2" | grep -q "root_file.txt" || { echo "P13e: ls . missing root_file"; exit 1; }
echo "$LISTING2" | grep -q "sub" || { echo "P13f: ls . missing sub"; exit 1; }

# ls with .. path
LISTING3=$(ls ../work/) 2>&1 || { echo "P13g: ls ../work/ failed"; exit 1; }
echo "$LISTING3" | grep -q "root_file.txt" || { echo "P13h: ls ../work/ missing root_file"; exit 1; }

# ── Phase 14: chmod with relative path ──
echo "chmod_target" > chmod_me.txt 2>&1 || { echo "P14a: create chmod target failed"; exit 1; }
chmod 755 chmod_me.txt 2>&1 || { echo "P14b: chmod failed"; exit 1; }

# ── Phase 15: Edge cases ──

# . as path argument
test -d . 2>&1 || { echo "P15a: test -d . failed"; exit 1; }

# .. as path argument
test -d .. 2>&1 || { echo "P15b: test -d .. failed"; exit 1; }

# path with trailing slash on directory
test -d sub/ 2>&1 || { echo "P15c: test -d sub/ failed"; exit 1; }

# path with double slash
cat sub//sub_file.txt | grep -q "sub_data" 2>&1 || { echo "P15d: double slash failed"; exit 1; }

# path with ./././ prefix
cat ./././root_file.txt | grep -q "root_data" 2>&1 || { echo "P15e: ./././ prefix failed"; exit 1; }

# path that normalizes via . and ..
cat sub/./../sub/deep/../sub_file.txt | grep -q "sub_data" 2>&1 || { echo "P15f: mixed ./.. normalization failed"; exit 1; }

# create and read file with spaces in relative path
mkdir "space dir" 2>&1 || { echo "P15g: mkdir with spaces failed"; exit 1; }
echo "space data" > "space dir/space file.txt" 2>&1 || { echo "P15h: write with spaces failed"; exit 1; }
cat "space dir/space file.txt" | grep -q "space data" 2>&1 || { echo "P15i: read with spaces failed"; exit 1; }

# symlink to . and ..
ln -s . dot_link 2>&1 || { echo "P15j: symlink to . failed"; exit 1; }
cat dot_link/root_file.txt | grep -q "root_data" 2>&1 || { echo "P15k: symlink-to-. traversal failed"; exit 1; }

# Absolute path should still work from non-root CWD
(
    cd sub 2>&1 || { echo "P15l: cd sub failed"; exit 1; }
    cat /work/root_file.txt | grep -q "root_data" 2>&1 || { echo "P15m: absolute from sub CWD failed"; exit 1; }
    test -f /work/sub/sub_file.txt 2>&1 || { echo "P15n: absolute test -f from sub failed"; exit 1; }
) || exit 1

# ── Phase 16: chdir to .. and operations from parent ──
(
    cd .. 2>&1 || { echo "P16a: cd .. failed"; exit 1; }
    CWD=$(pwd)
    echo "$CWD" | grep -q "^/$" 2>&1 || { echo "P16b: CWD after cd .. wrong: $CWD"; exit 1; }
    cat work/root_file.txt | grep -q "root_data" 2>&1 || { echo "P16c: read from parent failed"; exit 1; }
    cd work 2>&1 || { echo "P16d: cd back to work failed"; exit 1; }
    cat root_file.txt | grep -q "root_data" 2>&1 || { echo "P16e: read after cd back failed"; exit 1; }
) || exit 1

# ── Phase 17: cp and mv with relative paths ──
cp root_file.txt copy_of_root.txt 2>&1 || { echo "P17a: cp relative failed"; exit 1; }
test -f copy_of_root.txt 2>&1 || { echo "P17b: cp result missing"; exit 1; }
cat copy_of_root.txt | grep -q "root_data" 2>&1 || { echo "P17c: cp content wrong"; exit 1; }

cp root_file.txt sub/copy_in_sub.txt 2>&1 || { echo "P17d: cp to sub failed"; exit 1; }
cat sub/copy_in_sub.txt | grep -q "root_data" 2>&1 || { echo "P17e: cp to sub content wrong"; exit 1; }

echo "mv_src" > mv_rel_src.txt 2>&1
mv mv_rel_src.txt sub/ 2>&1 || { echo "P17f: mv into dir failed"; exit 1; }
test -f sub/mv_rel_src.txt 2>&1 || { echo "P17g: mv result missing in dir"; exit 1; }
test ! -f mv_rel_src.txt 2>&1 || { echo "P17h: mv src still exists"; exit 1; }

# ── Phase 18: touch + find + grep with relative paths ──
touch newdir/touched.txt 2>&1 || { echo "P18a: touch failed"; exit 1; }
test -f newdir/touched.txt 2>&1 || { echo "P18b: touch result missing"; exit 1; }

# find with relative start path
FOUND=$(find sub -name "sub_file.txt" 2>&1) || { echo "P18c: find failed"; exit 1; }
echo "$FOUND" | grep -q "sub_file.txt" || { echo "P18d: find did not locate sub_file.txt"; exit 1; }

# grep -r with relative path
grep -r "sub_data" sub/ > /dev/null 2>&1 || { echo "P18e: grep -r failed"; exit 1; }

echo "All relative workdir phases passed."
"#;

const RELATIVE_WORKDIR_VERIFY_SCRIPT: &str = r#"set -ex

# Post-run verification: check that key files created during the script exist on the host mount

test -f created.txt 2>&1 || { echo "VERIFY: created.txt missing"; exit 1; }
grep -q "hello_rel" created.txt 2>&1 || { echo "VERIFY: created.txt content wrong"; exit 1; }
grep -q "appended" created.txt 2>&1 || { echo "VERIFY: append missing"; exit 1; }

test -f after_rename.txt 2>&1 || { echo "VERIFY: after_rename.txt missing"; exit 1; }
test ! -f before_rename.txt 2>&1 || { echo "VERIFY: before_rename.txt still exists"; exit 1; }

test -f sub/moved_here.txt 2>&1 || { echo "VERIFY: sub/moved_here.txt missing"; exit 1; }
test -f up_renamed.txt 2>&1 || { echo "VERIFY: up_renamed.txt missing"; exit 1; }

test -f link_to_root 2>&1 || { echo "VERIFY: link_to_root missing"; exit 1; }
test -L link_to_root 2>&1 || { echo "VERIFY: link_to_root not a symlink"; exit 1; }
test -L link_to_sub 2>&1 || { echo "VERIFY: link_to_sub missing"; exit 1; }
test -L link_chain_3 2>&1 || { echo "VERIFY: link_chain_3 missing"; exit 1; }
test -L link_deep 2>&1 || { echo "VERIFY: link_deep missing"; exit 1; }
test -L sub/upward_link 2>&1 || { echo "VERIFY: sub/upward_link missing"; exit 1; }

test -f sub/in_sub.txt 2>&1 || { echo "VERIFY: sub/in_sub.txt missing"; exit 1; }
test -f sub/mv_dst.txt 2>&1 || { echo "VERIFY: sub/mv_dst.txt missing"; exit 1; }

test -f sub/deep/nested/deep_new.txt 2>&1 || { echo "VERIFY: deep_new.txt missing"; exit 1; }
test -L sub/deep/nested/deep_up_link 2>&1 || { echo "VERIFY: deep_up_link missing"; exit 1; }

test -f "space dir/space file.txt" 2>&1 || { echo "VERIFY: space file missing"; exit 1; }
test -L dot_link 2>&1 || { echo "VERIFY: dot_link missing"; exit 1; }

test -f copy_of_root.txt 2>&1 || { echo "VERIFY: copy_of_root.txt missing"; exit 1; }
test -f sub/copy_in_sub.txt 2>&1 || { echo "VERIFY: sub/copy_in_sub.txt missing"; exit 1; }
test -f sub/mv_rel_src.txt 2>&1 || { echo "VERIFY: sub/mv_rel_src.txt missing"; exit 1; }

test -d newdir 2>&1 || { echo "VERIFY: newdir missing"; exit 1; }
test -d newdir/child 2>&1 || { echo "VERIFY: newdir/child missing"; exit 1; }
test -d newdir/a/b/c 2>&1 || { echo "VERIFY: newdir/a/b/c missing"; exit 1; }
test -d sub/new_in_sub 2>&1 || { echo "VERIFY: sub/new_in_sub missing"; exit 1; }

test -f chmod_me.txt 2>&1 || { echo "VERIFY: chmod_me.txt missing"; exit 1; }
test -f newdir/touched.txt 2>&1 || { echo "VERIFY: newdir/touched.txt missing"; exit 1; }

echo "All verification checks passed."
"#;

// --- Identity virtualization e2e tests ---

#[apply(gauntlet_test)]
fn test_non_utf8_path_handling(#[case] gauntlet: Gauntlet) -> Result<()> {
    use std::os::unix::ffi::OsStrExt;

    let gauntlet = gauntlet.with_tmp_bind_mount("/work", None, |_| Ok(()));
    let runner = gauntlet.runner();
    let work = runner.bind("/work");

    // The name we want is valid on unix, invalid UTF-8.
    // E.g. [0x68, 0x65, 0x6c, 0x6c, 0x6f, 0xff] => "hello\xff"
    let invalid_utf8_bytes = b"hello\xff_world.txt";
    let non_utf8_os_str = std::ffi::OsStr::from_bytes(invalid_utf8_bytes);
    let target_file = work.join(non_utf8_os_str);

    fs::write(&target_file, "this file has a non-utf8 name")?;

    // Use python since typical shell tools might munge invalid utf-8 if not careful
    let script = r#"
import os, sys
files = os.listdir('/work')
for f in files:
    if f.endswith('.txt') and 'hello' in f:
        with open(os.path.join('/work', f), 'rb') as f_obj:
            print(f_obj.read().decode('ascii', errors='ignore'))
        sys.exit(0)
sys.exit(1)
"#;

    // Check if python3 is available (some environments may not have it)
    if runner.sh_ref("which python3").execute().status.code() == Some(0) {
        runner
            .sh_ref(format!("python3 -c \"{}\"", script))
            .ok()
            .stdout(|o| o.contains("this file has a non-utf8 name"));
    } else {
        // Fallback check with ls just to ensure the kernel processed the string
        // correctly (ls might output 'hello?_world.txt' or similar due to ?
        // replacement for non-printable chars)
        runner.sh_ref("ls /work").ok();
    }

    Ok(())
}

#[apply(gauntlet_test)]
fn test_non_utf8_readlink(#[case] gauntlet: Gauntlet) -> Result<()> {
    use std::os::unix::ffi::OsStrExt;

    let gauntlet = gauntlet.with_tmp_bind_mount("/work", None, |_| Ok(()));
    let runner = gauntlet.runner();
    let work = runner.bind("/work");

    // The target path contains a non-UTF-8 byte sequence
    let invalid_utf8_bytes = b"hello\xff_world.txt";
    let non_utf8_os_str = std::ffi::OsStr::from_bytes(invalid_utf8_bytes);

    // Create a symlink pointing to the non-UTF-8 filename target
    let symlink_path = work.join("link");
    std::os::unix::fs::symlink(non_utf8_os_str, &symlink_path)?;

    // Run python script inside the jail to read the symlink and verify target bytes
    let script = r#"
import os, sys
target = os.readlink('/work/link')
target_bytes = os.fsencode(target)
if b'hello\xff_world.txt' in target_bytes:
    print('readlink_success')
    sys.exit(0)
print(f'readlink_failed: {target_bytes}')
sys.exit(1)
"#;

    if runner.sh_ref("which python3").execute().status.code() == Some(0) {
        runner
            .sh_ref(format!("python3 -c \"{}\"", script))
            .ok()
            .stdout(|o| o.contains("readlink_success"));
    }

    Ok(())
}

// =============================================================================
// Bootstrap hygiene regression tests
// =============================================================================
//
// These encode two bootstrap bugs found during the Phase 3 posix_spawn
// migration, plus the closely-related failure modes:
//
//   1. HOST-PATH EXEC LEAK. The parent's execve-wait loop used to break on the posix_spawn
//      trampoline's OWN re-exec (`mirage-trampoline __mirage_trampoline__ <fd>`) instead of the
//      guest command's exec. The trampoline's host-path execve then leaked into the hypervisor as a
//      guest syscall and was rewritten through the VFS mount stack. Under a `/` bind root jail that
//      rewrite maps the host path into the (empty) jail root → ENOENT, so the guest dies before its
//      first instruction. Fixed by skipping trampoline execs via `is_trampoline_exec`
//      (src/tracer/bootstrap.rs) so the bootstrap exec is never observed by the hypervisor. The
//      alpine rootfs tests cover the same scenario, but the jail tests below need no rootfs and run
//      on every host.
//
//   2. BOOTSTRAP FD LEAK. The sync pipe read-end was only closed in the seccomp (bpf-on) child
//      branch, so bpf-off guests inherited an orphan fd. Fixed by moving the close to the common
//      child path, so the guest's inherited fd table is identical regardless of seccomp mode.

/// Directory `lseek` virtualization (`rewinddir`, `seekdir`, `telldir`,
/// `SEEK_CUR`, `SEEK_END`) stays consistent with Mirage's `ReaddirSession`
/// without breaking normal regular-file `lseek`.
#[apply(gauntlet_test)]
fn test_dir_lseek_rewinddir_seekdir_telldir(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    let gauntlet = gauntlet.with_tmp_bind_mount("/work", AccessMode::ReadWrite, |host| {
        fs::write(host.join("a.txt"), "0123456789")?;
        fs::write(host.join("b.txt"), "b")?;
        fs::write(host.join("c.txt"), "c")?;
        Ok(())
    });
    let mirage = case_mirage(&gauntlet);
    let probe = register_guest_entrypoint!(&mirage, |_unused: ()| -> GuestResult<(), String> {
        let read_next_name = |dir: *mut libc::DIR| -> Option<String> {
            let ent = unsafe { libc::readdir(dir) };
            if ent.is_null() {
                return None;
            }
            let name = unsafe { CStr::from_ptr((*ent).d_name.as_ptr()) };
            Some(name.to_string_lossy().into_owned())
        };

        // 1. telldir -> drain to EOF -> seekdir -> resume at exact suffix.
        let dir = unsafe { libc::opendir(c"/work".as_ptr()) };
        if dir.is_null() {
            return Err(format!("opendir failed: {}", io::Error::last_os_error()));
        }
        let first = read_next_name(dir).ok_or_else(|| "expected first entry".to_string())?;
        let saved_pos = unsafe { libc::telldir(dir) };
        let mut expected_suffix = Vec::new();
        while let Some(name) = read_next_name(dir) {
            expected_suffix.push(name);
        }
        if expected_suffix.len() < 4 {
            unsafe { libc::closedir(dir) };
            return Err(format!(
                "expected at least 4 remaining entries after {first:?}, got {expected_suffix:?}"
            ));
        }

        unsafe { libc::seekdir(dir, saved_pos) };
        let mut resumed = Vec::new();
        while let Some(name) = read_next_name(dir) {
            resumed.push(name);
        }
        if resumed != expected_suffix {
            unsafe { libc::closedir(dir) };
            return Err(format!(
                "seekdir mismatch: expected {expected_suffix:?}, got {resumed:?}"
            ));
        }

        // 2. Create a new file and call rewinddir(): must refresh snapshot.
        fs::write("/work/d.txt", "d").map_err(|e| format!("write d.txt failed: {e}"))?;
        unsafe { libc::rewinddir(dir) };
        let mut refreshed = Vec::new();
        while let Some(name) = read_next_name(dir) {
            refreshed.push(name);
        }
        unsafe { libc::closedir(dir) };
        if !refreshed.iter().any(|n| n == "d.txt") {
            return Err(format!(
                "rewinddir did not observe newly created d.txt: {refreshed:?}"
            ));
        }

        // 3. Raw lseek on a directory fd after getdents64 EOF.
        let dfd = unsafe {
            libc::open(
                c"/work".as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if dfd < 0 {
            return Err(format!("open dir failed: {}", io::Error::last_os_error()));
        }
        let mut dbuf = [0u8; 4096];
        let mut total_entries = 0i64;
        loop {
            let n =
                unsafe { libc::syscall(libc::SYS_getdents64, dfd, dbuf.as_mut_ptr(), dbuf.len()) };
            if n < 0 {
                unsafe { libc::close(dfd) };
                return Err(format!("getdents64 failed: {}", io::Error::last_os_error()));
            }
            if n == 0 {
                break;
            }
            let mut off = 0usize;
            while off < n as usize {
                let reclen = u16::from_ne_bytes([dbuf[off + 16], dbuf[off + 17]]) as usize;
                total_entries += 1;
                off += reclen;
            }
        }
        let cur = unsafe { libc::lseek(dfd, 0, libc::SEEK_CUR) };
        if cur != total_entries {
            unsafe { libc::close(dfd) };
            return Err(format!(
                "lseek(dirfd, 0, SEEK_CUR): expected {total_entries}, got {cur}"
            ));
        }
        // Rewind via SEEK_SET(0) and immediately query SEEK_CUR(0) before any
        // getdents64: must return 0 rather than leaking the stale host offset.
        let rewound = unsafe { libc::lseek(dfd, 0, libc::SEEK_SET) };
        let after_rewind = unsafe { libc::lseek(dfd, 0, libc::SEEK_CUR) };
        if rewound != 0 || after_rewind != 0 {
            unsafe { libc::close(dfd) };
            return Err(format!(
                "lseek rewind/query mismatch: rewound={rewound}, after_rewind={after_rewind}"
            ));
        }
        let neg = unsafe { libc::lseek(dfd, -1, libc::SEEK_SET) };
        let neg_errno = io::Error::last_os_error().raw_os_error().unwrap_or(0);
        unsafe { libc::close(dfd) };
        if neg != -1 || neg_errno != libc::EINVAL {
            return Err(format!(
                "lseek(dirfd, -1, SEEK_SET): expected (-1, EINVAL), got ({neg}, {neg_errno})"
            ));
        }

        // 4. Regular-file lseek continues to work normally.
        let rfd = unsafe { libc::open(c"/work/a.txt".as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
        if rfd < 0 {
            return Err(format!("open a.txt failed: {}", io::Error::last_os_error()));
        }
        let end = unsafe { libc::lseek(rfd, 0, libc::SEEK_END) };
        let pos = unsafe { libc::lseek(rfd, 4, libc::SEEK_SET) };
        let cur = unsafe { libc::lseek(rfd, 2, libc::SEEK_CUR) };
        unsafe { libc::close(rfd) };
        if (end, pos, cur) != (10, 4, 6) {
            return Err(format!(
                "regular file lseek mismatch: expected (10, 4, 6), got ({end}, {pos}, {cur})"
            ));
        }

        Ok(())
    });
    let _: () = probe(())?;
    Ok(())
}

/// Legacy `x86_64` directory listing (`getdents`) and timestamp syscalls
/// (`utime`, `utimes`, `futimesat`) must go through Mirage's VFS merge, CoW,
/// RO `EROFS` guards, and synthetic FD handling.
#[cfg(target_arch = "x86_64")]
#[apply(gauntlet_test)]
fn test_legacy_getdents_and_utime_family(#[case] gauntlet: Gauntlet) -> Result<()> {
    use std::{os::unix::fs::MetadataExt, path::PathBuf};

    if !gauntlet.is_library() {
        return Ok(());
    }

    let mut ovl_lower = PathBuf::new();
    let mut ovl_upper = PathBuf::new();
    let gauntlet = gauntlet
        .with_tmp_bind_mount("/virt_legacy/ro", AccessMode::ReadOnly, |host| {
            fs::write(host.join("ro.txt"), "r")?;
            Ok(())
        })
        .with_basic_tmp_overlay_mount("/virt_legacy/ovl", |ovl| {
            ovl_lower = ovl.lower("");
            ovl_upper = ovl.upper("");
            fs::write(ovl.lower("lower.txt"), "l")?;
            fs::write(ovl.lower("lower_u.txt"), "lu")?;
            fs::write(ovl.lower("lower_f.txt"), "lf")?;
            fs::write(ovl.lower("hidden.txt"), "h")?;
            fs::write(ovl.upper("upper.txt"), "u")?;
            Ok(())
        });

    let mirage = case_mirage(&gauntlet);
    let probe = register_guest_entrypoint!(&mirage, |_unused: ()| -> GuestResult<(), String> {
        let last_err = || io::Error::last_os_error().raw_os_error().unwrap_or(0);
        type LegacyDirent = (String, u8, i64);
        let read_legacy_dir =
            |fd: i32| -> std::result::Result<Vec<LegacyDirent>, (libc::c_long, i32)> {
                let mut dbuf = [0u8; 4096];
                let mut out = Vec::new();
                loop {
                    let n = unsafe {
                        libc::syscall(libc::SYS_getdents, fd, dbuf.as_mut_ptr(), dbuf.len())
                    };
                    if n < 0 {
                        return Err((n, last_err()));
                    }
                    if n == 0 {
                        break;
                    }
                    let mut off = 0usize;
                    while off < n as usize {
                        let d_off = i64::from_ne_bytes(dbuf[off + 8..off + 16].try_into().unwrap());
                        let reclen = u16::from_ne_bytes([dbuf[off + 16], dbuf[off + 17]]) as usize;
                        let name = unsafe { CStr::from_ptr(dbuf.as_ptr().add(off + 18).cast()) }
                            .to_string_lossy()
                            .into_owned();
                        let d_type = dbuf[off + reclen - 1];
                        out.push((name, d_type, d_off));
                        off += reclen;
                    }
                }
                Ok(out)
            };

        let stat_mtime = |path: &CStr| -> std::result::Result<i64, String> {
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            let rc = unsafe { libc::stat(path.as_ptr(), &mut st) };
            if rc != 0 {
                return Err(format!("stat({path:?}) failed: err={}", last_err()));
            }
            Ok(st.st_mtime)
        };

        let bad_ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                4096,
                libc::PROT_NONE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if bad_ptr == libc::MAP_FAILED {
            return Err(format!("mmap PROT_NONE failed: err={}", last_err()));
        }

        let mut failures: Vec<String> = Vec::new();

        // 1. Legacy SYS_getdents on merged overlay directory.
        if let Err(e) = fs::remove_file("/virt_legacy/ovl/hidden.txt") {
            failures.push(format!("s1 remove_file(hidden.txt) failed: {e}"));
        } else {
            let dfd = unsafe {
                libc::open(
                    c"/virt_legacy/ovl".as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
                )
            };
            if dfd < 0 {
                failures.push(format!(
                    "s1 open(/virt_legacy/ovl) failed: err={}",
                    last_err()
                ));
            } else {
                match read_legacy_dir(dfd) {
                    Ok(entries) => {
                        let find = |n: &str| entries.iter().find(|(name, _, _)| name == n);
                        for req in ["lower.txt", "lower_u.txt", "lower_f.txt", "upper.txt"] {
                            match find(req) {
                                Some((_, t, _)) if *t == libc::DT_REG => {}
                                other => failures.push(format!(
                                    "s1 getdents missing or wrong d_type for {req}: {other:?} (all={entries:?})"
                                )),
                            }
                        }
                        for req in [".", ".."] {
                            match find(req) {
                                Some((_, t, _)) if *t == libc::DT_DIR => {}
                                other => failures.push(format!(
                                    "s1 getdents missing or wrong d_type for {req}: {other:?}"
                                )),
                            }
                        }
                        if find("hidden.txt").is_some() || find(".wh.hidden.txt").is_some() {
                            failures.push(format!(
                                "s1 getdents leaked whiteout/hidden entry: {entries:?}"
                            ));
                        }
                        for (expected_off, (_, _, d_off)) in (1i64..).zip(entries.iter()) {
                            if *d_off != expected_off {
                                failures.push(format!(
                                    "s1 getdents non-monotonic d_off: expected {expected_off}, got {d_off} (all={entries:?})"
                                ));
                                break;
                            }
                        }
                    }
                    Err(e) => failures.push(format!("s1 getdents failed: {e:?}")),
                }

                // Rewind and test EINVAL (too small) + EFAULT (PROT_NONE) + recovery.
                unsafe { libc::lseek(dfd, 0, libc::SEEK_SET) };
                let mut small = [0u8; 8];
                let rc = unsafe {
                    libc::syscall(libc::SYS_getdents, dfd, small.as_mut_ptr(), small.len())
                };
                let err = if rc < 0 { last_err() } else { 0 };
                if (rc, err) != (-1, libc::EINVAL) {
                    failures.push(format!(
                        "s1 getdents(small_buf=8): expected (-1, EINVAL), got ({rc}, {err})"
                    ));
                }
                let rc = unsafe { libc::syscall(libc::SYS_getdents, dfd, bad_ptr, 4096usize) };
                let err = if rc < 0 { last_err() } else { 0 };
                if (rc, err) != (-1, libc::EFAULT) {
                    failures.push(format!(
                        "s1 getdents(bad_ptr): expected (-1, EFAULT), got ({rc}, {err})"
                    ));
                }
                match read_legacy_dir(dfd) {
                    Ok(entries) => {
                        if !entries.iter().any(|(n, _, _)| n == "lower.txt") {
                            failures.push(format!(
                                "s1 getdents after EINVAL/EFAULT lost entries: {entries:?}"
                            ));
                        }
                    }
                    Err(e) => failures.push(format!("s1 getdents recovery failed: {e:?}")),
                }
                unsafe { libc::close(dfd) };
            }
        }

        // 2. Legacy SYS_getdents on synthetic directory FD (/virt_legacy).
        let synth_legacy_fd = crate::find_unused_fd(200);
        let synth_raw = unsafe {
            libc::open(
                c"/virt_legacy".as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        let has_synth = if synth_raw < 0 {
            failures.push(format!("s2 open(/virt_legacy) failed: err={}", last_err()));
            false
        } else {
            let dup_rc = unsafe { libc::dup2(synth_raw, synth_legacy_fd) };
            unsafe { libc::close(synth_raw) };
            if dup_rc != synth_legacy_fd {
                failures.push(format!(
                    "s2 dup2({synth_raw}, {synth_legacy_fd}) returned {dup_rc}: err={}",
                    last_err()
                ));
                false
            } else {
                match read_legacy_dir(synth_legacy_fd) {
                    Ok(entries) => {
                        for req in ["ro", "ovl"] {
                            match entries.iter().find(|(n, _, _)| n == req) {
                                Some((_, t, _)) if *t == libc::DT_DIR => {}
                                other => failures.push(format!(
                                    "s2 synth getdents missing/wrong d_type for {req}: {other:?} (all={entries:?})"
                                )),
                            }
                        }
                    }
                    Err(e) => failures.push(format!("s2 synth getdents failed: {e:?}")),
                }
                true
            }
        };

        // 3. SYS_utime on overlay lower file & RO mount.
        {
            let times = libc::utimbuf {
                actime: 1_700_000_000,
                modtime: 1_700_000_123,
            };
            let p = c"/virt_legacy/ovl/lower.txt";
            let rc = unsafe { libc::syscall(libc::SYS_utime, p.as_ptr(), &times) };
            let err = if rc < 0 { last_err() } else { 0 };
            if (rc, err) != (0, 0) {
                failures.push(format!(
                    "s3 utime(lower.txt): expected (0, 0), got ({rc}, {err})"
                ));
            } else {
                match stat_mtime(p) {
                    Ok(1_700_000_123) => {}
                    other => failures.push(format!(
                        "s3 utime(lower.txt) mtime mismatch: expected 1700000123, got {other:?}"
                    )),
                }
            }
            let ro = c"/virt_legacy/ro/ro.txt";
            let rc = unsafe { libc::syscall(libc::SYS_utime, ro.as_ptr(), &times) };
            let err = if rc < 0 { last_err() } else { 0 };
            if (rc, err) != (-1, libc::EROFS) {
                failures.push(format!(
                    "s3 utime(ro.txt): expected (-1, EROFS), got ({rc}, {err})"
                ));
            }
        }

        // 4. SYS_utimes on overlay lower file & RO mount.
        {
            let tvs = [
                libc::timeval {
                    tv_sec: 1_700_000_000,
                    tv_usec: 0,
                },
                libc::timeval {
                    tv_sec: 1_700_000_456,
                    tv_usec: 0,
                },
            ];
            let p = c"/virt_legacy/ovl/lower_u.txt";
            let rc = unsafe { libc::syscall(libc::SYS_utimes, p.as_ptr(), tvs.as_ptr()) };
            let err = if rc < 0 { last_err() } else { 0 };
            if (rc, err) != (0, 0) {
                failures.push(format!(
                    "s4 utimes(lower_u.txt): expected (0, 0), got ({rc}, {err})"
                ));
            } else {
                match stat_mtime(p) {
                    Ok(1_700_000_456) => {}
                    other => failures.push(format!(
                        "s4 utimes(lower_u.txt) mtime mismatch: expected 1700000456, got {other:?}"
                    )),
                }
            }
            let ro = c"/virt_legacy/ro/ro.txt";
            let rc = unsafe { libc::syscall(libc::SYS_utimes, ro.as_ptr(), tvs.as_ptr()) };
            let err = if rc < 0 { last_err() } else { 0 };
            if (rc, err) != (-1, libc::EROFS) {
                failures.push(format!(
                    "s4 utimes(ro.txt): expected (-1, EROFS), got ({rc}, {err})"
                ));
            }
        }

        // 5. SYS_futimesat (dirfd-relative CoW, RO dirfd-relative, pathname == NULL on RO FD and
        //    synthetic FD).
        {
            let tvs = [
                libc::timeval {
                    tv_sec: 1_700_000_000,
                    tv_usec: 0,
                },
                libc::timeval {
                    tv_sec: 1_700_000_789,
                    tv_usec: 0,
                },
            ];
            let ovl_dir = unsafe {
                libc::open(
                    c"/virt_legacy/ovl".as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
                )
            };
            if ovl_dir < 0 {
                failures.push(format!("s5 open(ovl dir) failed: err={}", last_err()));
            } else {
                let rc = unsafe {
                    libc::syscall(
                        libc::SYS_futimesat,
                        ovl_dir,
                        c"lower_f.txt".as_ptr(),
                        tvs.as_ptr(),
                    )
                };
                let err = if rc < 0 { last_err() } else { 0 };
                if (rc, err) != (0, 0) {
                    failures.push(format!(
                        "s5 futimesat(ovl_dir, lower_f.txt): expected (0, 0), got ({rc}, {err})"
                    ));
                } else {
                    match stat_mtime(c"/virt_legacy/ovl/lower_f.txt") {
                        Ok(1_700_000_789) => {}
                        other => failures.push(format!(
                            "s5 futimesat(lower_f.txt) mtime mismatch: expected 1700000789, got {other:?}"
                        )),
                    }
                }
                unsafe { libc::close(ovl_dir) };
            }

            let ro_dir = unsafe {
                libc::open(
                    c"/virt_legacy/ro".as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
                )
            };
            if ro_dir < 0 {
                failures.push(format!("s5 open(ro dir) failed: err={}", last_err()));
            } else {
                let rc = unsafe {
                    libc::syscall(
                        libc::SYS_futimesat,
                        ro_dir,
                        c"ro.txt".as_ptr(),
                        tvs.as_ptr(),
                    )
                };
                let err = if rc < 0 { last_err() } else { 0 };
                if (rc, err) != (-1, libc::EROFS) {
                    failures.push(format!(
                        "s5 futimesat(ro_dir, ro.txt): expected (-1, EROFS), got ({rc}, {err})"
                    ));
                }
                unsafe { libc::close(ro_dir) };
            }

            let ro_file = unsafe {
                libc::open(
                    c"/virt_legacy/ro/ro.txt".as_ptr(),
                    libc::O_RDONLY | libc::O_CLOEXEC,
                )
            };
            if ro_file < 0 {
                failures.push(format!("s5 open(ro.txt) failed: err={}", last_err()));
            } else {
                let rc = unsafe {
                    libc::syscall(
                        libc::SYS_futimesat,
                        ro_file,
                        std::ptr::null::<libc::c_char>(),
                        tvs.as_ptr(),
                    )
                };
                let err = if rc < 0 { last_err() } else { 0 };
                if (rc, err) != (-1, libc::EROFS) {
                    failures.push(format!(
                        "s5 futimesat(ro_file, NULL): expected (-1, EROFS), got ({rc}, {err})"
                    ));
                }
                unsafe { libc::close(ro_file) };
            }

            if has_synth {
                let rc = unsafe {
                    libc::syscall(
                        libc::SYS_futimesat,
                        synth_legacy_fd,
                        std::ptr::null::<libc::c_char>(),
                        tvs.as_ptr(),
                    )
                };
                let err = if rc < 0 { last_err() } else { 0 };
                if (rc, err) != (-1, libc::EBUSY) {
                    failures.push(format!(
                        "s5 futimesat(synth_fd, NULL): expected (-1, EBUSY), got ({rc}, {err})"
                    ));
                }
                unsafe { libc::close(synth_legacy_fd) };
            }
        }

        unsafe { libc::munmap(bad_ptr, 4096) };

        if !failures.is_empty() {
            return Err(failures.join("\n"));
        }

        Ok(())
    });
    let _: () = probe(())?;

    // Host-side CoW check: lower files untouched, upper files carry updated mtimes.
    for (name, expected_mtime) in [
        ("lower.txt", 1_700_000_123i64),
        ("lower_u.txt", 1_700_000_456i64),
        ("lower_f.txt", 1_700_000_789i64),
    ] {
        let lower_meta = fs::metadata(ovl_lower.join(name))?;
        assert_ne!(
            lower_meta.mtime(),
            expected_mtime,
            "lower overlay file {name} must not be modified in place"
        );
        let upper_meta = fs::metadata(ovl_upper.join(name))?;
        assert_eq!(
            upper_meta.mtime(),
            expected_mtime,
            "upper overlay file {name} must hold updated mtime"
        );
    }

    Ok(())
}

/// `getdents64` (and legacy `getdents` on x86_64) on a regular-file FD must
/// fail with `ENOTDIR` instead of returning fake `"."`/`".."`, and `lseek` on
/// a directory FD before the first `getdents` (and past-EOF `SEEK_CUR(0)`)
/// must stay consistent with Mirage's readdir session.
#[apply(gauntlet_test)]
fn test_getdents_regular_file_enotdir_and_pre_read_lseek(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }
    let gauntlet = gauntlet.with_basic_tmp_overlay_mount("/work", |ovl| {
        fs::write(ovl.lower("reg.txt"), "hello")?;
        fs::write(ovl.lower("other.txt"), "world")?;
        Ok(())
    });
    let mirage = case_mirage(&gauntlet);
    let probe = register_guest_entrypoint!(&mirage, |_unused: ()| -> GuestResult<(), String> {
        let mut failures = Vec::new();
        let last_err = || io::Error::last_os_error().raw_os_error().unwrap_or(0);

        let file_fd = unsafe { libc::open(c"/work/reg.txt".as_ptr(), libc::O_RDONLY) };
        if file_fd < 0 {
            return Err(format!("open(/work/reg.txt) failed: {}", last_err()));
        }
        let mut buf = [0u8; 512];
        let rc =
            unsafe { libc::syscall(libc::SYS_getdents64, file_fd, buf.as_mut_ptr(), buf.len()) };
        if rc != -1 || last_err() != libc::ENOTDIR {
            failures.push(format!(
                "getdents64(reg_file): expected (-1, ENOTDIR), got ({rc}, {})",
                last_err()
            ));
        }
        #[cfg(target_arch = "x86_64")]
        {
            let rc =
                unsafe { libc::syscall(libc::SYS_getdents, file_fd, buf.as_mut_ptr(), buf.len()) };
            if rc != -1 || last_err() != libc::ENOTDIR {
                failures.push(format!(
                    "getdents(reg_file): expected (-1, ENOTDIR), got ({rc}, {})",
                    last_err()
                ));
            }
        }
        unsafe { libc::close(file_fd) };

        let dir_fd = unsafe { libc::open(c"/work".as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY) };
        if dir_fd < 0 {
            return Err(format!("open(/work) failed: {}", last_err()));
        }
        let end_off = unsafe { libc::lseek(dir_fd, 0, libc::SEEK_END) };
        if end_off <= 0 {
            failures.push(format!("pre-read lseek(SEEK_END) returned {end_off}"));
        }
        let n = unsafe { libc::syscall(libc::SYS_getdents64, dir_fd, buf.as_mut_ptr(), buf.len()) };
        if n != 0 {
            failures.push(format!(
                "getdents64 after pre-read SEEK_END expected 0 (EOF), got {n}"
            ));
        }

        let seek_pos = unsafe { libc::lseek(dir_fd, 99, libc::SEEK_SET) };
        let cur_pos = unsafe { libc::lseek(dir_fd, 0, libc::SEEK_CUR) };
        if seek_pos != 99 || cur_pos != 99 {
            failures.push(format!(
                "past-EOF seek mismatch: SEEK_SET(99)={seek_pos}, SEEK_CUR(0)={cur_pos}"
            ));
        }

        let rw = unsafe { libc::lseek(dir_fd, 0, libc::SEEK_SET) };
        let n = unsafe { libc::syscall(libc::SYS_getdents64, dir_fd, buf.as_mut_ptr(), buf.len()) };
        unsafe { libc::close(dir_fd) };
        if rw != 0 || n <= 0 {
            failures.push(format!("rewind after past-EOF failed: rw={rw}, n={n}"));
        }

        if !failures.is_empty() {
            return Err(failures.join("\n"));
        }
        Ok(())
    });
    let _: () = probe(())?;
    Ok(())
}

/// `O_NOFOLLOW`, `O_PATH`, accmode `3`, `O_CREAT|O_EXCL`, virtual ancestor
/// `O_WRONLY`/`O_RDWR` (`EISDIR`), `mkdir` `Links::Stop`, and
/// `AT_SYMLINK_NOFOLLOW` on `fchownat`/`faccessat2`.
#[apply(gauntlet_test)]
fn test_open_nofollow_opath_accmode3_excl_mkdir_and_virtual_eisdir(
    #[case] gauntlet: Gauntlet,
) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }

    let ovl_tmp = tempfile::tempdir()?;
    let ovl_lower = ovl_tmp.path().join("lo");
    let ovl_upper = ovl_tmp.path().join("up");
    fs::create_dir_all(&ovl_lower)?;
    fs::create_dir_all(&ovl_upper)?;
    fs::write(ovl_lower.join("file.txt"), "lower_content")?;
    std::os::unix::fs::symlink("file.txt", ovl_lower.join("sym_to_file"))?;
    std::os::unix::fs::symlink("missing_target", ovl_lower.join("dangling_sym"))?;
    std::os::unix::fs::symlink("/ro_s6/ro.txt", ovl_lower.join("sym_to_ro"))?;

    let ro_tmp = tempfile::tempdir()?;
    fs::write(ro_tmp.path().join("ro.txt"), "ro_content")?;

    let mut mounts = gauntlet.mounts.clone();
    mounts.push(mirage::Mount::Overlay {
        mount_point: std::path::PathBuf::from("/work_s6"),
        layers: vec![
            mirage::tracer::vfs::OverlayLayer::Lower {
                path: ovl_lower.clone(),
            },
            mirage::tracer::vfs::OverlayLayer::Upper {
                path: ovl_upper.clone(),
            },
        ],
    });
    mounts.push(mirage::Mount::Bind {
        mount_point: std::path::PathBuf::from("/ro_s6"),
        host: ro_tmp.path().to_path_buf(),
        mode: Some(AccessMode::ReadOnly),
    });
    mounts.push(mirage::Mount::Bind {
        mount_point: std::path::PathBuf::from("/virt_s6/sub"),
        host: ro_tmp.path().to_path_buf(),
        mode: Some(AccessMode::ReadOnly),
    });
    let gauntlet = gauntlet.with_mounts(mounts);

    let mirage = case_mirage(&gauntlet);
    let probe = register_guest_entrypoint!(&mirage, |_unused: ()| -> GuestResult<(), String> {
        let last_err = || io::Error::last_os_error().raw_os_error().unwrap_or(0);
        let mut failures = Vec::new();

        // 1. open(symlink, O_NOFOLLOW) -> ELOOP.
        let fd = unsafe {
            libc::open(
                c"/work_s6/sym_to_file".as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW,
            )
        };
        if fd >= 0 || last_err() != libc::ELOOP {
            if fd >= 0 {
                unsafe { libc::close(fd) };
            }
            failures.push(format!(
                "open(sym, O_NOFOLLOW): expected (-1, ELOOP), got ({fd}, {})",
                last_err()
            ));
        }

        // 2. open(symlink, O_PATH | O_NOFOLLOW) -> succeeds, opens symlink itself.
        let fd = unsafe {
            libc::open(
                c"/work_s6/sym_to_file".as_ptr(),
                libc::O_PATH | libc::O_NOFOLLOW,
            )
        };
        if fd < 0 {
            failures.push(format!(
                "open(sym, O_PATH|O_NOFOLLOW) failed: {}",
                last_err()
            ));
        } else {
            let mut buf = [0u8; 64];
            let n =
                unsafe { libc::readlinkat(fd, c"".as_ptr(), buf.as_mut_ptr().cast(), buf.len()) };
            unsafe { libc::close(fd) };
            if n != 8 || &buf[..8] != b"file.txt" {
                failures.push(format!(
                    "O_PATH|O_NOFOLLOW fd did not point to symlink itself: n={n}, err={}",
                    last_err()
                ));
            }
        }

        // 3. O_PATH and accmode==3 on RO mount must force Intent::Read (no EROFS).
        let fd_opath =
            unsafe { libc::open(c"/ro_s6/ro.txt".as_ptr(), libc::O_PATH | libc::O_WRONLY) };
        if fd_opath < 0 {
            failures.push(format!("open(ro, O_PATH|O_WRONLY) failed: {}", last_err()));
        } else {
            unsafe { libc::close(fd_opath) };
        }
        let fd_acc3 = unsafe { libc::open(c"/ro_s6/ro.txt".as_ptr(), 3) };
        if fd_acc3 < 0 {
            failures.push(format!("open(ro, accmode=3) failed: {}", last_err()));
        } else {
            unsafe { libc::close(fd_acc3) };
        }

        // 4. O_CREAT | O_EXCL on existing lower file -> EEXIST without copy-up, and on an existing
        //    file in a read-only mount -> EROFS (mnt_want_write order).
        let fd_excl = unsafe {
            libc::open(
                c"/work_s6/file.txt".as_ptr(),
                libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY,
                0o644,
            )
        };
        if fd_excl >= 0 || last_err() != libc::EEXIST {
            if fd_excl >= 0 {
                unsafe { libc::close(fd_excl) };
            }
            failures.push(format!(
                "open(existing, O_CREAT|O_EXCL): expected (-1, EEXIST), got ({fd_excl}, {})",
                last_err()
            ));
        }
        let fd_ro_excl = unsafe {
            libc::open(
                c"/ro_s6/ro.txt".as_ptr(),
                libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY,
                0o644,
            )
        };
        if fd_ro_excl >= 0 || last_err() != libc::EROFS {
            if fd_ro_excl >= 0 {
                unsafe { libc::close(fd_ro_excl) };
            }
            failures.push(format!(
                "open(ro existing, O_CREAT|O_EXCL): expected (-1, EROFS), got ({fd_ro_excl}, {})",
                last_err()
            ));
        }

        // 5. O_WRONLY / O_RDWR on virtual ancestor -> EISDIR.
        for (label, flag) in [("O_WRONLY", libc::O_WRONLY), ("O_RDWR", libc::O_RDWR)] {
            let fd = unsafe { libc::open(c"/virt_s6".as_ptr(), flag) };
            if fd >= 0 || last_err() != libc::EISDIR {
                if fd >= 0 {
                    unsafe { libc::close(fd) };
                }
                failures.push(format!(
                    "open(/virt_s6, {label}): expected (-1, EISDIR), got ({fd}, {})",
                    last_err()
                ));
            }
        }

        // 6. mkdir on dangling symlink -> EEXIST (Links::Stop), must not create target.
        #[cfg(target_arch = "x86_64")]
        let mrc =
            unsafe { libc::syscall(libc::SYS_mkdir, c"/work_s6/dangling_sym".as_ptr(), 0o755u32) };
        #[cfg(not(target_arch = "x86_64"))]
        let mrc = unsafe {
            libc::mkdirat(libc::AT_FDCWD, c"/work_s6/dangling_sym".as_ptr(), 0o755) as libc::c_long
        };
        if mrc != -1 || last_err() != libc::EEXIST {
            failures.push(format!(
                "mkdir(dangling_sym): expected (-1, EEXIST), got ({mrc}, {})",
                last_err()
            ));
        }
        if std::path::Path::new("/work_s6/missing_target").exists() {
            failures.push("mkdir(dangling_sym) followed symlink and created missing_target".into());
        }

        // 7. fchownat(AT_SYMLINK_NOFOLLOW) on symlink to RO target must NOT fail with EROFS.
        let rc = unsafe {
            libc::fchownat(
                libc::AT_FDCWD,
                c"/work_s6/sym_to_ro".as_ptr(),
                0,
                0,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if rc != 0 {
            failures.push(format!(
                "fchownat(sym_to_ro, AT_SYMLINK_NOFOLLOW) failed: rc={rc}, err={}",
                last_err()
            ));
        }

        // 8. faccessat2(AT_SYMLINK_NOFOLLOW) on dangling symlink -> 0 (symlink exists).
        let sys_faccessat2 = mirage::registry::generated::Sysnr::faccessat2.id() as libc::c_long;
        let rc = unsafe {
            libc::syscall(
                sys_faccessat2,
                libc::AT_FDCWD,
                c"/work_s6/dangling_sym".as_ptr(),
                libc::F_OK,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if rc != 0 {
            failures.push(format!(
                "faccessat2(dangling_sym, F_OK, AT_SYMLINK_NOFOLLOW): expected 0, got ({rc}, {})",
                last_err()
            ));
        }

        if !failures.is_empty() {
            return Err(failures.join("\n"));
        }
        Ok(())
    });
    let _: () = probe(())?;

    assert!(
        !ovl_upper.join("file.txt").exists(),
        "O_CREAT|O_EXCL on existing lower file must not copy it up to upper"
    );
    Ok(())
}

/// `O_TMPFILE` FD tracking (no false `EBUSY` on mount root), `AT_EMPTY_PATH`
/// across `newfstatat`/`statx`/`fchownat`/`linkat`/`execveat`, and
/// `execveat(..., AT_SYMLINK_NOFOLLOW)`.
#[apply(gauntlet_test)]
fn test_o_tmpfile_and_at_empty_path_across_stat_chown_link_exec(
    #[case] gauntlet: Gauntlet,
) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }

    let ovl_tmp = tempfile::tempdir()?;
    let ovl_lower = ovl_tmp.path().join("lo");
    let ovl_upper = ovl_tmp.path().join("up");
    fs::create_dir_all(&ovl_lower)?;
    fs::create_dir_all(&ovl_upper)?;
    std::os::unix::fs::symlink("/bin/sh", ovl_lower.join("sh_link"))?;

    let ro_tmp = tempfile::tempdir()?;
    fs::write(ro_tmp.path().join("ro.txt"), "ro")?;

    let mut mounts = gauntlet.mounts.clone();
    mounts.push(mirage::Mount::Overlay {
        mount_point: std::path::PathBuf::from("/work_ep"),
        layers: vec![
            mirage::tracer::vfs::OverlayLayer::Lower {
                path: ovl_lower.clone(),
            },
            mirage::tracer::vfs::OverlayLayer::Upper {
                path: ovl_upper.clone(),
            },
        ],
    });
    mounts.push(mirage::Mount::Bind {
        mount_point: std::path::PathBuf::from("/virt_ep/ro"),
        host: ro_tmp.path().to_path_buf(),
        mode: Some(AccessMode::ReadOnly),
    });
    let gauntlet = gauntlet.with_mounts(mounts);

    let mirage = case_mirage(&gauntlet);
    let probe = register_guest_entrypoint!(&mirage, |_unused: ()| -> GuestResult<(), String> {
        let last_err = || io::Error::last_os_error().raw_os_error().unwrap_or(0);
        let mut failures = Vec::new();

        // 1. O_TMPFILE opened in mount root /work_ep must NOT record /work_ep in fd_paths (so
        //    ftruncate/fchmod must NOT fail with EBUSY).
        const O_TMPFILE_PORTABLE: libc::c_int = libc::O_DIRECTORY | 0o2000_0000;
        let tmp_fd = unsafe {
            libc::open(
                c"/work_ep".as_ptr(),
                O_TMPFILE_PORTABLE | libc::O_RDWR,
                0o600,
            )
        };
        if tmp_fd < 0 {
            let err = last_err();
            if err != libc::EOPNOTSUPP {
                failures.push(format!("open(/work_ep, O_TMPFILE|O_RDWR) failed: {err}"));
            }
        } else {
            if unsafe { libc::ftruncate(tmp_fd, 16) } != 0 {
                failures.push(format!("ftruncate(O_TMPFILE) failed: {}", last_err()));
            }
            if unsafe { libc::fchmod(tmp_fd, 0o644) } != 0 {
                failures.push(format!("fchmod(O_TMPFILE) failed: {}", last_err()));
            }
            let data = b"tmpfile_ok";
            let wn = unsafe { libc::pwrite(tmp_fd, data.as_ptr().cast(), data.len(), 0) };
            if wn != data.len() as isize {
                failures.push(format!(
                    "pwrite(O_TMPFILE) failed: {wn}, err={}",
                    last_err()
                ));
            }
            // linkat(tmp_fd, "", AT_FDCWD, "/work_ep/mat.txt", AT_EMPTY_PATH):
            // must preserve tmp_fd (if kernel allows unprivileged AT_EMPTY_PATH
            // or returns ENOENT/EPERM on older kernels, it must never fail EBUSY).
            let lrc = unsafe {
                libc::linkat(
                    tmp_fd,
                    c"".as_ptr(),
                    libc::AT_FDCWD,
                    c"/work_ep/mat.txt".as_ptr(),
                    libc::AT_EMPTY_PATH,
                )
            };
            if lrc == 0 {
                let content = fs::read_to_string("/work_ep/mat.txt").unwrap_or_default();
                if !content.starts_with("tmpfile_ok") {
                    failures.push(format!(
                        "linkat(O_TMPFILE) materialized wrong content: {content:?}"
                    ));
                }
            } else if last_err() == libc::EBUSY {
                failures.push("linkat(O_TMPFILE, AT_EMPTY_PATH) falsely returned EBUSY".into());
            }
            unsafe { libc::close(tmp_fd) };
        }

        // 2. newfstatat & statx with AT_EMPTY_PATH on synthetic virtual ancestor FD.
        let synth_fd =
            unsafe { libc::open(c"/virt_ep".as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY) };
        if synth_fd < 0 {
            failures.push(format!("open(/virt_ep) failed: {}", last_err()));
        } else {
            let sys_newfstatat =
                mirage::registry::generated::Sysnr::newfstatat.id() as libc::c_long;
            let sys_statx = mirage::registry::generated::Sysnr::statx.id() as libc::c_long;

            let mut st = mirage::registry::ffi::stat::default();
            let rc = unsafe {
                libc::syscall(
                    sys_newfstatat,
                    synth_fd,
                    c"".as_ptr(),
                    &mut st as *mut mirage::registry::ffi::stat,
                    libc::AT_EMPTY_PATH,
                )
            };
            if rc != 0 {
                failures.push(format!(
                    "newfstatat(synth_fd, '', AT_EMPTY_PATH) failed: rc={rc}, err={}",
                    last_err()
                ));
            }
            let mut stx = mirage::registry::ffi::statx::default();
            let rc2 = unsafe {
                libc::syscall(
                    sys_statx,
                    synth_fd,
                    c"".as_ptr(),
                    libc::AT_EMPTY_PATH,
                    0x07ffu32,
                    &mut stx as *mut mirage::registry::ffi::statx,
                )
            };
            if rc2 != 0 {
                failures.push(format!(
                    "statx(synth_fd, '', AT_EMPTY_PATH) failed: rc={rc2}, err={}",
                    last_err()
                ));
            }
            if rc == 0
                && rc2 == 0
                && (st.st_ino != stx.stx_ino || (st.st_mode & libc::S_IFMT) != libc::S_IFDIR)
            {
                failures.push(format!(
                    "AT_EMPTY_PATH stat/statx mismatch on synth_fd: st_ino={} stx_ino={} mode={:#o}",
                    st.st_ino, stx.stx_ino, st.st_mode
                ));
            }

            // 3. fchownat with AT_EMPTY_PATH on synth_fd (EBUSY), ro_fd (EROFS), bad_fd (EBADF).
            let rc_synth =
                unsafe { libc::fchownat(synth_fd, c"".as_ptr(), 0, 0, libc::AT_EMPTY_PATH) };
            if rc_synth != -1 || last_err() != libc::EBUSY {
                failures.push(format!(
                    "fchownat(synth_fd, '', AT_EMPTY_PATH): expected (-1, EBUSY), got ({rc_synth}, {})",
                    last_err()
                ));
            }
            unsafe { libc::close(synth_fd) };
        }

        let ro_fd = unsafe { libc::open(c"/virt_ep/ro/ro.txt".as_ptr(), libc::O_RDONLY) };
        if ro_fd >= 0 {
            let rc_ro = unsafe { libc::fchownat(ro_fd, c"".as_ptr(), 0, 0, libc::AT_EMPTY_PATH) };
            if rc_ro != -1 || last_err() != libc::EROFS {
                failures.push(format!(
                    "fchownat(ro_fd, '', AT_EMPTY_PATH): expected (-1, EROFS), got ({rc_ro}, {})",
                    last_err()
                ));
            }
            unsafe { libc::close(ro_fd) };
        }

        let rc_bad = unsafe { libc::fchownat(99999, c"".as_ptr(), 0, 0, libc::AT_EMPTY_PATH) };
        if rc_bad != -1 || last_err() != libc::EBADF {
            failures.push(format!(
                "fchownat(99999, '', AT_EMPTY_PATH): expected (-1, EBADF), got ({rc_bad}, {})",
                last_err()
            ));
        }

        // 4. execveat(..., AT_SYMLINK_NOFOLLOW) on symlink -> ELOOP. Run inside a forked child with
        //    `-c exit 99` so if AT_SYMLINK_NOFOLLOW is ignored, the test fails fast instead of
        //    replacing the guest with an interactive shell.
        let sys_execveat = mirage::registry::generated::Sysnr::execveat.id() as libc::c_long;
        {
            let pid = unsafe { libc::fork() };
            if pid == 0 {
                let argv: [*const libc::c_char; 4] = [
                    c"sh_link".as_ptr(),
                    c"-c".as_ptr(),
                    c"exit 99".as_ptr(),
                    std::ptr::null(),
                ];
                let envp: [*const libc::c_char; 1] = [std::ptr::null()];
                let rc_nf = unsafe {
                    libc::syscall(
                        sys_execveat,
                        libc::AT_FDCWD,
                        c"/work_ep/sh_link".as_ptr(),
                        argv.as_ptr(),
                        envp.as_ptr(),
                        libc::AT_SYMLINK_NOFOLLOW,
                    )
                };
                if rc_nf == -1 && last_err() == libc::ELOOP {
                    unsafe { libc::_exit(0) };
                }
                unsafe { libc::_exit(last_err().clamp(1, 98)) };
            }
            let mut st = 0i32;
            unsafe { libc::waitpid(pid, &mut st, 0) };
            if !libc::WIFEXITED(st) || libc::WEXITSTATUS(st) != 0 {
                failures.push(format!(
                    "execveat(sh_link, AT_SYMLINK_NOFOLLOW): expected ELOOP (child exit 0), got st={st:#x} (exit={})",
                    libc::WEXITSTATUS(st)
                ));
            }
        }

        // 5. execveat(memfd, "", argv, envp, AT_EMPTY_PATH) with a #!/bin/sh script.
        let sys_memfd_create =
            mirage::registry::generated::Sysnr::memfd_create.id() as libc::c_long;
        let mfd = unsafe { libc::syscall(sys_memfd_create, c"ep_script".as_ptr(), 0u32) } as i32;
        if mfd < 0 {
            failures.push(format!("memfd_create failed: {}", last_err()));
        } else {
            let script = b"#!/bin/sh\nexit 17\n";
            unsafe {
                libc::write(mfd, script.as_ptr().cast(), script.len());
                libc::fchmod(mfd, 0o755);
            }
            let pid = unsafe { libc::fork() };
            if pid == 0 {
                let s_argv: [*const libc::c_char; 2] = [c"ep_script".as_ptr(), std::ptr::null()];
                let s_envp: [*const libc::c_char; 2] =
                    [c"PATH=/usr/bin:/bin".as_ptr(), std::ptr::null()];
                unsafe {
                    libc::syscall(
                        sys_execveat,
                        mfd,
                        c"".as_ptr(),
                        s_argv.as_ptr(),
                        s_envp.as_ptr(),
                        libc::AT_EMPTY_PATH,
                    );
                    libc::_exit(99);
                }
            }
            let mut st = 0i32;
            unsafe {
                libc::waitpid(pid, &mut st, 0);
                libc::close(mfd);
            }
            if !libc::WIFEXITED(st) || libc::WEXITSTATUS(st) != 17 {
                failures.push(format!(
                    "execveat(memfd, '', AT_EMPTY_PATH) expected exit 17, got st={st:#x}"
                ));
            }
        }

        if !failures.is_empty() {
            return Err(failures.join("\n"));
        }
        Ok(())
    });
    let _: () = probe(())?;
    Ok(())
}

/// `openat2` must enforce `open_how.resolve` flags (`RESOLVE_BENEATH`,
/// `RESOLVE_IN_ROOT`, `RESOLVE_NO_SYMLINKS`, `RESOLVE_NO_MAGICLINKS`,
/// `RESOLVE_NO_XDEV`, and invalid combinations) in VFS resolution and clear
/// path-resolution flags before calling the host kernel with a rewritten path.
#[apply(gauntlet_test)]
fn test_openat2_resolve_flags_semantics(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }

    let ovl_tmp = tempfile::tempdir()?;
    let ovl_lower = ovl_tmp.path().join("lo");
    let ovl_upper = ovl_tmp.path().join("up");
    fs::create_dir_all(ovl_lower.join("sub"))?;
    fs::create_dir_all(ovl_lower.join("nested"))?;
    fs::create_dir_all(&ovl_upper)?;
    fs::write(ovl_lower.join("sub/ok.txt"), "openat2_ok")?;
    std::os::unix::fs::symlink("sub/ok.txt", ovl_lower.join("link_rel"))?;
    std::os::unix::fs::symlink("/sub/ok.txt", ovl_lower.join("link_abs"))?;
    std::os::unix::fs::symlink("/outside_o2/secret.txt", ovl_lower.join("link_escape"))?;

    let nested_tmp = tempfile::tempdir()?;
    fs::write(nested_tmp.path().join("nested.txt"), "nested")?;

    let outside_tmp = tempfile::tempdir()?;
    fs::write(outside_tmp.path().join("secret.txt"), "secret")?;

    let mut mounts = gauntlet.mounts.clone();
    mounts.push(mirage::Mount::Overlay {
        mount_point: std::path::PathBuf::from("/work_o2"),
        layers: vec![
            mirage::tracer::vfs::OverlayLayer::Lower {
                path: ovl_lower.clone(),
            },
            mirage::tracer::vfs::OverlayLayer::Upper {
                path: ovl_upper.clone(),
            },
        ],
    });
    mounts.push(mirage::Mount::Bind {
        mount_point: std::path::PathBuf::from("/work_o2/nested"),
        host: nested_tmp.path().to_path_buf(),
        mode: Some(AccessMode::ReadOnly),
    });
    mounts.push(mirage::Mount::Bind {
        mount_point: std::path::PathBuf::from("/outside_o2"),
        host: outside_tmp.path().to_path_buf(),
        mode: Some(AccessMode::ReadOnly),
    });
    let gauntlet = gauntlet.with_mounts(mounts);

    let mirage = case_mirage(&gauntlet);
    let probe = register_guest_entrypoint!(&mirage, |_unused: ()| -> GuestResult<(), String> {
        #[repr(C)]
        struct OpenHow {
            flags: u64,
            mode: u64,
            resolve: u64,
        }
        const RESOLVE_NO_XDEV: u64 = 0x01;
        const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
        const RESOLVE_NO_SYMLINKS: u64 = 0x04;
        const RESOLVE_BENEATH: u64 = 0x08;
        const RESOLVE_IN_ROOT: u64 = 0x10;

        let sys_openat2 = mirage::registry::generated::Sysnr::openat2.id() as libc::c_long;
        let last_err = || io::Error::last_os_error().raw_os_error().unwrap_or(0);
        let do_openat2 = |dirfd: i32, path: &std::ffi::CStr, flags: u64, resolve: u64| -> i32 {
            let how = OpenHow {
                flags,
                mode: 0,
                resolve,
            };
            unsafe {
                libc::syscall(
                    sys_openat2,
                    dirfd,
                    path.as_ptr(),
                    &how as *const OpenHow,
                    std::mem::size_of::<OpenHow>(),
                ) as i32
            }
        };

        let work_fd =
            unsafe { libc::open(c"/work_o2".as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY) };
        if work_fd < 0 {
            return Err(format!("open(/work_o2) failed: {}", last_err()));
        }

        let mut failures = Vec::new();
        let expect_ok_content =
            |failures: &mut Vec<String>, label: &str, fd: i32, expected: &[u8]| {
                if fd < 0 {
                    failures.push(format!("{label}: expected ok, got err={}", last_err()));
                    return;
                }
                let mut buf = [0u8; 32];
                let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
                unsafe { libc::close(fd) };
                if n != expected.len() as isize || &buf[..expected.len()] != expected {
                    failures.push(format!("{label}: read mismatch n={n}"));
                }
            };
        let expect_err = |failures: &mut Vec<String>, label: &str, fd: i32, expected: i32| {
            let err = last_err();
            if fd >= 0 || err != expected {
                if fd >= 0 {
                    unsafe { libc::close(fd) };
                }
                failures.push(format!(
                    "{label}: expected (-1, {expected}), got ({fd}, {err})"
                ));
            }
        };

        // 1. RESOLVE_BENEATH
        expect_ok_content(
            &mut failures,
            "RESOLVE_BENEATH valid relative",
            do_openat2(
                work_fd,
                c"sub/ok.txt",
                libc::O_RDONLY as u64,
                RESOLVE_BENEATH,
            ),
            b"openat2_ok",
        );
        expect_err(
            &mut failures,
            "RESOLVE_BENEATH dotdot escape",
            do_openat2(
                work_fd,
                c"../outside_o2/secret.txt",
                libc::O_RDONLY as u64,
                RESOLVE_BENEATH,
            ),
            libc::EXDEV,
        );
        expect_err(
            &mut failures,
            "RESOLVE_BENEATH absolute path",
            do_openat2(
                work_fd,
                c"/work_o2/sub/ok.txt",
                libc::O_RDONLY as u64,
                RESOLVE_BENEATH,
            ),
            libc::EXDEV,
        );
        expect_err(
            &mut failures,
            "RESOLVE_BENEATH symlink escape",
            do_openat2(
                work_fd,
                c"link_escape",
                libc::O_RDONLY as u64,
                RESOLVE_BENEATH,
            ),
            libc::EXDEV,
        );

        // 2. RESOLVE_IN_ROOT
        expect_ok_content(
            &mut failures,
            "RESOLVE_IN_ROOT leading slash",
            do_openat2(
                work_fd,
                c"/sub/ok.txt",
                libc::O_RDONLY as u64,
                RESOLVE_IN_ROOT,
            ),
            b"openat2_ok",
        );
        expect_ok_content(
            &mut failures,
            "RESOLVE_IN_ROOT clamped dotdot",
            do_openat2(
                work_fd,
                c"/../../sub/ok.txt",
                libc::O_RDONLY as u64,
                RESOLVE_IN_ROOT,
            ),
            b"openat2_ok",
        );
        expect_ok_content(
            &mut failures,
            "RESOLVE_IN_ROOT absolute symlink",
            do_openat2(work_fd, c"link_abs", libc::O_RDONLY as u64, RESOLVE_IN_ROOT),
            b"openat2_ok",
        );

        // 3. RESOLVE_NO_SYMLINKS
        expect_err(
            &mut failures,
            "RESOLVE_NO_SYMLINKS symlink",
            do_openat2(
                work_fd,
                c"link_rel",
                libc::O_RDONLY as u64,
                RESOLVE_NO_SYMLINKS,
            ),
            libc::ELOOP,
        );
        expect_ok_content(
            &mut failures,
            "RESOLVE_NO_SYMLINKS regular",
            do_openat2(
                work_fd,
                c"sub/ok.txt",
                libc::O_RDONLY as u64,
                RESOLVE_NO_SYMLINKS,
            ),
            b"openat2_ok",
        );

        // 4. RESOLVE_NO_MAGICLINKS
        expect_err(
            &mut failures,
            "RESOLVE_NO_MAGICLINKS /proc/self/fd/0",
            do_openat2(
                libc::AT_FDCWD,
                c"/proc/self/fd/0",
                libc::O_RDONLY as u64,
                RESOLVE_NO_MAGICLINKS,
            ),
            libc::ELOOP,
        );

        // 5. RESOLVE_NO_XDEV
        expect_ok_content(
            &mut failures,
            "RESOLVE_NO_XDEV same mount",
            do_openat2(
                work_fd,
                c"sub/ok.txt",
                libc::O_RDONLY as u64,
                RESOLVE_NO_XDEV,
            ),
            b"openat2_ok",
        );
        expect_err(
            &mut failures,
            "RESOLVE_NO_XDEV cross mount",
            do_openat2(
                work_fd,
                c"nested/nested.txt",
                libc::O_RDONLY as u64,
                RESOLVE_NO_XDEV,
            ),
            libc::EXDEV,
        );

        // 6. Invalid flags -> EINVAL
        expect_err(
            &mut failures,
            "RESOLVE_BENEATH|RESOLVE_IN_ROOT",
            do_openat2(
                work_fd,
                c"sub/ok.txt",
                libc::O_RDONLY as u64,
                RESOLVE_BENEATH | RESOLVE_IN_ROOT,
            ),
            libc::EINVAL,
        );
        expect_err(
            &mut failures,
            "unknown resolve bit",
            do_openat2(work_fd, c"sub/ok.txt", libc::O_RDONLY as u64, 0x1000),
            libc::EINVAL,
        );

        unsafe { libc::close(work_fd) };
        if !failures.is_empty() {
            return Err(failures.join("\n"));
        }
        Ok(())
    });
    let _: () = probe(())?;
    Ok(())
}

/// Linux path resolution semantics: trailing slashes, left-to-right `..` after
/// symlink expansion, intermediate component existence/dir checks, empty path
/// `ENOENT`, and >255 total component traversals within `MAXSYMLINKS = 40`.
#[apply(gauntlet_test)]
fn test_path_trailing_slash_dotdot_empty_and_deep_symlinks(
    #[case] gauntlet: Gauntlet,
) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }

    let ovl_tmp = tempfile::tempdir()?;
    let ovl_lower = ovl_tmp.path().join("lo");
    let ovl_upper = ovl_tmp.path().join("up");
    fs::create_dir_all(ovl_lower.join("a/b"))?;
    fs::create_dir_all(ovl_lower.join("dir"))?;
    fs::create_dir_all(ovl_lower.join("empty_dir"))?;
    fs::create_dir_all(&ovl_upper)?;

    fs::write(ovl_lower.join("file.txt"), "root_file")?;
    fs::write(ovl_lower.join("target.txt"), "wrong_root_target")?;
    fs::write(ovl_lower.join("a/target.txt"), "right_a_target")?;
    std::os::unix::fs::symlink("a/b", ovl_lower.join("link_to_a_b"))?;
    std::os::unix::fs::symlink("dir", ovl_lower.join("sym_dir"))?;
    std::os::unix::fs::symlink("file.txt", ovl_lower.join("sym_file"))?;

    // Build a 30-level deep directory chain and 10 symlinks chaining through it
    // (10 * 30 = 300 component steps > old MAX_DEPTH 255, but only 10 symlinks <= 40).
    let mut deep_rel = std::path::PathBuf::from("d");
    for _ in 0..29 {
        deep_rel.push("d");
    }
    fs::create_dir_all(ovl_lower.join(&deep_rel))?;
    fs::write(ovl_lower.join(&deep_rel).join("leaf.txt"), "deep_ok")?;
    std::os::unix::fs::symlink(
        std::path::Path::new("/work_s7")
            .join(&deep_rel)
            .join("leaf.txt"),
        ovl_lower.join("hop0"),
    )?;
    for i in 1..10 {
        // Each hop traverses 30 `d` components to reach a symlink back to `/work_s7/hop{i-1}`.
        let hop_name = format!("hop{i}");
        std::os::unix::fs::symlink(
            format!("/work_s7/hop{}", i - 1),
            ovl_lower.join(&deep_rel).join(&hop_name),
        )?;
        std::os::unix::fs::symlink(
            std::path::Path::new("/work_s7")
                .join(&deep_rel)
                .join(&hop_name),
            ovl_lower.join(&hop_name),
        )?;
    }

    let mut mounts = gauntlet.mounts.clone();
    mounts.push(mirage::Mount::Overlay {
        mount_point: std::path::PathBuf::from("/work_s7"),
        layers: vec![
            mirage::tracer::vfs::OverlayLayer::Lower {
                path: ovl_lower.clone(),
            },
            mirage::tracer::vfs::OverlayLayer::Upper {
                path: ovl_upper.clone(),
            },
        ],
    });
    let gauntlet = gauntlet.with_mounts(mounts);

    let mirage = case_mirage(&gauntlet);
    let probe = register_guest_entrypoint!(&mirage, |_unused: ()| -> GuestResult<(), String> {
        let last_err = || io::Error::last_os_error().raw_os_error().unwrap_or(0);
        let mut failures = Vec::new();

        // 1. Trailing slashes on non-dir / dir / symlinks / open(O_CREAT) / unlink / rmdir / mkdir
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::stat(c"/work_s7/file.txt/".as_ptr(), &mut st) } != -1
            || last_err() != libc::ENOTDIR
        {
            failures.push(format!(
                "stat(file.txt/): expected ENOTDIR, got {}",
                last_err()
            ));
        }

        let fd = unsafe { libc::open(c"/work_s7/file.txt/".as_ptr(), libc::O_RDONLY) };
        if fd >= 0 || last_err() != libc::ENOTDIR {
            if fd >= 0 {
                unsafe { libc::close(fd) };
            }
            failures.push(format!(
                "open(file.txt/, O_RDONLY): expected ENOTDIR, got ({fd}, {})",
                last_err()
            ));
        }

        let fd = unsafe {
            libc::open(
                c"/work_s7/new_trailing/".as_ptr(),
                libc::O_CREAT | libc::O_WRONLY,
                0o644,
            )
        };
        if fd >= 0 || last_err() != libc::EISDIR {
            if fd >= 0 {
                unsafe { libc::close(fd) };
            }
            failures.push(format!(
                "open(new_trailing/, O_CREAT|O_WRONLY): expected EISDIR, got ({fd}, {})",
                last_err()
            ));
        }

        if unsafe { libc::lstat(c"/work_s7/sym_dir/".as_ptr(), &mut st) } != 0
            || (st.st_mode & libc::S_IFMT) != libc::S_IFDIR
        {
            failures.push(format!(
                "lstat(sym_dir/): expected dir ok, mode={:#o}, err={}",
                st.st_mode,
                last_err()
            ));
        }

        if unsafe { libc::lstat(c"/work_s7/sym_file/".as_ptr(), &mut st) } != -1
            || last_err() != libc::ENOTDIR
        {
            failures.push(format!(
                "lstat(sym_file/): expected ENOTDIR, got {}",
                last_err()
            ));
        }

        let mut rlbuf = [0u8; 64];
        let rl = unsafe {
            libc::readlink(
                c"/work_s7/sym_dir/".as_ptr(),
                rlbuf.as_mut_ptr().cast(),
                rlbuf.len(),
            )
        };
        if rl != -1 || last_err() != libc::EINVAL {
            failures.push(format!(
                "readlink(sym_dir/): expected (-1, EINVAL), got ({rl}, {})",
                last_err()
            ));
        }
        let rl2 = unsafe {
            libc::readlink(
                c"/work_s7/sym_file/".as_ptr(),
                rlbuf.as_mut_ptr().cast(),
                rlbuf.len(),
            )
        };
        if rl2 != -1 || last_err() != libc::ENOTDIR {
            failures.push(format!(
                "readlink(sym_file/): expected (-1, ENOTDIR), got ({rl2}, {})",
                last_err()
            ));
        }

        let fd = unsafe {
            libc::open(
                c"/work_s7/sym_dir/".as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW,
            )
        };
        if fd < 0 {
            failures.push(format!(
                "open(sym_dir/, O_RDONLY|O_NOFOLLOW): expected ok, got err={}",
                last_err()
            ));
        } else {
            unsafe { libc::close(fd) };
        }

        if unsafe { libc::unlink(c"/work_s7/file.txt/".as_ptr()) } != -1
            || last_err() != libc::ENOTDIR
        {
            failures.push(format!(
                "unlink(file.txt/): expected ENOTDIR, got {}",
                last_err()
            ));
        }
        if !std::path::Path::new("/work_s7/file.txt").exists() {
            failures.push("unlink(file.txt/) deleted file.txt!".into());
        }

        if unsafe { libc::rmdir(c"/work_s7/empty_dir/.".as_ptr()) } != -1
            || last_err() != libc::EINVAL
        {
            failures.push(format!(
                "rmdir(empty_dir/.): expected EINVAL, got {}",
                last_err()
            ));
        }
        if !std::path::Path::new("/work_s7/empty_dir").exists() {
            failures.push("rmdir(empty_dir/.) deleted empty_dir!".into());
        }

        if unsafe { libc::mkdir(c"/work_s7/new_dir/".as_ptr(), 0o755) } != 0 {
            failures.push(format!("mkdir(new_dir/) failed: {}", last_err()));
        }

        // 2. Left-to-right `..` after symlink expansion + intermediate checks
        match fs::read_to_string("/work_s7/link_to_a_b/../target.txt") {
            Ok(s) if s == "right_a_target" => {}
            other => failures.push(format!(
                "link_to_a_b/../target.txt: expected right_a_target, got {other:?}"
            )),
        }
        let fd =
            unsafe { libc::open(c"/work_s7/nonexistent/../file.txt".as_ptr(), libc::O_RDONLY) };
        if fd >= 0 || last_err() != libc::ENOENT {
            if fd >= 0 {
                unsafe { libc::close(fd) };
            }
            failures.push(format!(
                "open(nonexistent/../file.txt): expected ENOENT, got ({fd}, {})",
                last_err()
            ));
        }
        let fd = unsafe { libc::open(c"/work_s7/file.txt/../file.txt".as_ptr(), libc::O_RDONLY) };
        if fd >= 0 || last_err() != libc::ENOTDIR {
            if fd >= 0 {
                unsafe { libc::close(fd) };
            }
            failures.push(format!(
                "open(file.txt/../file.txt): expected ENOTDIR, got ({fd}, {})",
                last_err()
            ));
        }
        if unsafe { libc::stat(c"/work_s7/file.txt/.".as_ptr(), &mut st) } != -1
            || last_err() != libc::ENOTDIR
        {
            failures.push(format!(
                "stat(file.txt/.): expected ENOTDIR, got {}",
                last_err()
            ));
        }

        // 3. Empty paths without AT_EMPTY_PATH -> ENOENT
        if unsafe { libc::rename(c"".as_ptr(), c"/work_s7/r_dst".as_ptr()) } != -1
            || last_err() != libc::ENOENT
        {
            failures.push(format!(
                "rename('', dst): expected ENOENT, got {}",
                last_err()
            ));
        }
        if unsafe { libc::rename(c"/work_s7/file.txt".as_ptr(), c"".as_ptr()) } != -1
            || last_err() != libc::ENOENT
        {
            failures.push(format!(
                "rename(src, ''): expected ENOENT, got {}",
                last_err()
            ));
        }
        if unsafe { libc::link(c"".as_ptr(), c"/work_s7/l_dst".as_ptr()) } != -1
            || last_err() != libc::ENOENT
        {
            failures.push(format!(
                "link('', dst): expected ENOENT, got {}",
                last_err()
            ));
        }
        if unsafe { libc::link(c"/work_s7/file.txt".as_ptr(), c"".as_ptr()) } != -1
            || last_err() != libc::ENOENT
        {
            failures.push(format!(
                "link(src, ''): expected ENOENT, got {}",
                last_err()
            ));
        }
        if unsafe { libc::chdir(c"".as_ptr()) } != -1 || last_err() != libc::ENOENT {
            failures.push(format!("chdir(''): expected ENOENT, got {}", last_err()));
        }
        let sys_execveat = mirage::registry::generated::Sysnr::execveat.id() as libc::c_long;
        let argv: [*const libc::c_char; 2] = [c"empty".as_ptr(), std::ptr::null()];
        let envp: [*const libc::c_char; 1] = [std::ptr::null()];
        let erc = unsafe {
            libc::syscall(
                sys_execveat,
                libc::AT_FDCWD,
                c"".as_ptr(),
                argv.as_ptr(),
                envp.as_ptr(),
                0i32,
            )
        };
        if erc != -1 || last_err() != libc::ENOENT {
            failures.push(format!(
                "execveat(AT_FDCWD, '', 0): expected (-1, ENOENT), got ({erc}, {})",
                last_err()
            ));
        }

        // 4. Deep symlink chain (> 255 total steps, <= 40 symlinks) must succeed.
        match fs::read_to_string("/work_s7/hop9") {
            Ok(s) if s == "deep_ok" => {}
            other => failures.push(format!("deep hop9: expected deep_ok, got {other:?}")),
        }

        if !failures.is_empty() {
            return Err(failures.join("\n"));
        }
        Ok(())
    });
    let _: () = probe(())?;
    Ok(())
}

/// `chdir` into symlink stores canonical guest CWD, `mkdir` on virtual ancestor
/// never clobbers CWD, `getcwd` runs at entry (exact guest buffer fit, no host
/// byte leak on `ERANGE`, `ENOENT` on whiteouted CWD), and `/proc` magic links
/// handle `thread-self`, `tgid`, `task/<tid>`, `.` segments, and synthetic FDs.
#[apply(gauntlet_test)]
fn test_chdir_getcwd_symlink_and_procfs_magic_links(#[case] gauntlet: Gauntlet) -> Result<()> {
    if !gauntlet.is_library() {
        return Ok(());
    }

    let ovl_tmp = tempfile::tempdir()?;
    let ovl_lower = ovl_tmp.path().join("lo");
    let ovl_upper = ovl_tmp.path().join("up");
    fs::create_dir_all(ovl_lower.join("real"))?;
    fs::create_dir_all(ovl_lower.join("doomed_dir"))?;
    fs::create_dir_all(&ovl_upper)?;
    fs::write(ovl_lower.join("sibling.txt"), "found_sibling")?;
    std::os::unix::fs::symlink("real", ovl_lower.join("link_to_real"))?;

    // Very long host directory path (> 80 bytes) mounted at short guest path `/s7`.
    let long_tmp = tempfile::tempdir()?;
    let long_host = long_tmp
        .path()
        .join("very_long_host_directory_segment_one")
        .join("very_long_host_directory_segment_two");
    fs::create_dir_all(&long_host)?;

    let mut mounts = gauntlet.mounts.clone();
    mounts.push(mirage::Mount::Overlay {
        mount_point: std::path::PathBuf::from("/work_s7b"),
        layers: vec![
            mirage::tracer::vfs::OverlayLayer::Lower {
                path: ovl_lower.clone(),
            },
            mirage::tracer::vfs::OverlayLayer::Upper {
                path: ovl_upper.clone(),
            },
        ],
    });
    mounts.push(mirage::Mount::Bind {
        mount_point: std::path::PathBuf::from("/s7"),
        host: long_host.clone(),
        mode: Some(AccessMode::ReadWrite),
    });
    mounts.push(mirage::Mount::Bind {
        mount_point: std::path::PathBuf::from("/virt_s7b/child"),
        host: long_host.clone(),
        mode: Some(AccessMode::ReadOnly),
    });
    let gauntlet = gauntlet.with_mounts(mounts);

    let mirage = case_mirage(&gauntlet);
    let probe = register_guest_entrypoint!(&mirage, |_unused: ()| -> GuestResult<(), String> {
        let last_err = || io::Error::last_os_error().raw_os_error().unwrap_or(0);
        let mut failures = Vec::new();

        // 1. chdir into symlink -> getcwd returns canonical target, `..` resolves from target.
        if unsafe { libc::chdir(c"/work_s7b/link_to_real".as_ptr()) } != 0 {
            return Err(format!("chdir(link_to_real) failed: {}", last_err()));
        }
        let cwd = std::env::current_dir().map_err(|e| format!("getcwd failed: {e}"))?;
        if cwd != std::path::Path::new("/work_s7b/real") {
            failures.push(format!(
                "getcwd after chdir(link_to_real): expected /work_s7b/real, got {}",
                cwd.display()
            ));
        }
        match fs::read_to_string("../sibling.txt") {
            Ok(s) if s == "found_sibling" => {}
            other => failures.push(format!(
                "../sibling.txt from symlink cwd: expected found_sibling, got {other:?}"
            )),
        }

        // 2. open dirfd via symlink -> readlink(/proc/self/fd/N) returns canonical guest path.
        let dir_fd = unsafe {
            libc::open(
                c"/work_s7b/link_to_real".as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY,
            )
        };
        if dir_fd < 0 {
            failures.push(format!("open(link_to_real) failed: {}", last_err()));
        } else {
            match fs::read_link(format!("/proc/self/fd/{dir_fd}")) {
                Ok(p) if p == std::path::Path::new("/work_s7b/real") => {}
                other => failures.push(format!(
                    "readlink(/proc/self/fd/{dir_fd}): expected /work_s7b/real, got {other:?}"
                )),
            }
            // Normalized `.` segment in /proc/self/./fd/<N> must still translate.
            match fs::read_link(format!("/proc/self/./fd/{dir_fd}")) {
                Ok(p) if p == std::path::Path::new("/work_s7b/real") => {}
                other => failures.push(format!(
                    "readlink(/proc/self/./fd/{dir_fd}): expected /work_s7b/real, got {other:?}"
                )),
            }
            // Worker thread: /proc/thread-self/..., /proc/<tgid>/..., /proc/<tgid>/task/<tid>/...
            let tgid = unsafe { libc::getpid() };
            let worker_errs: Vec<String> = std::thread::spawn(move || {
                let mut errs = Vec::new();
                let tid = unsafe { libc::syscall(libc::SYS_gettid) } as i32;
                for p in [
                    "/proc/thread-self/cwd".to_string(),
                    format!("/proc/{tgid}/cwd"),
                    format!("/proc/{tgid}/task/{tid}/cwd"),
                ] {
                    match fs::read_link(&p) {
                        Ok(got) if got == std::path::Path::new("/work_s7b/real") => {}
                        other => errs.push(format!(
                            "worker readlink({p}): expected /work_s7b/real, got {other:?}"
                        )),
                    }
                }
                for p in [
                    format!("/proc/thread-self/fd/{dir_fd}"),
                    format!("/proc/{tgid}/fd/{dir_fd}"),
                    format!("/proc/{tgid}/task/{tid}/fd/{dir_fd}"),
                ] {
                    match fs::read_link(&p) {
                        Ok(got) if got == std::path::Path::new("/work_s7b/real") => {}
                        other => errs.push(format!(
                            "worker readlink({p}): expected /work_s7b/real, got {other:?}"
                        )),
                    }
                }
                errs
            })
            .join()
            .unwrap();
            failures.extend(worker_errs);
            unsafe { libc::close(dir_fd) };
        }

        // 3. Synthetic FD readlink via /proc/self/fd/<synth> and readlink on virtual ancestor ->
        //    EINVAL (run BEFORE `mkdir("/virt_s7b")` materializes the dir on writable `/`
        //    overlays).
        let synth_fd =
            unsafe { libc::open(c"/virt_s7b".as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY) };
        if synth_fd < 0 {
            failures.push(format!("open(/virt_s7b) failed: {}", last_err()));
        } else {
            for p in [
                format!("/proc/self/fd/{synth_fd}"),
                format!("/proc/self/./fd/{synth_fd}"),
            ] {
                match fs::read_link(&p) {
                    Ok(got) if got == std::path::Path::new("/virt_s7b") => {}
                    other => {
                        failures.push(format!("readlink({p}): expected /virt_s7b, got {other:?}"))
                    }
                }
            }
            let mut rlbuf = [0u8; 64];
            let rl_anc = unsafe {
                libc::readlink(
                    c"/virt_s7b".as_ptr(),
                    rlbuf.as_mut_ptr().cast(),
                    rlbuf.len(),
                )
            };
            if rl_anc != -1 || last_err() != libc::EINVAL {
                failures.push(format!(
                    "readlink(/virt_s7b): expected (-1, EINVAL), got ({rl_anc}, {})",
                    last_err()
                ));
            }
            let rl_empty = unsafe {
                libc::readlinkat(
                    synth_fd,
                    c"".as_ptr(),
                    rlbuf.as_mut_ptr().cast(),
                    rlbuf.len(),
                )
            };
            if rl_empty != -1 || last_err() != libc::EINVAL {
                failures.push(format!(
                    "readlinkat(synth_fd, ''): expected (-1, EINVAL), got ({rl_empty}, {})",
                    last_err()
                ));
            }
            unsafe { libc::close(synth_fd) };
        }

        // 4. mkdir on a virtual ancestor must NOT clobber CWD.
        let _ = unsafe { libc::mkdir(c"/virt_s7b".as_ptr(), 0o755) };
        let cwd_after_mkdir = std::env::current_dir().map_err(|e| format!("getcwd: {e}"))?;
        if cwd_after_mkdir != std::path::Path::new("/work_s7b/real") {
            failures.push(format!(
                "mkdir(/virt_s7b) clobbered CWD to {}",
                cwd_after_mkdir.display()
            ));
        }

        // 5. getcwd at entry: exact-fit guest buffer works even when host_cwd is much longer, and
        //    ERANGE never leaks host bytes into guest buffer.
        if unsafe { libc::chdir(c"/s7".as_ptr()) } != 0 {
            return Err(format!("chdir(/s7) failed: {}", last_err()));
        }
        let sys_getcwd = mirage::registry::generated::Sysnr::getcwd.id() as libc::c_long;
        let mut exact_buf = [0u8; 4]; // "/s7\0"
        let rc = unsafe { libc::syscall(sys_getcwd, exact_buf.as_mut_ptr(), exact_buf.len()) };
        if rc != 4 || &exact_buf != b"/s7\0" {
            failures.push(format!(
                "getcwd(buf, 4) in /s7: expected (4, '/s7\\0'), got ({rc}, {:?}, err={})",
                exact_buf,
                last_err()
            ));
        }
        let mut small_buf = [0xAAu8; 3];
        let rc_small =
            unsafe { libc::syscall(sys_getcwd, small_buf.as_mut_ptr(), small_buf.len()) };
        if rc_small != -1 || last_err() != libc::ERANGE || small_buf != [0xAA; 3] {
            failures.push(format!(
                "getcwd(buf, 3) in /s7: expected (-1, ERANGE, untouched), got ({rc_small}, {}, {:?})",
                last_err(),
                small_buf
            ));
        }

        // 6. getcwd returns ENOENT if lower CWD is whiteouted.
        if unsafe { libc::chdir(c"/work_s7b/doomed_dir".as_ptr()) } != 0 {
            return Err(format!("chdir(doomed_dir) failed: {}", last_err()));
        }
        if unsafe { libc::rmdir(c"/work_s7b/doomed_dir".as_ptr()) } != 0 {
            failures.push(format!("rmdir(doomed_dir) failed: {}", last_err()));
        } else {
            let mut buf = [0u8; 64];
            let rc_gone = unsafe { libc::syscall(sys_getcwd, buf.as_mut_ptr(), buf.len()) };
            if rc_gone != -1 || last_err() != libc::ENOENT {
                failures.push(format!(
                    "getcwd after whiteouted CWD: expected (-1, ENOENT), got ({rc_gone}, {})",
                    last_err()
                ));
            }
        }

        // 7. chdir("/") succeeds cleanly.
        if unsafe { libc::chdir(c"/".as_ptr()) } != 0 {
            failures.push(format!("chdir('/') failed: {}", last_err()));
        } else if std::env::current_dir().ok().as_deref() != Some(std::path::Path::new("/")) {
            failures.push("getcwd after chdir('/') did not return '/'".into());
        }

        if !failures.is_empty() {
            return Err(failures.join("\n"));
        }
        Ok(())
    });
    let _: () = probe(())?;
    Ok(())
}
