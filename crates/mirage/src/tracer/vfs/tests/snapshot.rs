//! Ruthless unit tests for **snapshotting**: promoting an overlay's upper to
//! a read-only lower ("taking a snapshot") and installing a fresh blank upper
//! above it. The frozen layer carries whiteouts `.wh.<name>`, opaque markers
//! `.wh..wh..opq`, and copy-up files — the VFS must treat them as active at
//! any depth. The layer type is just `OverlayLayer::Lower`, so a snapshot is
//! configuration; these tests pin down every semantic that configuration must
//! preserve.

use std::{
    fs::{self},
    io,
    path::{Path, PathBuf},
};

use tempfile::TempDir;

use super::super::*;

/// Build the frozen stack `[lower0, recycled, upper]` at `/work`.
fn recycled_stack(l0: &TempDir, recycled: &TempDir, up: &TempDir) -> VFS {
    let mut vfs = VFS::default();
    vfs.mount_stack.push_last(Mount::Overlay {
        mount_point: PathBuf::from("/work"),
        layers: vec![
            OverlayLayer::Lower {
                path: l0.path().to_path_buf(),
            },
            // The frozen layer: an old upper used as a plain Lower.
            OverlayLayer::Lower {
                path: recycled.path().to_path_buf(),
            },
            OverlayLayer::Upper {
                path: up.path().to_path_buf(),
                work: None,
            },
        ],
    });
    vfs
}

fn names(vfs: &VFS, guest_dir: &str) -> io::Result<std::collections::HashSet<String>> {
    Ok(vfs
        .readdir(Path::new(guest_dir), Path::new("/"))?
        .into_iter()
        .map(|e| e.name.to_string_lossy().into_owned())
        .collect())
}

fn resolve_read(vfs: &VFS, guest: &str) -> io::Result<PathBuf> {
    vfs.resolve(Path::new(guest), Intent::Read, Links::Stop, Path::new("/"))?
        .try_into_host_path()
}

/// A whiteout in the frozen (snapshotted) layer suppresses the *original* lower
/// below it.
#[test]
fn test_recycle_whiteout_suppresses_lower() -> io::Result<()> {
    let l0 = TempDir::new()?;
    let recycled = TempDir::new()?;
    let up = TempDir::new()?;
    fs::write(l0.path().join("gone.txt"), "l0-gone")?;
    // The old upper deleted gone.txt — the whiteout is in the frozen (snapshotted)
    // layer.
    fs::write(recycled.path().join(".wh.gone.txt"), "")?;
    let vfs = recycled_stack(&l0, &recycled, &up);

    assert!(
        resolve_read(&vfs, "/work/gone.txt").is_err(),
        "whiteout must hide the lower file"
    );
    let names = names(&vfs, "/work")?;
    assert!(
        !names.contains("gone.txt"),
        "readdir must hide the whiteouted name: {names:?}"
    );
    Ok(())
}

/// A copy-up file in the frozen (snapshotted) layer (the old session's modified
/// version) wins over the original lower.
#[test]
fn test_recycle_copyup_file_wins_over_lower() -> io::Result<()> {
    let l0 = TempDir::new()?;
    let recycled = TempDir::new()?;
    let up = TempDir::new()?;
    fs::write(l0.path().join("base.txt"), "l0-base")?;
    fs::write(recycled.path().join("base.txt"), "a-base")?;
    let vfs = recycled_stack(&l0, &recycled, &up);

    assert_eq!(
        resolve_read(&vfs, "/work/base.txt")?,
        recycled.path().join("base.txt"),
        "the frozen copy-up must be the visible version"
    );
    Ok(())
}

/// The merged readdir across all three layers + a recycled whiteout.
#[test]
fn test_recycle_readdir_merged() -> io::Result<()> {
    let l0 = TempDir::new()?;
    let recycled = TempDir::new()?;
    let up = TempDir::new()?;
    fs::write(l0.path().join("l0-only.txt"), "1")?;
    fs::write(l0.path().join("gone.txt"), "1")?;
    fs::write(recycled.path().join(".wh.gone.txt"), "")?;
    fs::write(recycled.path().join("frozen-only.txt"), "2")?;
    fs::write(up.path().join("upper-only.txt"), "3")?;
    let vfs = recycled_stack(&l0, &recycled, &up);

    let names = names(&vfs, "/work")?;
    assert!(
        names.contains("l0-only.txt"),
        "lower file missing: {names:?}"
    );
    assert!(
        names.contains("frozen-only.txt"),
        "frozen file missing: {names:?}"
    );
    assert!(
        names.contains("upper-only.txt"),
        "upper file missing: {names:?}"
    );
    assert!(
        !names.contains("gone.txt"),
        "whiteouted name leaked: {names:?}"
    );
    Ok(())
}

/// A write in the new upper copies up from the *recycled* layer.
#[test]
fn test_recycle_new_upper_write_copyup_from_recycled() -> io::Result<()> {
    let l0 = TempDir::new()?;
    let recycled = TempDir::new()?;
    let up = TempDir::new()?;
    fs::write(l0.path().join("base.txt"), "l0-base")?;
    fs::write(recycled.path().join("base.txt"), "a-base")?;
    let vfs = recycled_stack(&l0, &recycled, &up);

    let res = vfs.resolve(
        Path::new("/work/base.txt"),
        Intent::Write,
        Links::Stop,
        Path::new("/"),
    )?;
    vfs.commit(&res.mutations)?;
    assert_eq!(
        res.host_path().unwrap(),
        up.path().join("base.txt"),
        "a write must copy up from the frozen (snapshotted) layer into the new upper"
    );
    // The copy-up must COPY: the frozen (snapshotted) layer is read-only and
    // keeps its file — never moved or mutated in place.
    assert!(
        recycled.path().join("base.txt").exists(),
        "the frozen (snapshotted) layer is read-only — the copy-up must not move the source"
    );
    assert_eq!(
        fs::read_to_string(recycled.path().join("base.txt"))?,
        "a-base",
        "the frozen source content must be untouched"
    );
    assert!(
        up.path().join("base.txt").exists(),
        "the copy-up must land in the new upper"
    );
    Ok(())
}

/// An opaque dir in the frozen (snapshotted) layer hides the original lower's
/// contents.
#[test]
fn test_recycle_opaque_dir_hides_lower_content() -> io::Result<()> {
    let l0 = TempDir::new()?;
    let recycled = TempDir::new()?;
    let up = TempDir::new()?;
    fs::create_dir_all(l0.path().join("dir"))?;
    fs::write(l0.path().join("dir/hidden.txt"), "l0-hidden")?;
    fs::create_dir_all(recycled.path().join("dir"))?;
    fs::write(recycled.path().join("dir/.wh..wh..opq"), "")?;
    fs::write(recycled.path().join("dir/visible.txt"), "a-visible")?;
    let vfs = recycled_stack(&l0, &recycled, &up);

    let names = names(&vfs, "/work/dir")?;
    assert!(
        names.contains("visible.txt"),
        "frozen content missing: {names:?}"
    );
    assert!(
        !names.contains("hidden.txt"),
        "opaque marker must hide lower content: {names:?}"
    );
    // The resolve routes the hidden path to a non-existent host path (the
    // handler ENOENTs on open) — it must NOT surface the lower file.
    let hidden = resolve_read(&vfs, "/work/dir/hidden.txt")?;
    assert!(!hidden.exists(), "opaque must hide lower reads: {hidden:?}");
    Ok(())
}

/// Opaque semantics hold at depth (a nested dir inside the frozen (snapshotted)
/// layer).
#[test]
fn test_recycle_opaque_at_depth() -> io::Result<()> {
    let l0 = TempDir::new()?;
    let recycled = TempDir::new()?;
    let up = TempDir::new()?;
    fs::create_dir_all(l0.path().join("d1/d2"))?;
    fs::write(l0.path().join("d1/d2/hidden.txt"), "l0-hidden")?;
    fs::create_dir_all(recycled.path().join("d1/d2"))?;
    fs::write(recycled.path().join("d1/d2/.wh..wh..opq"), "")?;
    let vfs = recycled_stack(&l0, &recycled, &up);

    let names = names(&vfs, "/work/d1/d2")?;
    assert!(
        !names.contains("hidden.txt"),
        "opaque at depth must hide lower content: {names:?}"
    );
    let hidden = resolve_read(&vfs, "/work/d1/d2/hidden.txt")?;
    assert!(
        !hidden.exists(),
        "opaque at depth must hide lower reads: {hidden:?}"
    );
    Ok(())
}

/// Creating a file in the new upper resurrects a name whiteouted in the
/// frozen layer (the new upper's real file masks the frozen `.wh.*`).
#[test]
fn test_recycle_resurrection_in_new_upper() -> io::Result<()> {
    let l0 = TempDir::new()?;
    let recycled = TempDir::new()?;
    let up = TempDir::new()?;
    fs::write(l0.path().join("gone.txt"), "l0-gone")?;
    fs::write(recycled.path().join(".wh.gone.txt"), "")?;
    let vfs = recycled_stack(&l0, &recycled, &up);

    // A creating open (`Intent::Create`) must route to the NEW upper (masking
    // the frozen whiteout), not to the layers below.
    let res = vfs.resolve(
        Path::new("/work/gone.txt"),
        Intent::Create,
        Links::Stop,
        Path::new("/"),
    )?;
    assert_eq!(res.host_path().unwrap(), up.path().join("gone.txt"));

    // The handler's open(O_CREAT) creates the file at that host path; the
    // frozen `.wh.gone.txt` marker stays (read-only) but is masked.
    fs::write(up.path().join("gone.txt"), "resurrected")?;
    assert_eq!(
        resolve_read(&vfs, "/work/gone.txt")?,
        up.path().join("gone.txt")
    );
    let names = names(&vfs, "/work")?;
    assert!(
        names.contains("gone.txt"),
        "resurrected name missing: {names:?}"
    );
    Ok(())
}

/// A delete in the new upper whiteouts a name present in BOTH the original
/// lower and the frozen (snapshotted) layer — both must be hidden.
#[test]
fn test_recycle_new_whiteout_suppresses_both_layers() -> io::Result<()> {
    let l0 = TempDir::new()?;
    let recycled = TempDir::new()?;
    let up = TempDir::new()?;
    fs::write(l0.path().join("foo.txt"), "l0-foo")?;
    fs::write(recycled.path().join("foo.txt"), "a-foo")?;
    let vfs = recycled_stack(&l0, &recycled, &up);

    let res = vfs.resolve(
        Path::new("/work/foo.txt"),
        Intent::DeleteFile,
        Links::Stop,
        Path::new("/"),
    )?;
    vfs.commit(&res.mutations)?;
    assert!(up.path().join(".wh.foo.txt").exists());

    let names = names(&vfs, "/work")?;
    assert!(
        !names.contains("foo.txt"),
        "new-upper whiteout must hide both layers: {names:?}"
    );
    assert!(resolve_read(&vfs, "/work/foo.txt").is_err());
    Ok(())
}

/// Deleting a file that exists ONLY in the frozen (snapshotted) layer.
#[test]
fn test_recycle_delete_recycled_only_file() -> io::Result<()> {
    let l0 = TempDir::new()?;
    let recycled = TempDir::new()?;
    let up = TempDir::new()?;
    fs::write(recycled.path().join("only.txt"), "a-only")?;
    let vfs = recycled_stack(&l0, &recycled, &up);

    assert_eq!(
        resolve_read(&vfs, "/work/only.txt")?,
        recycled.path().join("only.txt")
    );

    let res = vfs.resolve(
        Path::new("/work/only.txt"),
        Intent::DeleteFile,
        Links::Stop,
        Path::new("/"),
    )?;
    vfs.commit(&res.mutations)?;
    assert!(up.path().join(".wh.only.txt").exists());
    let names = names(&vfs, "/work")?;
    assert!(
        !names.contains("only.txt"),
        "frozen-only file leaked after delete: {names:?}"
    );
    Ok(())
}

/// rmdir of a directory that exists only in the frozen (snapshotted) layer.
#[test]
fn test_recycle_rmdir_recycled_dir() -> io::Result<()> {
    let l0 = TempDir::new()?;
    let recycled = TempDir::new()?;
    let up = TempDir::new()?;
    fs::create_dir_all(recycled.path().join("adir"))?;
    fs::write(recycled.path().join("adir/file.txt"), "x")?;
    let vfs = recycled_stack(&l0, &recycled, &up);

    // Non-empty frozen dir must fail ENOTEMPTY; once emptied, rmdir succeeds.
    let err = vfs
        .rmdir_virtual(Path::new("/"), Path::new("/work/adir"))
        .expect_err("non-empty frozen dir must return ENOTEMPTY");
    assert_eq!(err.raw_os_error(), Some(libc::ENOTEMPTY));

    let rm_child = vfs.resolve(
        Path::new("/work/adir/file.txt"),
        Intent::DeleteFile,
        Links::Stop,
        Path::new("/"),
    )?;
    vfs.commit(&rm_child.mutations)?;
    vfs.rmdir_virtual(Path::new("/"), Path::new("/work/adir"))?;
    let names = names(&vfs, "/work")?;
    assert!(
        !names.contains("adir"),
        "rmdir of a frozen dir leaked: {names:?}"
    );
    assert!(resolve_read(&vfs, "/work/adir/file.txt").is_err());
    Ok(())
}

/// Multi-generation stacking: [L0, gen1, gen2, upper] — a gen2 whiteout
/// suppresses a gen1 file, gen1 content survives, gen2 content wins.
#[test]
fn test_recycle_multi_generation_stack() -> io::Result<()> {
    let l0 = TempDir::new()?;
    let gen1 = TempDir::new()?;
    let gen2 = TempDir::new()?;
    let up = TempDir::new()?;

    fs::write(l0.path().join("base.txt"), "l0")?;
    fs::write(l0.path().join("killed-in-gen2.txt"), "l0")?;
    // gen1: modified base (copy-up), created gen1-only, killed killed-in-gen2.
    fs::write(gen1.path().join("base.txt"), "gen1")?;
    fs::write(gen1.path().join("gen1-only.txt"), "gen1")?;
    fs::write(gen1.path().join(".wh.killed-in-gen2.txt"), "")?;
    // gen2: created gen2-only.
    fs::write(gen2.path().join("gen2-only.txt"), "gen2")?;

    let mut vfs = VFS::default();
    vfs.mount_stack.push_last(Mount::Overlay {
        mount_point: PathBuf::from("/work"),
        layers: vec![
            OverlayLayer::Lower {
                path: l0.path().to_path_buf(),
            },
            OverlayLayer::Lower {
                path: gen1.path().to_path_buf(),
            },
            OverlayLayer::Lower {
                path: gen2.path().to_path_buf(),
            },
            OverlayLayer::Upper {
                path: up.path().to_path_buf(),
                work: None,
            },
        ],
    });

    // gen1's copy-up wins over l0.
    assert_eq!(
        resolve_read(&vfs, "/work/base.txt")?,
        gen1.path().join("base.txt")
    );
    // gen1-only survives into gen2's view.
    assert_eq!(
        resolve_read(&vfs, "/work/gen1-only.txt")?,
        gen1.path().join("gen1-only.txt")
    );
    // gen2's own content.
    assert_eq!(
        resolve_read(&vfs, "/work/gen2-only.txt")?,
        gen2.path().join("gen2-only.txt")
    );
    // gen1's whiteout hides l0's killed-in-gen2.
    assert!(resolve_read(&vfs, "/work/killed-in-gen2.txt").is_err());

    // A fresh write copies up from the topmost frozen layer (gen2, or gen1
    // where gen2 lacks the file).
    let res = vfs.resolve(
        Path::new("/work/base.txt"),
        Intent::Write,
        Links::Stop,
        Path::new("/"),
    )?;
    vfs.commit(&res.mutations)?;
    assert_eq!(res.host_path().unwrap(), up.path().join("base.txt"));
    Ok(())
}

/// A directory present in both the original lower and the frozen (snapshotted)
/// layer merges its contents (no opaque marker) — no ghosting, no loss.
#[test]
fn test_recycle_dir_merges_across_layers() -> io::Result<()> {
    let l0 = TempDir::new()?;
    let recycled = TempDir::new()?;
    let up = TempDir::new()?;
    fs::create_dir_all(l0.path().join("dir"))?;
    fs::write(l0.path().join("dir/l0.txt"), "l0")?;
    fs::create_dir_all(recycled.path().join("dir"))?;
    fs::write(recycled.path().join("dir/recycled.txt"), "recycled")?;
    let vfs = recycled_stack(&l0, &recycled, &up);

    let names = names(&vfs, "/work/dir")?;
    assert!(
        names.contains("l0.txt"),
        "lower dir content missing: {names:?}"
    );
    assert!(
        names.contains("recycled.txt"),
        "frozen dir content missing: {names:?}"
    );
    Ok(())
}
