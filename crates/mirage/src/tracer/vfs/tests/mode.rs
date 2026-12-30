//! Access-mode control: `freeze` / `thaw` / `mode` on filesystems and on
//! individual overlay layers.
//!
//! The contract: a layer's kind *is* its access mode (`Lower` = frozen,
//! `Upper` = live). `freeze()` reclassifies Upper→Lower, `thaw()` Lower→Upper,
//! `mode(m)` sets the kind — nothing else changes, so the kind-driven resolve
//! (segment rule: each upper captures the contiguous run of lowers beneath it
//! until the next upper, 0+) composes with any layer combination.
//!
//! The fs-level methods apply to every layer; `mode` reports the
//! aggregate (ReadWrite iff any layer is writable).

use std::{
    fs, io,
    path::{Path, PathBuf},
};

use tempfile::TempDir;

use crate::tracer::vfs::{
    HostBacking, Intent, Links, VFS,
    filesystem::{Filesystem, OverlayFilesystem},
    mount::{AccessMode, Mount, OverlayLayer},
};

fn push_overlay(vfs: &mut VFS, layers: Vec<OverlayLayer>) {
    vfs.mount_stack.push_last(Mount::Overlay {
        mount_point: PathBuf::from("/work"),
        layers,
    });
}

fn overlay_fs(vfs: &mut VFS) -> &mut OverlayFilesystem {
    vfs.find_mount_mut(Path::new("/work"))
        .expect("overlay mount")
        .as_any_mut()
        .downcast_mut::<OverlayFilesystem>()
        .expect("overlay filesystem")
}

fn write_resolves(vfs: &VFS, guest: &str) -> bool {
    vfs.resolve(
        Path::new(guest),
        Intent::Write,
        Links::Follow,
        Path::new("/"),
    )
    .is_ok()
}

fn write_err_kind(vfs: &VFS, guest: &str) -> io::ErrorKind {
    vfs.resolve(
        Path::new(guest),
        Intent::Write,
        Links::Follow,
        Path::new("/"),
    )
    .expect_err("expected write to fail")
    .kind()
}

// ── Bind / Identity ────────────────────────────────────────────────────────

#[test]
fn test_bind_freeze_thaw() -> io::Result<()> {
    let mut vfs = VFS::default();
    let backing = TempDir::new()?;
    fs::write(backing.path().join("data.txt"), "x")?;
    vfs.mount_stack.push_last(Mount::Bind {
        mount_point: PathBuf::from("/work"),
        host: backing.path().to_path_buf(),
        mode: None, // defaults to ReadWrite
    });

    // RW by default.
    assert!(write_resolves(&vfs, "/work/data.txt"));
    assert!(write_resolves(&vfs, "/work/new.txt"));
    assert!(
        !vfs.is_read_only(Path::new("/work"), Path::new("/"))
            .unwrap()
    );

    // Freeze: every write intent EROFS, reads unchanged.
    vfs.freeze_mount(Path::new("/work")).unwrap();
    assert_eq!(
        write_err_kind(&vfs, "/work/data.txt"),
        io::ErrorKind::ReadOnlyFilesystem
    );
    assert_eq!(
        write_err_kind(&vfs, "/work/new.txt"),
        io::ErrorKind::ReadOnlyFilesystem
    );
    assert!(
        vfs.is_read_only(Path::new("/work"), Path::new("/"))
            .unwrap()
    );
    let read = vfs.resolve(
        Path::new("/work/data.txt"),
        Intent::Read,
        Links::Follow,
        Path::new("/"),
    )?;
    assert_eq!(fs::read_to_string(read.host_path().unwrap())?, "x");

    // Thaw: writable again.
    vfs.thaw_mount(Path::new("/work")).unwrap();
    assert!(write_resolves(&vfs, "/work/new.txt"));
    assert_eq!(
        vfs.find_mount(Path::new("/work")).unwrap().mode(),
        AccessMode::ReadWrite
    );
    Ok(())
}

#[test]
fn test_identity_freeze() -> io::Result<()> {
    let mut vfs = VFS::default();
    let dir = TempDir::new()?;
    fs::write(dir.path().join("f.txt"), "x")?;
    // Identity mount at the same path.
    vfs.mount_stack.push_last(Mount::Identity {
        mount_point: PathBuf::from("/work"),
        host: dir.path().to_path_buf(),
        mode: None,
    });

    // An Identity mount's mount point *is* the host path (guest == host).
    let guest = dir.path().join("f.txt");
    let guest = guest.to_string_lossy();
    assert!(write_resolves(&vfs, &guest));
    // Cache-safe accessors (clear the resolution cache).
    vfs.freeze_mount(dir.path()).unwrap();
    assert_eq!(
        write_err_kind(&vfs, &guest),
        io::ErrorKind::ReadOnlyFilesystem
    );
    vfs.thaw_mount(dir.path()).unwrap();
    assert!(write_resolves(&vfs, &guest));
    Ok(())
}

// ── Overlay, fs-level ──────────────────────────────────────────────────────

/// `LH` freeze(fs) → `LL`: reads survive, every write EROFS; thaw(fs) reopens
/// every layer.
#[test]
fn test_overlay_freeze_thaw_whole_mount() -> io::Result<()> {
    let mut vfs = VFS::default();
    let lower = TempDir::new()?;
    let upper = TempDir::new()?;
    fs::write(lower.path().join("base.txt"), "base")?;
    push_overlay(
        &mut vfs,
        vec![
            OverlayLayer::Lower {
                path: lower.path().to_path_buf(),
            },
            OverlayLayer::Upper {
                path: upper.path().to_path_buf(),
                work: None,
            },
        ],
    );

    // Writable: lower-resident file copies up; new file lands in the upper.
    let res = vfs.resolve(
        Path::new("/work/base.txt"),
        Intent::Write,
        Links::Follow,
        Path::new("/"),
    )?;
    assert_eq!(res.host_path().unwrap(), upper.path().join("base.txt"));
    assert!(write_resolves(&vfs, "/work/new.txt"));

    // Freeze → LL.
    vfs.freeze_mount(Path::new("/work")).unwrap();
    assert_eq!(overlay_fs(&mut vfs).mode(), AccessMode::ReadOnly);
    assert_eq!(
        write_err_kind(&vfs, "/work/base.txt"),
        io::ErrorKind::ReadOnlyFilesystem
    );
    assert_eq!(
        write_err_kind(&vfs, "/work/new.txt"),
        io::ErrorKind::ReadOnlyFilesystem
    );
    assert!(
        vfs.is_read_only(Path::new("/work"), Path::new("/"))
            .unwrap()
    );
    let read = vfs.resolve(
        Path::new("/work/base.txt"),
        Intent::Read,
        Links::Follow,
        Path::new("/"),
    )?;
    assert_eq!(read.host_path().unwrap(), lower.path().join("base.txt"));

    // Thaw → writable again (all layers reclassified to Upper).
    vfs.thaw_mount(Path::new("/work")).unwrap();
    assert!(write_resolves(&vfs, "/work/new.txt"));
    assert_eq!(overlay_fs(&mut vfs).mode(), AccessMode::ReadWrite);
    Ok(())
}

// ── Overlay, layer-level ───────────────────────────────────────────────────

/// `LH` freeze the top layer → `LL` (same effect as fs-level freeze); thaw the
/// top layer → `LH` again, and the copy-up machinery is back.
#[test]
fn test_overlay_layer_freeze_thaw_top() -> io::Result<()> {
    let mut vfs = VFS::default();
    let lower = TempDir::new()?;
    let upper = TempDir::new()?;
    fs::write(lower.path().join("base.txt"), "base")?;
    push_overlay(
        &mut vfs,
        vec![
            OverlayLayer::Lower {
                path: lower.path().to_path_buf(),
            },
            OverlayLayer::Upper {
                path: upper.path().to_path_buf(),
                work: None,
            },
        ],
    );

    assert_eq!(
        overlay_fs(&mut vfs).layers[1].kind(),
        crate::tracer::vfs::mount::OverlayLayerKind::Upper
    );

    overlay_fs(&mut vfs).layers[1].freeze();
    assert_eq!(overlay_fs(&mut vfs).mode(), AccessMode::ReadOnly);
    assert_eq!(
        write_err_kind(&vfs, "/work/base.txt"),
        io::ErrorKind::ReadOnlyFilesystem
    );

    overlay_fs(&mut vfs).layers[1].thaw();
    assert_eq!(overlay_fs(&mut vfs).mode(), AccessMode::ReadWrite);
    let res = vfs.resolve(
        Path::new("/work/base.txt"),
        Intent::Write,
        Links::Follow,
        Path::new("/"),
    )?;
    vfs.commit(&res.mutations)?;
    assert_eq!(res.host_path().unwrap(), upper.path().join("base.txt"));
    assert_eq!(fs::read_to_string(upper.path().join("base.txt"))?, "base");
    Ok(())
}

/// `LLHLH` freeze the middle upper (U1): its segment is absorbed into the
/// segment of the next upper above (U2) — copy-up from the frozen layer's
/// files goes to U2, never into the frozen layer itself.
#[test]
fn test_freeze_middle_upper_absorbs_segment() -> io::Result<()> {
    let mut vfs = VFS::default();
    let l1 = TempDir::new()?;
    let l2 = TempDir::new()?;
    let u1 = TempDir::new()?;
    let l3 = TempDir::new()?;
    let u2 = TempDir::new()?;
    fs::write(u1.path().join("file.txt"), "in-u1")?;
    fs::write(l3.path().join("other.txt"), "in-l3")?;
    push_overlay(
        &mut vfs,
        vec![
            OverlayLayer::Lower {
                path: l1.path().to_path_buf(),
            },
            OverlayLayer::Lower {
                path: l2.path().to_path_buf(),
            },
            OverlayLayer::Upper {
                path: u1.path().to_path_buf(),
                work: None,
            },
            OverlayLayer::Lower {
                path: l3.path().to_path_buf(),
            },
            OverlayLayer::Upper {
                path: u2.path().to_path_buf(),
                work: None,
            },
        ],
    );

    // Pre-freeze: file in U1 is written in place; file in L3 copies up to U2.
    let in_u1 = vfs.resolve(
        Path::new("/work/file.txt"),
        Intent::Write,
        Links::Follow,
        Path::new("/"),
    )?;
    assert_eq!(in_u1.host_path().unwrap(), u1.path().join("file.txt"));
    let in_l3 = vfs.resolve(
        Path::new("/work/other.txt"),
        Intent::Write,
        Links::Follow,
        Path::new("/"),
    )?;
    assert_eq!(in_l3.host_path().unwrap(), u2.path().join("other.txt"));

    // Freeze U1 (layer index 2). Its segment (L1, L2, U1) now belongs to U2.
    // Layer-level ops don't reach the resolution cache — clear it (a mode
    // flip changes no host mtimes, so the pre-freeze in-place resolution of
    // /work/file.txt would otherwise be served stale).
    overlay_fs(&mut vfs).layers[2].freeze();
    vfs.clear_cache();
    assert_eq!(overlay_fs(&mut vfs).layers[2].mode(), AccessMode::ReadOnly);

    // A write to a file inside the frozen U1 copies up to the next upper
    // above — U2 — never into the frozen layer.
    let res = vfs.resolve(
        Path::new("/work/file.txt"),
        Intent::Write,
        Links::Follow,
        Path::new("/"),
    )?;
    vfs.commit(&res.mutations)?;
    assert_eq!(res.host_path().unwrap(), u2.path().join("file.txt"));
    assert_eq!(fs::read_to_string(u2.path().join("file.txt"))?, "in-u1");
    assert_eq!(
        fs::read_to_string(u1.path().join("file.txt"))?,
        "in-u1",
        "the frozen layer must be untouched"
    );
    Ok(())
}

// ── Segment rule: `HL` and `HLH` ───────────────────────────────────────────

/// `HL` — an upper below a lower. The lower is *uncaptured* (no upper above
/// it): writes to lower-resident files EROFS. The bottom upper still takes
/// in-place writes to its own files and new files.
#[test]
fn test_hl_upper_below_lower() -> io::Result<()> {
    let mut vfs = VFS::default();
    let h = TempDir::new()?;
    let l = TempDir::new()?;
    fs::write(h.path().join("in_h.txt"), "h")?;
    fs::write(l.path().join("in_l.txt"), "l")?;
    push_overlay(
        &mut vfs,
        vec![
            OverlayLayer::Upper {
                path: h.path().to_path_buf(),
                work: None,
            },
            OverlayLayer::Lower {
                path: l.path().to_path_buf(),
            },
        ],
    );

    // Lower-resident file: no upper above it → EROFS.
    assert_eq!(
        write_err_kind(&vfs, "/work/in_l.txt"),
        io::ErrorKind::ReadOnlyFilesystem
    );
    // Upper-resident file: in-place write.
    let in_h = vfs.resolve(
        Path::new("/work/in_h.txt"),
        Intent::Write,
        Links::Follow,
        Path::new("/"),
    )?;
    assert_eq!(in_h.host_path().unwrap(), h.path().join("in_h.txt"));
    // New file: bottom upper captures it.
    let new = vfs.resolve(
        Path::new("/work/new.txt"),
        Intent::Write,
        Links::Follow,
        Path::new("/"),
    )?;
    assert_eq!(new.host_path().unwrap(), h.path().join("new.txt"));
    Ok(())
}

/// `HLH` — upper, lower, upper. The lower belongs to the *top* upper's segment
/// (copy-up goes there, not to the bottom upper). Freezing the top upper
/// leaves the middle lower uncaptured (EROFS) while the bottom upper stays
/// live for its own files and new files.
#[test]
fn test_hlh_segment_boundary_and_freeze() -> io::Result<()> {
    let mut vfs = VFS::default();
    let h_bottom = TempDir::new()?;
    let l = TempDir::new()?;
    let h_top = TempDir::new()?;
    fs::write(h_bottom.path().join("own.txt"), "bottom")?;
    fs::write(l.path().join("mid.txt"), "middle")?;
    push_overlay(
        &mut vfs,
        vec![
            OverlayLayer::Upper {
                path: h_bottom.path().to_path_buf(),
                work: None,
            },
            OverlayLayer::Lower {
                path: l.path().to_path_buf(),
            },
            OverlayLayer::Upper {
                path: h_top.path().to_path_buf(),
                work: None,
            },
        ],
    );

    // Middle-lower file copies up to the TOP upper (its segment's upper).
    let mid = vfs.resolve(
        Path::new("/work/mid.txt"),
        Intent::Write,
        Links::Follow,
        Path::new("/"),
    )?;
    vfs.commit(&mid.mutations)?;
    assert_eq!(mid.host_path().unwrap(), h_top.path().join("mid.txt"));
    // Bottom-upper file writes in place.
    let own = vfs.resolve(
        Path::new("/work/own.txt"),
        Intent::Write,
        Links::Follow,
        Path::new("/"),
    )?;
    assert_eq!(own.host_path().unwrap(), h_bottom.path().join("own.txt"));

    // Freeze the top upper → the middle lower becomes uncaptured.
    overlay_fs(&mut vfs).layers[2].freeze();
    vfs.clear_cache();
    assert_eq!(
        write_err_kind(&vfs, "/work/mid.txt"),
        io::ErrorKind::ReadOnlyFilesystem
    );
    // The bottom upper is still live.
    let own2 = vfs.resolve(
        Path::new("/work/own.txt"),
        Intent::Write,
        Links::Follow,
        Path::new("/"),
    )?;
    assert_eq!(own2.host_path().unwrap(), h_bottom.path().join("own.txt"));
    let new = vfs.resolve(
        Path::new("/work/new.txt"),
        Intent::Write,
        Links::Follow,
        Path::new("/"),
    )?;
    assert_eq!(new.host_path().unwrap(), h_bottom.path().join("new.txt"));
    // The aggregate mode is still ReadWrite (one live upper remains).
    assert_eq!(overlay_fs(&mut vfs).mode(), AccessMode::ReadWrite);
    Ok(())
}

/// Freeze every layer of an interleaved stack → fully read-only; thaw the top
/// → the top reopens, the rest stays frozen.
#[test]
fn test_freeze_all_then_thaw_top() -> io::Result<()> {
    let mut vfs = VFS::default();
    let l1 = TempDir::new()?;
    let u1 = TempDir::new()?;
    let l2 = TempDir::new()?;
    let u2 = TempDir::new()?;
    fs::write(l1.path().join("f.txt"), "l1")?;
    fs::write(u1.path().join("f.txt"), "u1")?;
    push_overlay(
        &mut vfs,
        vec![
            OverlayLayer::Lower {
                path: l1.path().to_path_buf(),
            },
            OverlayLayer::Upper {
                path: u1.path().to_path_buf(),
                work: None,
            },
            OverlayLayer::Lower {
                path: l2.path().to_path_buf(),
            },
            OverlayLayer::Upper {
                path: u2.path().to_path_buf(),
                work: None,
            },
        ],
    );

    vfs.freeze_mount(Path::new("/work")).unwrap();
    assert_eq!(overlay_fs(&mut vfs).mode(), AccessMode::ReadOnly);
    assert_eq!(
        write_err_kind(&vfs, "/work/f.txt"),
        io::ErrorKind::ReadOnlyFilesystem
    );

    // Thaw only the top layer: `HLH`-shaped, top live, frozen below.
    overlay_fs(&mut vfs).layers[3].thaw();
    vfs.clear_cache();
    assert_eq!(overlay_fs(&mut vfs).mode(), AccessMode::ReadWrite);
    let res = vfs.resolve(
        Path::new("/work/f.txt"),
        Intent::Write,
        Links::Follow,
        Path::new("/"),
    )?;
    vfs.commit(&res.mutations)?;
    // Copy-up goes to the top (the only live upper) — from the topmost layer
    // holding the file (U1, now frozen).
    assert_eq!(res.host_path().unwrap(), u2.path().join("f.txt"));
    assert_eq!(fs::read_to_string(u2.path().join("f.txt"))?, "u1");
    Ok(())
}

// ── Cache invalidation ─────────────────────────────────────────────────────

/// A mode flip changes no host mtimes, so the resolution cache must be
/// cleared — otherwise a stale cached Write result (with its copy-up plan)
/// would survive a freeze and let writes into a frozen layer.
#[test]
fn test_freeze_clears_resolution_cache() -> io::Result<()> {
    let mut vfs = VFS::default();
    let lower = TempDir::new()?;
    let upper = TempDir::new()?;
    fs::write(lower.path().join("base.txt"), "base")?;
    push_overlay(
        &mut vfs,
        vec![
            OverlayLayer::Lower {
                path: lower.path().to_path_buf(),
            },
            OverlayLayer::Upper {
                path: upper.path().to_path_buf(),
                work: None,
            },
        ],
    );

    // Populate the cache with a successful write resolution (copy-up plan).
    let res = vfs.resolve(
        Path::new("/work/base.txt"),
        Intent::Write,
        Links::Follow,
        Path::new("/"),
    )?;
    assert_eq!(res.host_path().unwrap(), upper.path().join("base.txt"));

    // Freeze — the cached Ok must not be served afterwards.
    vfs.freeze_mount(Path::new("/work")).unwrap();
    assert_eq!(
        write_err_kind(&vfs, "/work/base.txt"),
        io::ErrorKind::ReadOnlyFilesystem
    );

    // And thaw must restore the writable resolution, not serve a stale EROFS
    // (errors are never cached, so this is a plain miss).
    vfs.thaw_mount(Path::new("/work")).unwrap();
    assert!(write_resolves(&vfs, "/work/base.txt"));
    Ok(())
}

/// Epoch semantics: a result computed under an older mount state is never
/// served — and the in-flight-insert race (a resolution that started before a
/// flip but inserts its result into the cache *after* the epoch bump) is
/// neutralized: the insert is dropped, and even a surviving stale entry is
/// rejected at lookup.
#[test]
fn test_epoch_rejects_stale_and_late_inserts() -> io::Result<()> {
    use crate::tracer::vfs::{
        ResolutionResult,
        cache::{CacheKey, ResolutionCache, ResolutionFingerprint},
    };

    let cache = ResolutionCache::new();
    let key = CacheKey {
        guest_path: PathBuf::from("/work/f.txt"),
        requires_dir: false,
        op: Intent::Write,
        symlinks: Links::Follow,
    };
    let res = ResolutionResult {
        guest_path: PathBuf::from("/work/f.txt"),
        backing: HostBacking::Host(PathBuf::from("/host/f.txt")),
        mutations: Vec::new(),
        post_mutations: Vec::new(),
        suppress_syscall: false,
        is_mount_transformed: true,
        file_type: None,
    };

    // Empty fingerprints must never be cached (prevents stale negative/virtual entries).
    let e = cache.epoch();
    cache.insert(key.clone(), res.clone(), ResolutionFingerprint::new(), e);
    assert!(
        cache.lookup(&key, e).is_none(),
        "empty fingerprint must not be cached"
    );

    let mut fp = ResolutionFingerprint::new();
    fp.record(Path::new("/"));

    // A resolution snapshots the epoch at start and inserts under it.
    cache.insert(key.clone(), res.clone(), fp.clone(), e);
    assert!(
        cache.lookup(&key, e).is_some(),
        "entry valid under its own epoch"
    );
    // A lookup under a newer epoch (a flip happened) must not serve it.
    assert!(
        cache.lookup(&key, e + 1).is_none(),
        "stale entry must not be served"
    );

    // The in-flight-insert race: an insert carrying the pre-bump epoch after
    // a clear is dropped — the cache is not re-polluted.
    cache.clear();
    cache.insert(key.clone(), res.clone(), fp.clone(), e);
    assert!(
        cache.lookup(&key, cache.epoch()).is_none(),
        "late insert under an old epoch must be rejected"
    );
    assert!(
        cache.lookup(&key, e).is_none(),
        "the physical clear emptied the cache"
    );

    // A fresh resolution under the new epoch works normally.
    let e2 = cache.epoch();
    cache.insert(key.clone(), res, fp, e2);
    assert!(cache.lookup(&key, e2).is_some());
    Ok(())
}
