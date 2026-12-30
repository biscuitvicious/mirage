use std::{
    any::Any,
    ffi::OsString,
    io,
    path::{Path, PathBuf},
};

use tempfile::TempDir;

use crate::tracer::vfs::{
    AccessMode, DirEntry, HostBacking, Intent, Links, Mount, ResolutionResult, VFS, VirtualEntry,
    VirtualStat,
    filesystem::Filesystem,
    resolve::{RESOLVE_NO_SYMLINKS, ResolveContext},
};

/// Minimal host-less filesystem implementing all four virtual emulation hooks
/// (`virtual_stat`, `virtual_readdir`, `virtual_readlink`, `virtual_open_content`).
#[derive(Clone, Debug)]
struct MockVirtualFs {
    mount_point: PathBuf,
    use_custom_stat: bool,
}

impl Filesystem for MockVirtualFs {
    fn clone_box(&self) -> Box<dyn Filesystem> {
        Box::new(self.clone())
    }

    fn as_any(&self) -> &dyn Any {
        self
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }

    fn origin(&self) -> Option<&Mount> {
        None
    }

    fn try_unmap_host_path(&self, _host_path: &Path) -> Option<PathBuf> {
        None
    }

    fn mount_point(&self) -> &Path {
        &self.mount_point
    }

    fn has_writable_layer(&self) -> bool {
        false
    }

    fn set_mode(&mut self, _mode: AccessMode) {}

    fn mode(&self) -> AccessMode {
        AccessMode::ReadOnly
    }

    fn to_os_string(&self) -> OsString {
        OsString::from("/mock:virtual")
    }

    fn prepare(&mut self, _host_cwd: &Path, _mkdir: bool) -> io::Result<()> {
        Ok(())
    }

    fn resolve(
        &self,
        _vfs: &VFS,
        _guest_path: &Path,
        _mount_point: &Path,
        sub_path: &Path,
        original_path: &Path,
        op: Intent,
        _ctx: &mut ResolveContext,
    ) -> io::Result<ResolutionResult> {
        let entry = match sub_path.to_str().unwrap_or("") {
            "" | "dir" => VirtualEntry::dir(false),
            "hello" => VirtualEntry::file(5, false),
            "writable" => VirtualEntry::file(0, true),
            "link_to_hello" => VirtualEntry::symlink("hello"),
            "link_hook" => VirtualEntry::symlink("/ignored"),
            "loop_a" => VirtualEntry::symlink("loop_b"),
            "loop_b" => VirtualEntry::symlink("loop_a"),
            "link_abs_dir" => VirtualEntry::symlink("/mock/dir/"),
            _ => {
                return Err(if op.is_write() {
                    io::Error::from_raw_os_error(libc::EROFS)
                } else {
                    io::Error::from_raw_os_error(libc::ENOENT)
                });
            }
        };
        if op.is_write() && !entry.writable {
            return Err(io::Error::from_raw_os_error(libc::EROFS));
        }
        Ok(ResolutionResult {
            guest_path: original_path.to_path_buf(),
            backing: HostBacking::Virtual(entry),
            suppress_syscall: true,
            is_mount_transformed: true,
            file_type: None,
            mutations: Vec::new(),
            post_mutations: Vec::new(),
        })
    }

    fn writable_host_for(&self, _sub_path: &Path) -> Option<PathBuf> {
        None
    }

    fn virtual_stat(&self, sub_path: &Path, _entry: &VirtualEntry) -> Option<VirtualStat> {
        if self.use_custom_stat && sub_path == Path::new("hello") {
            Some(VirtualStat {
                ino: 4242,
                mode: 0o100400,
                nlink: 1,
                uid: 1000,
                gid: 1000,
                size: 99,
                blksize: 4096,
                blocks: 1,
            })
        } else {
            None
        }
    }

    fn virtual_readdir(&self, sub_path: &Path) -> Option<Vec<DirEntry>> {
        if sub_path.as_os_str().is_empty() {
            Some(vec![
                DirEntry {
                    name: OsString::from("hello"),
                    d_type: libc::DT_REG,
                    host_dev: 0,
                    host_ino: 0,
                    guest_ino: 4242,
                },
                DirEntry {
                    name: OsString::from("link_to_hello"),
                    d_type: libc::DT_LNK,
                    host_dev: 0,
                    host_ino: 0,
                    guest_ino: 4243,
                },
            ])
        } else {
            None
        }
    }

    fn virtual_readlink(&self, sub_path: &Path) -> Option<OsString> {
        (sub_path == Path::new("link_hook")).then(|| OsString::from("hello"))
    }

    fn virtual_open_content(&self, sub_path: &Path) -> Option<Vec<u8>> {
        (sub_path == Path::new("hello")).then(|| b"hello".to_vec())
    }
}

#[test]
fn test_virtual_entry_constructors_and_default_hooks() {
    let d = VirtualEntry::dir(false);
    assert_eq!(d.d_type(), libc::DT_DIR);
    assert!(d.readlink_target().is_none());

    let f = VirtualEntry::file(12, true);
    assert_eq!(f.d_type(), libc::DT_REG);
    assert_eq!(f.mode, 0o100666);
    assert_eq!(f.size, Some(12));
    assert!(f.writable);
    assert!(f.readlink_target().is_none());

    let s = VirtualEntry::symlink("target");
    assert_eq!(s.d_type(), libc::DT_LNK);
    assert_eq!(s.mode, 0o120777);
    assert!(!s.writable);
    assert_eq!(s.readlink_target(), Some(std::ffi::OsStr::new("target")));

    // Default Filesystem hooks on BindFilesystem return None.
    let tmp = TempDir::new().unwrap();
    let mut vfs = VFS::default();
    vfs.add_mount(
        PathBuf::from("/bind"),
        tmp.path().to_path_buf(),
        AccessMode::ReadOnly,
    );
    let fs = vfs.find_mount(Path::new("/bind")).unwrap();
    assert!(fs.virtual_stat(Path::new(""), &d).is_none());
    assert!(fs.virtual_readdir(Path::new("")).is_none());
    assert!(fs.virtual_readlink(Path::new("")).is_none());
    assert!(fs.virtual_open_content(Path::new("")).is_none());
}

#[test]
fn test_virtual_stat_readlink_and_open_content() {
    let mut vfs = VFS::default();
    vfs.mount_stack.push_last(Box::new(MockVirtualFs {
        mount_point: PathBuf::from("/mock"),
        use_custom_stat: true,
    }) as Box<dyn Filesystem>);

    // Custom virtual_stat + virtual_meta ownership override.
    let hello = vfs
        .resolve(
            Path::new("/mock/hello"),
            Intent::Read,
            Links::Stop,
            Path::new("/"),
        )
        .unwrap();
    let v_hello = hello.virtual_entry().unwrap();
    vfs.set_virtual_owner(4242, Some(777), Some(888));
    let st = vfs.resolve_virtual_stat(Path::new("/mock/hello"), v_hello, Path::new("/"), 0, 0);
    assert_eq!(st.ino, 4242);
    assert_eq!(st.size, 99);
    assert_eq!(st.uid, 777);
    assert_eq!(st.gid, 888);

    // Fallback virtual_stat from VirtualEntry for dir, file (default), symlink.
    let w = vfs
        .resolve(
            Path::new("/mock/writable"),
            Intent::Read,
            Links::Stop,
            Path::new("/"),
        )
        .unwrap();
    let st_w = vfs.resolve_virtual_stat(
        Path::new("/mock/writable"),
        w.virtual_entry().unwrap(),
        Path::new("/"),
        10,
        20,
    );
    assert_eq!(st_w.nlink, 1);
    assert_eq!(st_w.size, 0);
    assert_eq!(st_w.blocks, 0);
    assert_eq!(st_w.uid, 0);
    assert_eq!(st_w.gid, 0);

    let d = vfs
        .resolve(
            Path::new("/mock"),
            Intent::Read,
            Links::Stop,
            Path::new("/"),
        )
        .unwrap();
    let st_d = vfs.resolve_virtual_stat(
        Path::new("/mock"),
        d.virtual_entry().unwrap(),
        Path::new("/"),
        0,
        0,
    );
    assert_eq!(st_d.nlink, 2);
    assert_eq!(st_d.size, 4096);
    assert_eq!(st_d.blocks, 8);

    let sym = vfs
        .resolve(
            Path::new("/mock/link_to_hello"),
            Intent::Read,
            Links::Stop,
            Path::new("/"),
        )
        .unwrap();
    let st_sym = vfs.resolve_virtual_stat(
        Path::new("/mock/link_to_hello"),
        sym.virtual_entry().unwrap(),
        Path::new("/"),
        0,
        0,
    );
    assert_eq!(st_sym.size, 5);
    assert_eq!(st_sym.blocks, 1);

    // virtual_readlink hook overrides inline target; inline target is fallback.
    let hook_sym = vfs
        .resolve(
            Path::new("/mock/link_hook"),
            Intent::Read,
            Links::Stop,
            Path::new("/"),
        )
        .unwrap();
    assert_eq!(
        vfs.resolve_virtual_readlink(
            Path::new("/mock/link_hook"),
            hook_sym.virtual_entry().unwrap()
        ),
        Some(OsString::from("hello"))
    );
    assert_eq!(
        vfs.resolve_virtual_readlink(
            Path::new("/mock/link_to_hello"),
            sym.virtual_entry().unwrap()
        ),
        Some(OsString::from("hello"))
    );

    // virtual_open_content hook.
    assert_eq!(
        vfs.resolve_virtual_open_content(Path::new("/mock/hello")),
        Some(b"hello".to_vec())
    );
    assert!(
        vfs.resolve_virtual_open_content(Path::new("/mock/writable"))
            .is_none()
    );
}

#[test]
fn test_virtual_readdir_and_child_mount_d_type() {
    let mut vfs = VFS::default();
    vfs.mount_stack.push_last(Box::new(MockVirtualFs {
        mount_point: PathBuf::from("/mock"),
        use_custom_stat: false,
    }) as Box<dyn Filesystem>);
    // Direct virtual child mount inside /mock.
    vfs.mount_stack.push_last(Box::new(MockVirtualFs {
        mount_point: PathBuf::from("/mock/sub"),
        use_custom_stat: false,
    }) as Box<dyn Filesystem>);

    assert!(vfs.is_dir_path("/mock", "/"));
    assert!(!vfs.is_dir_path("/mock/hello", "/"));

    let entries = vfs.readdir("/mock", "/").unwrap();
    let names: Vec<_> = entries
        .iter()
        .map(|e| e.name.to_string_lossy().into_owned())
        .collect();
    assert!(names.contains(&".".to_string()));
    assert!(names.contains(&"..".to_string()));
    assert!(names.contains(&"hello".to_string()));
    assert!(names.contains(&"link_to_hello".to_string()));
    assert!(names.contains(&"sub".to_string()));

    let hello_ent = entries.iter().find(|e| e.name == "hello").unwrap();
    assert_eq!(hello_ent.d_type, libc::DT_REG);
    assert_eq!(hello_ent.guest_ino, 4242);

    // readdir on a virtual file returns ENOTDIR.
    let err = vfs.readdir("/mock/hello", "/").unwrap_err();
    assert_eq!(err.raw_os_error(), Some(libc::ENOTDIR));
}

#[test]
fn test_virtual_symlink_and_file_resolution_rules() {
    let mut vfs = VFS::default();
    vfs.mount_stack.push_last(Box::new(MockVirtualFs {
        mount_point: PathBuf::from("/mock"),
        use_custom_stat: false,
    }) as Box<dyn Filesystem>);

    // Follow virtual symlink to virtual file.
    let res = vfs
        .resolve(
            Path::new("/mock/link_to_hello"),
            Intent::Read,
            Links::Follow,
            Path::new("/"),
        )
        .unwrap();
    assert_eq!(res.guest_path, Path::new("/mock/hello"));
    assert!(res.virtual_entry().unwrap().is_file());

    // Virtual symlink hook followed via resolve_with_flags.
    let res2 = vfs
        .resolve_with_flags(
            Path::new("/mock/link_hook"),
            Path::new("/"),
            Intent::Read,
            Links::Follow,
            0,
        )
        .unwrap();
    assert_eq!(res2.guest_path, Path::new("/mock/hello"));

    // RESOLVE_NO_SYMLINKS rejects virtual symlink with ELOOP.
    let err = vfs
        .resolve_with_flags(
            Path::new("/mock/link_to_hello"),
            Path::new("/"),
            Intent::Read,
            Links::Follow,
            RESOLVE_NO_SYMLINKS,
        )
        .unwrap_err();
    assert_eq!(err.raw_os_error(), Some(libc::ELOOP));

    // Symlink loop returns ELOOP.
    let err = vfs
        .resolve(
            Path::new("/mock/loop_a"),
            Intent::Read,
            Links::Follow,
            Path::new("/"),
        )
        .unwrap_err();
    assert_eq!(err.raw_os_error(), Some(libc::ELOOP));

    // Trailing slash on virtual file or delete on virtual symlink/ returns ENOTDIR.
    let err = vfs
        .resolve(
            Path::new("/mock/hello/child"),
            Intent::Read,
            Links::Follow,
            Path::new("/"),
        )
        .unwrap_err();
    assert_eq!(err.raw_os_error(), Some(libc::ENOTDIR));

    // Delete on read-only virtual symlink returns EROFS; trailing slash on virtual symlink -> file returns ENOTDIR.
    let err = vfs
        .resolve(
            Path::new("/mock/link_to_hello/"),
            Intent::DeleteFile,
            Links::Stop,
            Path::new("/"),
        )
        .unwrap_err();
    assert_eq!(err.raw_os_error(), Some(libc::EROFS));

    let err = vfs
        .resolve(
            Path::new("/mock/link_to_hello/"),
            Intent::Read,
            Links::Follow,
            Path::new("/"),
        )
        .unwrap_err();
    assert_eq!(err.raw_os_error(), Some(libc::ENOTDIR));

    // Follow absolute virtual symlink with trailing slash.
    let res_dir = vfs
        .resolve(
            Path::new("/mock/link_abs_dir"),
            Intent::Read,
            Links::Follow,
            Path::new("/"),
        )
        .unwrap();
    assert_eq!(res_dir.guest_path, Path::new("/mock/dir"));
    assert!(res_dir.virtual_entry().unwrap().is_dir());
}

/// Minimal filesystem exercising `is_present`, `has_dynamic_presence`, and
/// `allows_root_unlink`.
#[derive(Clone, Debug)]
struct MockPresenceFs {
    mount_point: PathBuf,
    present: std::sync::Arc<std::sync::atomic::AtomicBool>,
    allow_unlink: bool,
    dynamic: bool,
}

impl Filesystem for MockPresenceFs {
    fn clone_box(&self) -> Box<dyn Filesystem> {
        Box::new(self.clone())
    }

    fn as_any(&self) -> &dyn Any {
        self
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }

    fn origin(&self) -> Option<&Mount> {
        None
    }

    fn try_unmap_host_path(&self, _host_path: &Path) -> Option<PathBuf> {
        None
    }

    fn mount_point(&self) -> &Path {
        &self.mount_point
    }

    fn has_writable_layer(&self) -> bool {
        false
    }

    fn set_mode(&mut self, _mode: AccessMode) {}

    fn mode(&self) -> AccessMode {
        AccessMode::ReadOnly
    }

    fn to_os_string(&self) -> OsString {
        OsString::from(format!("{}:presence", self.mount_point.display()))
    }

    fn prepare(&mut self, _host_cwd: &Path, _mkdir: bool) -> io::Result<()> {
        Ok(())
    }

    fn resolve(
        &self,
        _vfs: &VFS,
        _guest_path: &Path,
        _mount_point: &Path,
        _sub_path: &Path,
        original_path: &Path,
        _op: Intent,
        _ctx: &mut ResolveContext,
    ) -> io::Result<ResolutionResult> {
        if !self.is_present() {
            return Err(io::Error::from_raw_os_error(libc::ENOENT));
        }
        Ok(ResolutionResult {
            guest_path: original_path.to_path_buf(),
            backing: HostBacking::Virtual(VirtualEntry::dir(false)),
            suppress_syscall: true,
            is_mount_transformed: true,
            file_type: None,
            mutations: Vec::new(),
            post_mutations: Vec::new(),
        })
    }

    fn writable_host_for(&self, _sub_path: &Path) -> Option<PathBuf> {
        None
    }

    fn is_present(&self) -> bool {
        self.present.load(std::sync::atomic::Ordering::SeqCst)
    }

    fn has_dynamic_presence(&self) -> bool {
        self.dynamic
    }

    fn allows_root_unlink(&self) -> bool {
        self.allow_unlink
    }
}

#[test]
fn test_filesystem_presence_hooks_and_root_detachment() {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };

    let mk = |mp: &str, present: bool, allow_unlink: bool, dynamic: bool| {
        let flag = Arc::new(AtomicBool::new(present));
        let fs = MockPresenceFs {
            mount_point: PathBuf::from(mp),
            present: flag.clone(),
            allow_unlink,
            dynamic,
        };
        (fs, flag)
    };

    // 1. Non-present mount at "/" alone: not a mount point, not protected, not ancestor.
    let mut vfs = VFS::default();
    let (root_hide, _) = mk("/", false, false, false);
    vfs.mount_stack
        .push_last(Box::new(root_hide) as Box<dyn Filesystem>);
    assert!(!vfs.is_path_mount_point(Path::new("/")));
    assert!(!vfs.is_protected_mount_point(Path::new("/")));
    assert!(!vfs.is_ancestor_of_mount(Path::new("/")));

    // 2. Push a present mount /app above non-present /: "/" becomes an ancestor, still not a mount point.
    let (app, _) = mk("/app", true, false, false);
    vfs.mount_stack
        .push_last(Box::new(app) as Box<dyn Filesystem>);
    assert!(vfs.is_ancestor_of_mount(Path::new("/")));
    assert!(!vfs.is_path_mount_point(Path::new("/")));
    assert!(vfs.is_path_mount_point(Path::new("/app")));
    assert!(vfs.is_protected_mount_point(Path::new("/app")));

    // 3. Non-present mount at /deep/missing/node does NOT synthesize ancestors or appear in readdir.
    let (deep_hide, _) = mk("/deep/missing/node", false, false, false);
    vfs.mount_stack
        .push_last(Box::new(deep_hide) as Box<dyn Filesystem>);
    assert!(!vfs.is_ancestor_of_mount(Path::new("/deep")));
    assert!(!vfs.is_ancestor_of_mount(Path::new("/deep/missing")));

    // 4. Non-present mount /parent/secret over real host dir /parent/{secret, keep}.
    let tmp = TempDir::new().unwrap();
    let parent_host = tmp.path().join("parent");
    std::fs::create_dir_all(parent_host.join("secret")).unwrap();
    std::fs::create_dir_all(parent_host.join("keep")).unwrap();
    vfs.add_mount(
        PathBuf::from("/parent"),
        parent_host.clone(),
        AccessMode::ReadWrite,
    );
    let (secret_hide, _) = mk("/parent/secret", false, false, false);
    vfs.mount_stack
        .push_last(Box::new(secret_hide) as Box<dyn Filesystem>);
    let names: Vec<_> = vfs
        .readdir("/parent", "/")
        .unwrap()
        .into_iter()
        .map(|e| e.name.to_string_lossy().into_owned())
        .collect();
    assert!(!names.contains(&"secret".to_string()));
    assert!(names.contains(&"keep".to_string()));
    // nlink = 3 (`.` + `..` + `keep`, excluding hidden `secret/`).
    assert_eq!(
        vfs.merged_dir_nlink(Path::new("/parent"), Path::new("/")),
        Some(3)
    );

    // rmdir_virtual and rename_with_flags on non-present mount return ENOENT (never EBUSY).
    let rmdir_err = vfs
        .rmdir_virtual(Path::new("/"), Path::new("/parent/secret"))
        .unwrap_err();
    assert_eq!(rmdir_err.raw_os_error(), Some(libc::ENOENT));
    let rename_err = vfs
        .rename_with_flags(
            Path::new("/"),
            Path::new("/parent/secret"),
            Path::new("/parent/other"),
            0,
        )
        .unwrap_err();
    assert_eq!(rename_err.raw_os_error(), Some(libc::ENOENT));

    // Present protected mount /app still returns EBUSY on rmdir_virtual and rename_with_flags.
    let busy_rmdir = vfs
        .rmdir_virtual(Path::new("/"), Path::new("/app"))
        .unwrap_err();
    assert_eq!(busy_rmdir.raw_os_error(), Some(libc::EBUSY));
    let busy_rename = vfs
        .rename_with_flags(Path::new("/"), Path::new("/app"), Path::new("/app2"), 0)
        .unwrap_err();
    assert_eq!(busy_rename.raw_os_error(), Some(libc::EBUSY));

    // 5. Punch-through present descendant /parent/secret/ok above non-present /parent/secret.
    let (punch, _) = mk("/parent/secret/ok", true, false, false);
    vfs.mount_stack
        .push_last(Box::new(punch) as Box<dyn Filesystem>);
    assert!(vfs.is_ancestor_of_mount(Path::new("/parent/secret")));
    let names_after_punch: Vec<_> = vfs
        .readdir("/parent", "/")
        .unwrap()
        .into_iter()
        .map(|e| e.name.to_string_lossy().into_owned())
        .collect();
    assert!(names_after_punch.contains(&"secret".to_string()));

    // 6. Dynamic-presence mount flipping false -> true -> false.
    let (dyn_fs, dyn_flag) = mk("/dyn/slot", false, true, true);
    vfs.mount_stack
        .push_last(Box::new(dyn_fs) as Box<dyn Filesystem>);
    assert!(!vfs.is_path_mount_point(Path::new("/dyn/slot")));
    assert!(!vfs.is_protected_mount_point(Path::new("/dyn/slot")));
    assert!(!vfs.is_ancestor_of_mount(Path::new("/dyn")));

    dyn_flag.store(true, Ordering::SeqCst);
    assert!(vfs.is_path_mount_point(Path::new("/dyn/slot")));
    assert!(!vfs.is_protected_mount_point(Path::new("/dyn/slot")));
    assert!(vfs.is_ancestor_of_mount(Path::new("/dyn")));

    dyn_flag.store(false, Ordering::SeqCst);
    assert!(!vfs.is_path_mount_point(Path::new("/dyn/slot")));
    assert!(!vfs.is_ancestor_of_mount(Path::new("/dyn")));
}
