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

    fn clone_at(&self, new_mount_point: PathBuf) -> Box<dyn Filesystem> {
        let mut cloned = self.clone();
        cloned.mount_point = new_mount_point;
        Box::new(cloned)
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

    fn mode(&self) -> AccessMode {
        AccessMode::ReadOnly
    }

    fn to_os_string(&self) -> OsString {
        OsString::from("/mock:virtual")
    }

    fn set_mode(&mut self, mode: AccessMode) -> io::Result<()> {
        match mode {
            AccessMode::ReadOnly => Ok(()),
            AccessMode::ReadWrite => Err(io::Error::from_raw_os_error(libc::EROFS)),
        }
    }

    fn prepare(&mut self, _host_cwd: &Path, _mkdir: bool) -> io::Result<()> {
        Ok(())
    }

    fn resolve(
        &self,
        _vfs: &VFS,
        guest_path: &Path,
        sub_path: &Path,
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
            guest_path: guest_path.to_path_buf(),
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

    fn virtual_readlink(
        &self,
        _vfs: &VFS,
        sub_path: &Path,
        _caller: super::super::VfsCaller,
    ) -> Option<OsString> {
        (sub_path == Path::new("link_hook")).then(|| OsString::from("hello"))
    }

    fn virtual_open_content(
        &self,
        _vfs: &VFS,
        sub_path: &Path,
        _ctx: &super::super::VirtualOpenContext,
    ) -> Option<Vec<u8>> {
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
    assert!(
        fs.virtual_readlink(&vfs, Path::new(""), super::super::VfsCaller::current())
            .is_none()
    );
    assert!(
        fs.virtual_open_content(
            &vfs,
            Path::new(""),
            &super::super::VirtualOpenContext::default()
        )
        .is_none()
    );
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
    let open_ctx = super::super::VirtualOpenContext::default();
    assert_eq!(
        vfs.resolve_virtual_open_content(Path::new("/mock/hello"), &open_ctx),
        Some(b"hello".to_vec())
    );
    assert!(
        vfs.resolve_virtual_open_content(Path::new("/mock/writable"), &open_ctx)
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

    fn clone_at(&self, new_mount_point: PathBuf) -> Box<dyn Filesystem> {
        let mut cloned = self.clone();
        cloned.mount_point = new_mount_point;
        Box::new(cloned)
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

    fn set_mode(&mut self, mode: AccessMode) -> io::Result<()> {
        match mode {
            AccessMode::ReadOnly => Ok(()),
            AccessMode::ReadWrite => Err(io::Error::from_raw_os_error(libc::EROFS)),
        }
    }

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
        guest_path: &Path,
        _sub_path: &Path,
        _op: Intent,
        _ctx: &mut ResolveContext,
    ) -> io::Result<ResolutionResult> {
        if !self.is_present() {
            return Err(io::Error::from_raw_os_error(libc::ENOENT));
        }
        Ok(ResolutionResult {
            guest_path: guest_path.to_path_buf(),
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

#[test]
fn test_mount_proc_parse_display_and_errors() {
    use std::ffi::OsStr;

    let p: Mount = "/proc:proc".parse().unwrap();
    assert_eq!(
        p,
        Mount::Proc {
            mount_point: PathBuf::from("/proc"),
        }
    );
    assert_eq!(p.to_string(), "/proc:proc");
    assert!(!p.has_writable_layer());
    assert!(p.try_unmap_host_path(Path::new("/proc/cpuinfo")).is_none());

    let alt: Mount = "/altproc:proc".parse().unwrap();
    assert_eq!(alt.to_string(), "/altproc:proc");

    for bad in ["/proc:proc:ro", "/proc:proc:rw", "/proc:/host:proc"] {
        assert!(bad.parse::<Mount>().is_err(), "expected {bad:?} rejected");
    }
    assert!(Mount::parse_rootfs(OsStr::new("proc")).is_err());

    let mut vfs = VFS::default();
    vfs.push_mount(p, Path::new("/"), false).unwrap();
    assert!(vfs.is_proc_mount(Path::new("/proc")));
    assert!(vfs.is_proc_mount(Path::new("/proc/sys/kernel/hostname")));
    assert!(!vfs.is_proc_mount(Path::new("/etc/hosts")));

    // Root error codes.
    assert_eq!(
        vfs.resolve(
            Path::new("/proc"),
            Intent::Mkdir,
            Links::Stop,
            Path::new("/")
        )
        .unwrap_err()
        .raw_os_error(),
        Some(libc::EEXIST)
    );
    for intent in [Intent::DeleteDir, Intent::DeleteFile] {
        assert_eq!(
            vfs.resolve(Path::new("/proc"), intent, Links::Stop, Path::new("/"))
                .unwrap_err()
                .raw_os_error(),
            Some(libc::EBUSY)
        );
    }
    for intent in [Intent::Create, Intent::Write, Intent::CheckWrite] {
        assert_eq!(
            vfs.resolve(Path::new("/proc"), intent, Links::Stop, Path::new("/"))
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::ReadOnlyFilesystem
        );
    }

    // Non-existent PID mounts returns ENOENT; synthesized mounts rejects writes with EROFS.
    assert_eq!(
        vfs.resolve(
            Path::new("/proc/999999999/mounts"),
            Intent::Read,
            Links::Stop,
            Path::new("/")
        )
        .unwrap_err()
        .kind(),
        std::io::ErrorKind::NotFound
    );
    assert_eq!(
        vfs.resolve(
            Path::new("/proc/self/mounts"),
            Intent::Write,
            Links::Stop,
            Path::new("/")
        )
        .unwrap_err()
        .kind(),
        std::io::ErrorKind::ReadOnlyFilesystem
    );
}

#[test]
fn test_procfs_mount_tables_escaping_uts_and_no_cache() {
    let tmp = TempDir::new().unwrap();
    let space_dir = tmp.path().join("my dir\twith\\chars");
    let nested_dir = tmp.path().join("nested");
    let absent_shadow = tmp.path().join("missing_shadow");
    std::fs::create_dir_all(&space_dir).unwrap();
    std::fs::create_dir_all(&nested_dir).unwrap();

    let mut vfs = VFS::default();
    vfs.push_mount(
        Mount::Proc {
            mount_point: PathBuf::from("/proc"),
        },
        Path::new("/"),
        false,
    )
    .unwrap();
    vfs.push_mount(
        Mount::Bind {
            mount_point: PathBuf::from("/mnt/a b\tc\\d"),
            host: space_dir,
            mode: Some(AccessMode::ReadOnly),
        },
        Path::new("/"),
        false,
    )
    .unwrap();
    vfs.push_mount(
        Mount::Bind {
            mount_point: PathBuf::from("/mnt/a b\tc\\d/sub"),
            host: nested_dir,
            mode: Some(AccessMode::ReadWrite),
        },
        Path::new("/"),
        false,
    )
    .unwrap();
    vfs.push_mount(
        Mount::Absent {
            mount_point: PathBuf::from("/hidden"),
        },
        Path::new("/"),
        false,
    )
    .unwrap();
    vfs.push_mount(
        Mount::Shadow {
            mount_point: PathBuf::from("/dyn_absent"),
            host: absent_shadow,
            mode: None,
        },
        Path::new("/"),
        false,
    )
    .unwrap();

    let open_ctx = super::super::VirtualOpenContext {
        hostname: Some(OsString::from("testbox")),
        domainname: Some(OsString::from("example.test")),
        ..Default::default()
    };
    let mounts_txt = String::from_utf8(
        vfs.resolve_virtual_open_content(Path::new("/proc/self/mounts"), &open_ctx)
            .unwrap(),
    )
    .unwrap();
    // Synthetic root `/` prepended when MountStack has no `/` mount.
    assert!(mounts_txt.lines().next().unwrap().starts_with("root / "));
    assert!(mounts_txt.contains(" /mnt/a\\040b\\011c\\134d bind ro"));
    assert!(mounts_txt.contains(" /mnt/a\\040b\\011c\\134d/sub bind rw"));
    assert!(!mounts_txt.contains("/hidden"));
    assert!(!mounts_txt.contains("/dyn_absent"));

    let mountinfo = String::from_utf8(
        vfs.resolve_virtual_open_content(Path::new("/proc/self/mountinfo"), &open_ctx)
            .unwrap(),
    )
    .unwrap();
    let mut ids = std::collections::HashMap::new();
    for line in mountinfo.lines() {
        let cols: Vec<&str> = line.split(' ').collect();
        ids.insert(cols[4], (cols[0], cols[1]));
    }
    assert_eq!(ids.get("/"), Some(&("1", "0")));
    let parent_id = ids.get("/mnt/a\\040b\\011c\\134d").unwrap().0;
    assert_eq!(
        ids.get("/mnt/a\\040b\\011c\\134d/sub").unwrap().1,
        parent_id
    );

    // UTS files reflect VirtualOpenContext (including domainname = None fallback).
    assert_eq!(
        vfs.resolve_virtual_open_content(Path::new("/proc/sys/kernel/hostname"), &open_ctx),
        Some(b"testbox\n".to_vec())
    );
    assert_eq!(
        vfs.resolve_virtual_open_content(Path::new("/proc/sys/kernel/domainname"), &open_ctx),
        Some(b"example.test\n".to_vec())
    );
    let none_domain = super::super::VirtualOpenContext {
        hostname: Some(OsString::from("testbox")),
        domainname: None,
        ..Default::default()
    };
    let domain_bytes = vfs
        .resolve_virtual_open_content(Path::new("/proc/sys/kernel/domainname"), &none_domain)
        .unwrap();
    assert!(domain_bytes.ends_with(b"\n"));

    // Two simultaneous `VfsView`s on the same immutable `&VFS` synthesize
    // distinct `/proc/self` and `/proc/thread-self` targets without mutating VFS.
    let v1 = vfs.view(super::super::VfsCaller::new(111, 100));
    let v2 = vfs.view(super::super::VfsCaller::new(222, 200));
    let self_res1 = v1
        .resolve(
            Path::new("/proc/self"),
            Intent::Read,
            Links::Stop,
            Path::new("/"),
        )
        .unwrap();
    let self_res2 = v2
        .resolve(
            Path::new("/proc/self"),
            Intent::Read,
            Links::Stop,
            Path::new("/"),
        )
        .unwrap();
    assert_eq!(
        v1.resolve_virtual_readlink(Path::new("/proc/self"), self_res1.virtual_entry().unwrap()),
        Some(OsString::from("100"))
    );
    assert_eq!(
        v1.resolve_virtual_readlink(
            Path::new("/proc/thread-self"),
            self_res1.virtual_entry().unwrap()
        ),
        Some(OsString::from("100/task/111"))
    );
    assert_eq!(
        v2.resolve_virtual_readlink(Path::new("/proc/self"), self_res2.virtual_entry().unwrap()),
        Some(OsString::from("200"))
    );
    assert_eq!(
        v2.resolve_virtual_readlink(
            Path::new("/proc/thread-self"),
            self_res2.virtual_entry().unwrap()
        ),
        Some(OsString::from("200/task/222"))
    );
    // `resolve` and `is_dir_path` propagate `VfsView`'s caller through symlink expansion.
    let pid = std::process::id() as i32;
    let me_view = vfs.view(super::super::VfsCaller::new(pid, pid));
    assert!(me_view.is_dir_path("/proc/self", "/"));
    let mounts_res = me_view
        .resolve(
            Path::new("/proc/mounts"),
            Intent::Read,
            Links::Follow,
            Path::new("/"),
        )
        .unwrap();
    assert_eq!(
        mounts_res.guest_path,
        PathBuf::from(format!("/proc/{pid}/mounts"))
    );
    let bogus_view = vfs.view(super::super::VfsCaller::new(999_999_999, 999_999_999));
    assert!(!bogus_view.is_dir_path("/proc/self", "/"));
    assert_eq!(
        bogus_view
            .resolve(
                Path::new("/proc/mounts"),
                Intent::Read,
                Links::Follow,
                Path::new("/"),
            )
            .unwrap_err()
            .kind(),
        io::ErrorKind::NotFound
    );
}

#[test]
fn test_procfs_fd_magic_link_pipe_and_flags() {
    use std::os::fd::AsRawFd;

    use crate::tracer::vfs::resolve::RESOLVE_NO_MAGICLINKS;

    let (_rfd, wfd_owned) = nix::unistd::pipe().unwrap();
    let wfd = wfd_owned.as_raw_fd();
    let pid = std::process::id() as i32;
    let expected_host = PathBuf::from(format!("/proc/{pid}/fd/{wfd}"));

    let mut vfs = VFS::default();
    vfs.push_mount(
        Mount::Proc {
            mount_point: PathBuf::from("/proc"),
        },
        Path::new("/"),
        false,
    )
    .unwrap();
    vfs.push_mount(
        Mount::Proc {
            mount_point: PathBuf::from("/altproc"),
        },
        Path::new("/"),
        false,
    )
    .unwrap();
    let view = vfs.view(super::super::VfsCaller::new(pid, pid));

    // Terminal pipe fd magic link under /proc: Create+Follow returns host path directly.
    let res = view
        .resolve(
            Path::new(&format!("/proc/self/fd/{wfd}")),
            Intent::Create,
            Links::Follow,
            Path::new("/"),
        )
        .unwrap();
    assert_eq!(res.host_path(), Some(expected_host.as_path()));

    // Trailing slash on a non-directory proc fd magic link fails with ENOTDIR.
    let err = view
        .resolve(
            Path::new(&format!("/proc/self/fd/{wfd}/")),
            Intent::Read,
            Links::Follow,
            Path::new("/"),
        )
        .unwrap_err();
    assert_eq!(err.raw_os_error(), Some(libc::ENOTDIR));

    // Custom mount point /altproc:proc resolves to host /proc/<pid>/fd/<wfd>.
    let alt_res = view
        .resolve(
            Path::new(&format!("/altproc/self/fd/{wfd}")),
            Intent::Create,
            Links::Follow,
            Path::new("/"),
        )
        .unwrap();
    assert_eq!(alt_res.host_path(), Some(expected_host.as_path()));

    // RESOLVE_NO_MAGICLINKS rejects /altproc/self/fd/<wfd> via host_path check; flags=0 succeeds.
    let err = view
        .resolve_with_flags(
            Path::new(&format!("/altproc/self/fd/{wfd}")),
            Path::new("/"),
            Intent::Read,
            Links::Follow,
            RESOLVE_NO_MAGICLINKS,
        )
        .unwrap_err();
    assert_eq!(err.raw_os_error(), Some(libc::ELOOP));

    let flags_ok = view
        .resolve_with_flags(
            Path::new(&format!("/altproc/self/fd/{wfd}")),
            Path::new("/"),
            Intent::Read,
            Links::Follow,
            0,
        )
        .unwrap();
    assert_eq!(flags_ok.host_path(), Some(expected_host.as_path()));

    // Non-fd /proc files remain read-only.
    let err = view
        .resolve(
            Path::new("/proc/cpuinfo"),
            Intent::Create,
            Links::Follow,
            Path::new("/"),
        )
        .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::ReadOnlyFilesystem);

    // Read-only Identity mount over /proc still rejects Create via needs_upgrade.
    let mut ro_vfs = VFS::default();
    ro_vfs
        .push_mount(
            Mount::Identity {
                mount_point: PathBuf::from("/proc"),
                host: PathBuf::from("/proc"),
                mode: Some(AccessMode::ReadOnly),
            },
            Path::new("/"),
            false,
        )
        .unwrap();
    let err = ro_vfs
        .resolve(
            Path::new(&format!("/proc/{pid}/fd/{wfd}")),
            Intent::Create,
            Links::Follow,
            Path::new("/"),
        )
        .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::ReadOnlyFilesystem);
}

#[test]
fn test_readonly_virtual_mounts_reject_thaw_with_erofs() {
    let mut vfs = VFS::default();
    vfs.push_mount(
        Mount::Proc {
            mount_point: PathBuf::from("/proc"),
        },
        Path::new("/"),
        false,
    )
    .unwrap();
    vfs.push_mount(
        Mount::Empty {
            mount_point: PathBuf::from("/empty"),
        },
        Path::new("/"),
        false,
    )
    .unwrap();
    vfs.push_mount(
        Mount::Absent {
            mount_point: PathBuf::from("/absent"),
        },
        Path::new("/"),
        false,
    )
    .unwrap();
    // Present descendant under /absent ensures /absent itself is still reachable.
    vfs.push_mount(
        Mount::Empty {
            mount_point: PathBuf::from("/absent/ok"),
        },
        Path::new("/"),
        false,
    )
    .unwrap();

    for mp in ["/proc", "/empty", "/absent"] {
        let p = Path::new(mp);
        // Idempotent freeze succeeds via VFS::freeze_mount.
        vfs.freeze_mount(p).unwrap();
        // Thawing permanently read-only virtual mounts fails with EROFS.
        let err = vfs.thaw_mount(p).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EROFS), "mount {mp}");
        assert_eq!(err.kind(), io::ErrorKind::ReadOnlyFilesystem, "mount {mp}");
        // Direct trait calls exercise both ReadOnly (Ok) and ReadWrite (EROFS) arms.
        let fs = vfs.find_mount_mut(p).unwrap();
        assert_eq!(fs.mode(), AccessMode::ReadOnly, "mount {mp}");
        fs.set_mode(AccessMode::ReadOnly).unwrap();
        let direct_err = fs.set_mode(AccessMode::ReadWrite).unwrap_err();
        assert_eq!(direct_err.raw_os_error(), Some(libc::EROFS), "mount {mp}");
        assert_eq!(fs.mode(), AccessMode::ReadOnly, "mount {mp}");
    }
}

#[test]
fn test_merged_dir_nlink_fast_path_caching_and_invalidation() {
    use crate::tracer::{shared::Shared, stats::ProgramStats, vfs::OverlayLayer};
    use std::{
        fs,
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
    };

    let tmp = tempfile::tempdir().unwrap();
    let lower = tmp.path().join("lower");
    let upper = tmp.path().join("upper");
    let parent = tmp.path().join("parent");
    let child = tmp.path().join("child");
    fs::create_dir_all(lower.join("only_lower/sub1")).unwrap();
    fs::create_dir_all(lower.join("only_lower/sub2")).unwrap();
    fs::create_dir_all(lower.join("both/sub1")).unwrap();
    fs::create_dir_all(upper.join("both/sub2")).unwrap();
    fs::create_dir_all(lower.join("masked/keep")).unwrap();
    fs::create_dir_all(lower.join("masked/hidden")).unwrap();
    fs::create_dir_all(parent.join("existing")).unwrap();
    fs::create_dir_all(&child).unwrap();

    let mut vfs = VFS::new(Shared::new(ProgramStats::default()));
    vfs.push_mount(
        Mount::Overlay {
            mount_point: PathBuf::from("/ovl"),
            layers: vec![
                OverlayLayer::Lower {
                    path: lower.clone(),
                },
                OverlayLayer::Upper {
                    path: upper.clone(),
                },
                OverlayLayer::Absent {
                    path: PathBuf::from("masked/hidden"),
                },
            ],
        },
        Path::new("/"),
        false,
    )
    .unwrap();
    vfs.push_mount(
        Mount::Bind {
            mount_point: PathBuf::from("/anc"),
            host: parent.clone(),
            mode: Some(AccessMode::ReadOnly),
        },
        Path::new("/"),
        false,
    )
    .unwrap();
    vfs.push_mount(
        Mount::Bind {
            mount_point: PathBuf::from("/anc/child"),
            host: child.clone(),
            mode: Some(AccessMode::ReadOnly),
        },
        Path::new("/"),
        false,
    )
    .unwrap();
    let present = Arc::new(AtomicBool::new(true));
    vfs.push_mount(
        Mount::Bind {
            mount_point: PathBuf::from("/dyn"),
            host: parent.clone(),
            mode: Some(AccessMode::ReadOnly),
        },
        Path::new("/"),
        false,
    )
    .unwrap();
    vfs.mount_stack.push_last(Box::new(MockPresenceFs {
        mount_point: PathBuf::from("/dyn/toggle"),
        present: present.clone(),
        allow_unlink: false,
        dynamic: true,
    }) as Box<dyn Filesystem>);

    let readdir_count = |v: &VFS| v.stats.lock().vfs.readdir.count;

    // 1. Single-layer overlay directory skips readdir completely and returns None.
    let c0 = readdir_count(&vfs);
    assert_eq!(
        vfs.merged_dir_nlink(Path::new("/ovl/only_lower"), Path::new("/")),
        None
    );
    assert_eq!(
        readdir_count(&vfs),
        c0,
        "single-layer overlay dir must not call readdir"
    );

    // 2. Multi-layer overlay directory computes merged nlink once and hits cache on repeat.
    assert_eq!(
        vfs.merged_dir_nlink(Path::new("/ovl/both"), Path::new("/")),
        Some(4)
    );
    let c1 = readdir_count(&vfs);
    assert_eq!(c1, c0 + 1);
    assert_eq!(
        vfs.merged_dir_nlink(Path::new("/ovl/both"), Path::new("/")),
        Some(4)
    );
    assert_eq!(
        readdir_count(&vfs),
        c1,
        "repeat merged_dir_nlink must hit cache"
    );

    // 3. Creating a subdir in upper invalidates the cached nlink.
    fs::create_dir_all(upper.join("both/sub3")).unwrap();
    assert_eq!(
        vfs.merged_dir_nlink(Path::new("/ovl/both"), Path::new("/")),
        Some(5)
    );
    assert_eq!(readdir_count(&vfs), c1 + 1);

    // 4. Creating an upper counterpart turns a single-layer dir into a merged dir.
    fs::create_dir_all(upper.join("only_lower/sub3")).unwrap();
    assert_eq!(
        vfs.merged_dir_nlink(Path::new("/ovl/only_lower"), Path::new("/")),
        Some(5)
    );

    // 5. Absent-layer mask prevents fast-path even when only one host layer exists.
    assert_eq!(
        vfs.merged_dir_nlink(Path::new("/ovl/masked"), Path::new("/")),
        Some(3)
    );

    // 6. Mount ancestor caches nlink and invalidates on clear_cache().
    let c2 = readdir_count(&vfs);
    assert_eq!(
        vfs.merged_dir_nlink(Path::new("/anc"), Path::new("/")),
        Some(4)
    );
    let c3 = readdir_count(&vfs);
    assert_eq!(c3, c2 + 1);
    assert_eq!(
        vfs.merged_dir_nlink(Path::new("/anc"), Path::new("/")),
        Some(4)
    );
    assert_eq!(readdir_count(&vfs), c3);
    vfs.clear_cache();
    assert_eq!(
        vfs.merged_dir_nlink(Path::new("/anc"), Path::new("/")),
        Some(4)
    );
    assert_eq!(readdir_count(&vfs), c3 + 1);

    // 7. Dynamic child mount bypasses nlink cache so flips take effect immediately.
    assert_eq!(
        vfs.merged_dir_nlink(Path::new("/dyn"), Path::new("/")),
        Some(4)
    );
    present.store(false, Ordering::SeqCst);
    assert_eq!(
        vfs.merged_dir_nlink(Path::new("/dyn"), Path::new("/")),
        Some(3)
    );
}
