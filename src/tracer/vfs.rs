use nix::unistd::Pid;
use std::cell::RefCell;
use std::collections::HashMap;
use std::fs::File;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::{fs, io};
use tracing::{debug, info, trace};

use crate::types::arch_word_align;

use crate::Service;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FsOp {
    Read,
    Write,
    Delete,
    Mkdir,
    CopyUp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Symlinks {
    Follow,
    Leave,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MountMode {
    ReadOnly,
    ReadWrite,
    WorkDir,
}

#[derive(Debug, Clone)]
pub struct MountEntry {
    pub host_path: PathBuf,
    pub guest_path: PathBuf,
    pub mode: MountMode,
    pub anchor: Option<std::sync::Arc<File>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ResolutionResult {
    pub guest_path: PathBuf,
    pub host_path: PathBuf,
    pub suppress_syscall: bool,
    pub is_virtual: bool, // Path only exists in Mirage imagination
}

#[derive(Service!, Debug)]
pub struct VFS {
    pub mounts: Vec<MountEntry>,
    pub readdir_sessions: RefCell<HashMap<(Pid, u64), ReaddirSession>>,
    pub inode_map: RefCell<HashMap<(u64, u64), u64>>,
    pub next_inode: RefCell<u64>,
}

#[derive(Service!, Debug)]
pub struct DirEntry {
    pub name: String,
    pub d_type: u8,
    pub host_dev: u64,
    pub host_ino: u64,
}

#[derive(Service!, Debug)]
pub struct ReaddirSession {
    pub entries: Vec<DirEntry>,
    pub cursor: usize,
    pub current_offset: u64,
    pub is_exhausted: bool,
}

pub fn normalize_path(path: &Path) -> PathBuf {
    let mut components = Vec::new();
    for component in path.components() {
        match component {
            std::path::Component::Prefix(_) => {}
            std::path::Component::RootDir => components.clear(),
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                components.pop();
            }
            std::path::Component::Normal(c) => components.push(c),
        }
    }
    let mut result = PathBuf::from("/");
    for c in components {
        result.push(c);
    }
    result
}

impl VFS {
    pub fn new() -> Self {
        Self {
            mounts: Vec::new(),
            readdir_sessions: RefCell::new(HashMap::new()),
            inode_map: RefCell::new(HashMap::new()),
            next_inode: RefCell::new(1000), // Start guest inodes at 1000
        }
    }

    pub fn get_guest_inode(&self, host_dev: u64, host_ino: u64) -> u64 {
        let mut map = self.inode_map.borrow_mut();
        if let Some(&guest_ino) = map.get(&(host_dev, host_ino)) {
            guest_ino
        } else {
            let mut next = self.next_inode.borrow_mut();
            let guest_ino = *next;
            *next += 1;
            map.insert((host_dev, host_ino), guest_ino);
            guest_ino
        }
    }

    pub fn add_mount(
        &mut self,
        host_path: PathBuf,
        guest_path: PathBuf,
        mode: MountMode,
        anchor: Option<std::sync::Arc<File>>,
    ) {
        let normalized_guest = normalize_path(&guest_path);
        debug!(
            host_path = ?host_path,
            guest_path = ?guest_path,
            normalized_guest = ?normalized_guest,
            mode = ?mode,
            "Adding mount"
        );
        self.mounts.push(MountEntry {
            host_path,
            guest_path: normalized_guest,
            mode,
            anchor,
        });
        debug!(total_mounts = self.mounts.len(), "Total mounts after add");
    }

    /// Check if a guest path is within any mount stack (i.e., it's a virtualized path)
    pub fn is_path_in_mount_stack(&self, guest_path: &Path) -> bool {
        self.find_mount_stack(guest_path).is_some()
    }

    fn find_mount_stack(&self, guest_path: &Path) -> Option<(PathBuf, Vec<&MountEntry>)> {
        debug!(guest_path = ?guest_path, "find_mount_stack called");
        trace!(available_mounts = self.mounts.len(), "Available mounts");
        for (i, m) in self.mounts.iter().enumerate() {
            trace!(mount_index = i, guest_path = ?m.guest_path, "Mount info");
        }

        let mut best_prefix: Option<PathBuf> = None;
        for (idx, m) in self.mounts.iter().enumerate() {
            let is_match = guest_path.starts_with(&m.guest_path);

            if is_match {
                trace!(mount_index = idx, mount_path = ?m.guest_path, "Match found");
                match &best_prefix {
                    None => best_prefix = Some(m.guest_path.clone()),
                    Some(best) => {
                        if m.guest_path.components().count() > best.components().count() {
                            best_prefix = Some(m.guest_path.clone());
                        }
                    }
                }
            } else {
                trace!(mount_index = idx, mount_path = ?m.guest_path, "No match");
            }
        }

        if let Some(prefix) = best_prefix {
            let stack: Vec<_> = self
                .mounts
                .iter()
                .filter(|m| m.guest_path == prefix)
                .collect();
            debug!(
                prefix = ?prefix,
                stack_len = stack.len(),
                "Mount stack found"
            );
            Some((prefix, stack))
        } else {
            info!(guest_path = ?guest_path, "No mount stack found for path");
            None
        }
    }

    /// Checks if a path is a "virtual ancestor" of any mount point.
    fn is_virtual_ancestor(&self, guest_path: &Path) -> bool {
        let guest_str = guest_path.to_string_lossy();
        if guest_str == "/" {
            return true;
        } // Root always exists
        for m in &self.mounts {
            let m_guest_str = m.guest_path.to_string_lossy();
            if m_guest_str.starts_with(guest_str.as_ref())
                && m_guest_str.len() > guest_str.len()
                && m_guest_str.as_bytes()[guest_str.len()] == b'/'
            {
                return true;
            }
        }
        false
    }

    pub fn resolve(
        &self,
        guest_path: &Path,
        op: FsOp,
        symlinks: Symlinks,
        pid: Option<Pid>,
    ) -> io::Result<ResolutionResult> {
        let span = tracing::debug_span!("resolve", path = %guest_path.display(), op = ?op, symlinks = ?symlinks);
        let _enter = span.enter();

        let mut current_guest = if guest_path.is_absolute() {
            normalize_path(guest_path)
        } else {
            let base = if let Some(p) = pid {
                self.get_virtual_cwd(p)
            } else {
                PathBuf::from("/")
            };
            normalize_path(&base.join(guest_path))
        };
        let mut loop_count = 0;

        debug!(
            normalized_path = %current_guest.display(),
            "Resolving path (normalized to {:?})",
            current_guest
        );

        loop {
            // Linux Parity: Hard limit on resolution depth (40 iterations)
            // and path length (4096 bytes / PATH_MAX)
            const MAX_PATH_LENGTH: usize = 4096;
            const MAX_ITERATIONS: usize = 40;

            if loop_count > MAX_ITERATIONS {
                return Err(io::Error::from_raw_os_error(libc::ELOOP));
            }
            if current_guest.as_os_str().len() > MAX_PATH_LENGTH {
                return Err(io::Error::from_raw_os_error(libc::ENAMETOOLONG));
            }

            loop_count += 1;

            let res_candidate = if let Some((prefix, stack)) = self.find_mount_stack(&current_guest)
            {
                let sub_path = current_guest.strip_prefix(&prefix).unwrap();

                // If it's a file mount and we have a sub-path, it's an error (Not a directory)
                if !sub_path.as_os_str().is_empty() {
                    let first_mount = stack[0];
                    if first_mount.host_path.is_file() {
                        return Err(io::Error::new(
                            io::ErrorKind::Other,
                            format!(
                                "Cannot resolve path {:?}: ancestor is not a directory: {:?}",
                                guest_path,
                                first_mount.guest_path.display()
                            ),
                        ));
                    }
                }

                let workdir = stack.iter().find(|m| m.mode == MountMode::WorkDir).copied();
                self.resolve_stack(pid, &current_guest, stack, sub_path, op, workdir)?
            } else if self.is_virtual_ancestor(&current_guest) {
                // Virtual existence
                ResolutionResult {
                    guest_path: guest_path.to_path_buf(),
                    host_path: PathBuf::new(),
                    suppress_syscall: true,
                    is_virtual: true,
                }
            } else {
                // Transparent
                ResolutionResult {
                    guest_path: guest_path.to_path_buf(),
                    host_path: current_guest.clone(),
                    suppress_syscall: false,
                    is_virtual: false,
                }
            };

            if symlinks != Symlinks::Follow
                || res_candidate.is_virtual
                || res_candidate.host_path.as_os_str().is_empty()
            {
                return Ok(res_candidate);
            }

            match fs::symlink_metadata(&res_candidate.host_path) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    let target = fs::read_link(&res_candidate.host_path)?;
                    if target.is_absolute() {
                        current_guest = normalize_path(&target);
                    } else {
                        let parent = current_guest.parent().unwrap_or(Path::new("/"));
                        current_guest = normalize_path(&parent.join(target));
                    }
                }
                _ => return Ok(res_candidate),
            }
        }
    }

    fn resolve_stack(
        &self,
        pid: Option<Pid>,
        original_path: &Path,
        stack: Vec<&MountEntry>,
        sub_path: &Path,
        op: FsOp,
        workdir: Option<&MountEntry>,
    ) -> io::Result<ResolutionResult> {
        let sub_components: Vec<_> = sub_path.components().map(|c| c.as_os_str()).collect();
        if sub_components.is_empty() {
            let path = if let Some(up) = stack.iter().find(|m| m.mode == MountMode::ReadWrite) {
                up.host_path.clone()
            } else {
                stack
                    .iter()
                    .filter(|m| m.mode == MountMode::ReadOnly)
                    .last()
                    .unwrap()
                    .host_path
                    .clone()
            };
            return Ok(ResolutionResult {
                guest_path: original_path.to_path_buf(),
                host_path: path,
                suppress_syscall: false,
                is_virtual: false,
            });
        }

        let uppers: Vec<&MountEntry> = stack
            .iter()
            .filter(|m| m.mode == MountMode::ReadWrite)
            .copied()
            .collect();
        let lowers: Vec<&MountEntry> = stack
            .iter()
            .filter(|m| m.mode == MountMode::ReadOnly)
            .copied()
            .collect();

        let upper = uppers.last().cloned();

        let mut current_top = if let Some(up) = upper {
            up.host_path.clone()
        } else {
            // If no RW layer, use the topmost RO layer to track the path.
            // This ensures we return a valid host path even if the file doesn't exist.
            lowers
                .last()
                .expect("Mount stack must have at least one layer")
                .host_path
                .clone()
        };
        let mut is_in_lower = false;
        let mut found_lower_path = PathBuf::new();
        let mut lower_blocked = false;

        let pid_str = pid
            .map(|p| p.as_raw().to_string())
            .unwrap_or_else(|| "0".to_string());

        for (i, &comp) in sub_components.iter().enumerate() {
            let is_last = i == sub_components.len() - 1;
            let mut is_resurrection = false;

            if !current_top.as_os_str().is_empty() && current_top.exists() {
                let mut wh_name = std::ffi::OsString::from(".wh.");
                wh_name.push(comp);
                let wh_path = current_top.join(&wh_name);
                if wh_path.exists() {
                    if is_last && (op == FsOp::Mkdir) {
                        // PLANT-THEN-REVEAL RESURRECTION
                        let target_path = current_top.join(comp);

                        // 1. Create Staging
                        let mut staging_name = std::ffi::OsString::from(".mirage_staging.");
                        staging_name.push(comp);
                        staging_name.push(".");
                        staging_name.push(&pid_str);
                        let staging_path = current_top.join(staging_name);

                        fs::create_dir(&staging_path)?; // Create staging dir

                        // 2. Plant Opaque Marker
                        File::create(staging_path.join(".wh..wh..opq"))?;

                        // 3. Rename Staging -> Target
                        fs::rename(&staging_path, &target_path)?;

                        // 4. Reveal (Remove Whiteout)
                        let _ = fs::remove_file(&wh_path);
                        is_resurrection = true;
                    } else if is_last && op == FsOp::Write {
                        // File resurrection
                        let target_path = current_top.join(comp);
                        let _ = fs::remove_file(&wh_path);
                        // Ensure the file exists in upper so subsequent host syscall works
                        if !target_path.exists() {
                            File::create(&target_path)?;
                        }
                        is_resurrection = true;
                    } else {
                        return Err(io::Error::from(io::ErrorKind::NotFound));
                    }
                }
            }

            let next_upper = if current_top.as_os_str().is_empty() {
                PathBuf::new()
            } else {
                current_top.join(comp)
            };

            let mut next_lower = PathBuf::new();
            if !is_resurrection && !lower_blocked {
                for low in lowers.iter().rev() {
                    let sub = sub_path_slice(&sub_components[..i + 1]);
                    let candidate = low.host_path.join(&sub);
                    if candidate.exists() || candidate.is_symlink() {
                        next_lower = candidate;
                        break;
                    }
                }
            }

            if !next_upper.as_os_str().is_empty()
                && (next_upper.exists() || next_upper.is_symlink())
            {
                current_top = next_upper;
                is_in_lower = false;

                // Opaque Directory Check
                if current_top.is_dir() && current_top.join(".wh..wh..opq").exists() {
                    found_lower_path = PathBuf::new();
                    lower_blocked = true;
                } else if !next_lower.as_os_str().is_empty() {
                    found_lower_path = next_lower;
                }
            } else if !next_lower.as_os_str().is_empty() {
                current_top = next_upper;
                found_lower_path = next_lower;
                is_in_lower = true;
            } else {
                current_top = next_upper;
                if is_last {
                    // Check writability before returning Ok for a new file
                    if op == FsOp::Write || op == FsOp::Mkdir || op == FsOp::CopyUp {
                        if upper.is_none() {
                            return Err(io::Error::new(
                                io::ErrorKind::ReadOnlyFilesystem,
                                "No writable layer",
                            ));
                        }
                    }
                    return Ok(ResolutionResult {
                        guest_path: original_path.to_path_buf(),
                        host_path: current_top,
                        suppress_syscall: false,
                        is_virtual: false,
                    });
                }
                return Err(io::Error::from(io::ErrorKind::NotFound));
            }

            if !is_last && (op == FsOp::Write || op == FsOp::Mkdir) && is_in_lower {
                if !current_top.as_os_str().is_empty() && !current_top.exists() {
                    // Atomic directory creation (ignore if already exists)
                    let _ = fs::create_dir(&current_top);
                }
            }
        }

        if is_in_lower {
            if op == FsOp::Write || op == FsOp::Mkdir || op == FsOp::CopyUp {
                if upper.is_none() {
                    return Err(io::Error::new(
                        io::ErrorKind::ReadOnlyFilesystem,
                        "No writable layer",
                    ));
                }

                // If it exists already, we just proceed.
                // If it doesn't, we copy up or create it.
                if !current_top.exists() {
                    if let Some(p) = current_top.parent() {
                        let _ = fs::create_dir_all(p);
                    }
                    if found_lower_path.is_dir() {
                        // Atomic mkdir (ignore if exists)
                        let _ = fs::create_dir(&current_top);
                    } else {
                        // File copy-up
                        let target_name = current_top.file_name().unwrap_or_default();
                        let mut temp_name = std::ffi::OsString::from(".mirage_tmp.");
                        temp_name.push(target_name);
                        temp_name.push(".");
                        temp_name.push(&pid_str);

                        let temp_path = if let Some(wk) = workdir {
                            wk.host_path.join(temp_name)
                        } else {
                            let parent = current_top
                                .parent()
                                .expect("RW target must have parent for copy-up");
                            parent.join(temp_name)
                        };

                        fs::copy(&found_lower_path, &temp_path)?;
                        if let Err(e) = fs::rename(&temp_path, &current_top) {
                            // If someone else already moved it there, we are fine.
                            // If it's EXDEV, we fall back to copy.
                            if e.raw_os_error() == Some(18) {
                                // EXDEV
                                fs::copy(&temp_path, &current_top)?;
                                let _ = fs::remove_file(&temp_path);
                            } else if e.kind() == io::ErrorKind::AlreadyExists {
                                let _ = fs::remove_file(&temp_path);
                            } else {
                                // Check if target exists now (someone else won the race)
                                if !current_top.exists() {
                                    return Err(e);
                                }
                                let _ = fs::remove_file(&temp_path);
                            }
                        }
                    }
                }

                // For CopyUp, we are done. For others, we proceed to host syscall.
                Ok(ResolutionResult {
                    guest_path: original_path.to_path_buf(),
                    host_path: current_top,
                    suppress_syscall: op == FsOp::CopyUp,
                    is_virtual: false,
                })
            } else if op == FsOp::Delete {
                // Create a whiteout ONLY if it shadows a lower layer
                if let Some(filename) = current_top.file_name() {
                    let mut wh_name = std::ffi::OsString::from(".wh.");
                    wh_name.push(filename);
                    if let Some(parent) = current_top.parent() {
                        let _ = fs::create_dir_all(parent);
                        let final_wh_path = parent.join(&wh_name);

                        let mut temp_name = std::ffi::OsString::from(".mirage_tmp_wh.");
                        temp_name.push(filename);
                        temp_name.push(".");
                        temp_name.push(&pid_str);

                        let temp_path = if let Some(wk) = workdir {
                            wk.host_path.join(temp_name)
                        } else {
                            parent.join(temp_name)
                        };

                        File::create(&temp_path)?;
                        if let Err(e) = fs::rename(&temp_path, &final_wh_path) {
                            if e.raw_os_error() == Some(18) {
                                let _ = fs::copy(&temp_path, &final_wh_path);
                                let _ = fs::remove_file(&temp_path);
                            } else if e.kind() == io::ErrorKind::AlreadyExists {
                                // Someone else already created the whiteout
                                let _ = fs::remove_file(&temp_path);
                            } else {
                                // Check if target exists now
                                if !final_wh_path.exists() {
                                    return Err(e);
                                }
                                let _ = fs::remove_file(&temp_path);
                            }
                        }
                    }
                }
                Ok(ResolutionResult {
                    guest_path: original_path.to_path_buf(),
                    host_path: current_top,
                    suppress_syscall: true, // MUST suppress because host path is in RO layer
                    is_virtual: false,
                })
            } else {
                Ok(ResolutionResult {
                    guest_path: original_path.to_path_buf(),
                    host_path: found_lower_path,
                    suppress_syscall: false,
                    is_virtual: false,
                })
            }
        } else {
            // Path is fully in upper (or doesn't exist in lower).
            if op == FsOp::Write || op == FsOp::Mkdir || op == FsOp::CopyUp {
                // Check if the topmost layer is actually writable
                if upper.is_none() {
                    return Err(io::Error::new(
                        io::ErrorKind::ReadOnlyFilesystem,
                        "No writable layer",
                    ));
                }
            }

            if op == FsOp::Delete {
                // Check if it shadows lower
                if !found_lower_path.as_os_str().is_empty() {
                    // Create whiteout
                    if let Some(filename) = current_top.file_name() {
                        let mut wh_name = std::ffi::OsString::from(".wh.");
                        wh_name.push(filename);
                        if let Some(parent) = current_top.parent() {
                            // Atomic creation
                            let _ = fs::File::create(parent.join(wh_name));
                        }
                    }
                }
            }

            Ok(ResolutionResult {
                guest_path: original_path.to_path_buf(),
                host_path: current_top,
                suppress_syscall: false,
                is_virtual: false,
            })
        }
    }

    pub fn mask_path(&self, host_path: &Path) -> Option<PathBuf> {
        let mut best_match: Option<(&MountEntry, PathBuf)> = None;
        let host_path = normalize_path(host_path);

        for m in &self.mounts {
            let m_host = normalize_path(&m.host_path);
            if let Ok(rel) = host_path.strip_prefix(&m_host) {
                let guest = m.guest_path.join(rel);
                match &best_match {
                    None => best_match = Some((m, guest)),
                    Some((best_m, _))
                        if m.host_path.components().count()
                            > best_m.host_path.components().count() =>
                    {
                        best_match = Some((m, guest));
                    }
                    _ => {}
                }
            }
        }
        best_match.map(|(_, guest)| normalize_path(&guest))
    }

    pub fn get_virtual_cwd(&self, pid: Pid) -> PathBuf {
        let cwd_link = format!("/proc/{}/cwd", pid);
        if let Ok(real_cwd) = fs::read_link(cwd_link) {
            if let Some(guest) = self.mask_path(&real_cwd) {
                return guest;
            }
        }
        PathBuf::from("/")
    }

    pub fn readdir(&self, guest_path: &Path) -> io::Result<Vec<DirEntry>> {
        let span = tracing::debug_span!("readdir", path = %guest_path.display());
        let _enter = span.enter();

        let guest_path = normalize_path(guest_path);
        let mut entries = HashMap::new();
        let mut whiteouts = std::collections::HashSet::new();

        // Use dummy dev/ino for . and ..
        entries.insert(
            ".".to_string(),
            DirEntry {
                name: ".".to_string(),
                d_type: 4,
                host_dev: 0,
                host_ino: 0,
            },
        );
        entries.insert(
            "..".to_string(),
            DirEntry {
                name: "..".to_string(),
                d_type: 4,
                host_dev: 0,
                host_ino: 0,
            },
        );

        // 1. Standard readdir if exists on host
        // We must resolve the guest path to its host equivalent before reading.
        if let Ok(res) = self.resolve(&guest_path, FsOp::Read, Symlinks::Follow, None) {
            if let Ok(dir) = fs::read_dir(&res.host_path) {
                for entry in dir.flatten() {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    let ft = entry.file_type().ok();
                    let d_type = if ft.map(|f| f.is_dir()).unwrap_or(false) {
                        4
                    } else {
                        8
                    };
                    let meta = entry.metadata().ok();
                    let host_dev = meta.as_ref().map(|m| m.dev()).unwrap_or(0);
                    let host_ino = meta.as_ref().map(|m| m.ino()).unwrap_or(0);
                    entries.insert(
                        name.clone(),
                        DirEntry {
                            name,
                            d_type,
                            host_dev,
                            host_ino,
                        },
                    );
                }
            }
        }

        // 2. Overlay injection
        if let Some((prefix, stack)) = self.find_mount_stack(&guest_path) {
            let sub = guest_path.strip_prefix(&prefix).unwrap();

            // Forward iteration: Lower to Upper.
            // Later layers override earlier ones (OverlayFS behavior).
            for m in stack {
                if m.mode == MountMode::WorkDir {
                    continue;
                }

                let layer_path = m.host_path.join(sub);
                if let Ok(dir) = fs::read_dir(&layer_path) {
                    // Check for opaque marker in THIS layer
                    if layer_path.join(".wh..wh..opq").exists() {
                        // If opaque, clear previous entries from lower layers/host
                        entries.retain(|name, _| name == "." || name == "..");
                        whiteouts.clear();
                    }

                    for entry in dir.flatten() {
                        let name = entry.file_name().to_string_lossy().into_owned();
                        if name == ".wh..wh..opq" || name.starts_with(".mirage_") {
                            continue;
                        } // Hide marker and internal files from output

                        if name.starts_with(".wh.") {
                            let target = name[4..].to_string();
                            entries.remove(&target);
                            whiteouts.insert(target);
                        } else {
                            let target = name.clone();
                            // A real file in a higher layer resurrects a whiteout from a lower one
                            whiteouts.remove(&target);

                            let ft = entry.file_type().ok();
                            let d_type = if ft.map(|f| f.is_dir()).unwrap_or(false) {
                                4
                            } else {
                                8
                            };
                            let meta = entry.metadata().ok();
                            let host_dev = meta.as_ref().map(|m| m.dev()).unwrap_or(0);
                            let host_ino = meta.as_ref().map(|m| m.ino()).unwrap_or(0);
                            entries.insert(
                                target.clone(),
                                DirEntry {
                                    name: target,
                                    d_type,
                                    host_dev,
                                    host_ino,
                                },
                            );
                        }
                    }
                }
            }
        }

        // Virtual mount point appearance
        let guest_str = guest_path.to_string_lossy();
        for m in &self.mounts {
            let m_guest_str = m.guest_path.to_string_lossy();
            if m_guest_str.starts_with(guest_str.as_ref()) && m_guest_str.len() > guest_str.len() {
                let rel = m.guest_path.strip_prefix(&guest_path).unwrap();
                if let Some(comp) = rel.components().next() {
                    if let std::path::Component::Normal(c) = comp {
                        let name = c.to_string_lossy().into_owned();
                        // Virtual mount points take precedence over anything in the layers,
                        // including whiteouts. If it's a mount point, we want it to be visible.
                        if !entries.contains_key(&name) {
                            entries.insert(
                                name.clone(),
                                DirEntry {
                                    name,
                                    d_type: 4,
                                    host_dev: 0,
                                    host_ino: 0,
                                },
                            );
                        }
                    }
                }
            }
        }

        Ok(entries.into_iter().map(|(_, e)| e).collect())
    }

    pub fn rename(&self, pid: Pid, old_guest: &Path, new_guest: &Path) -> io::Result<()> {
        // 1. Resolve both paths first.
        // Resolve for old_guest with Read (we don't want to whiteout it yet!)
        let old_res = self.resolve(old_guest, FsOp::Read, Symlinks::Leave, Some(pid))?;
        // Resolve for new_guest with Write (triggers copy-up of parent if needed)
        let new_res = self.resolve(new_guest, FsOp::Write, Symlinks::Leave, Some(pid))?;

        let old_stack = self.find_mount_stack(old_guest);
        let new_stack = self.find_mount_stack(new_guest);

        // If they are in different mount stacks, return EXDEV.
        // This is critical for virtual isolation.
        if old_stack.as_ref().map(|(p, _)| p) != new_stack.as_ref().map(|(p, _)| p) {
            return Err(io::Error::from_raw_os_error(libc::EXDEV));
        }

        if old_res.is_virtual || new_res.is_virtual {
            return Err(io::Error::from_raw_os_error(libc::EACCES));
        }

        // 2. Perform the actual rename or copy-up
        let source_is_readonly = if let Some((_, stack)) = self.find_mount_stack(old_guest) {
            stack.iter().any(|m| {
                m.mode == MountMode::ReadOnly && old_res.host_path.starts_with(&m.host_path)
            })
        } else {
            false
        };

        if source_is_readonly {
            // Manual copy-up (don't move out of RO layer!)
            let meta = fs::symlink_metadata(&old_res.host_path)?;
            if meta.file_type().is_symlink() {
                let target = fs::read_link(&old_res.host_path)?;
                #[cfg(unix)]
                std::os::unix::fs::symlink(target, &new_res.host_path)?;
            } else if meta.is_dir() {
                self.copy_dir_recursive(&old_res.host_path, &new_res.host_path)?;
            } else {
                fs::copy(&old_res.host_path, &new_res.host_path)?;
            }
        } else {
            // Normal rename in Upper
            if let Err(e) = fs::rename(&old_res.host_path, &new_res.host_path) {
                // If rename failed with EXDEV (cross-device), fall back to copy
                if e.raw_os_error() == Some(18) {
                    let meta = fs::symlink_metadata(&old_res.host_path)?;
                    if meta.file_type().is_symlink() {
                        let target = fs::read_link(&old_res.host_path)?;
                        #[cfg(unix)]
                        std::os::unix::fs::symlink(target, &new_res.host_path)?;
                        let _ = fs::remove_file(&old_res.host_path);
                    } else if meta.is_dir() {
                        self.copy_dir_recursive(&old_res.host_path, &new_res.host_path)?;
                        let _ = fs::remove_dir_all(&old_res.host_path);
                    } else {
                        fs::copy(&old_res.host_path, &new_res.host_path)?;
                        let _ = fs::remove_file(&old_res.host_path);
                    }
                } else {
                    return Err(e);
                }
            }
        }

        // 3. Create whiteout for the old name if it was shadowing a lower layer
        // We call resolve with Delete to trigger whiteout creation.
        let _ = self.resolve(old_guest, FsOp::Delete, Symlinks::Leave, Some(pid))?;

        Ok(())
    }

    fn copy_dir_recursive(&self, from: &Path, to: &Path) -> io::Result<()> {
        if !to.exists() {
            fs::create_dir_all(to)?;
        }

        for entry in fs::read_dir(from)? {
            let entry = entry?;
            let file_type = entry.file_type()?;
            let dest_path = to.join(entry.file_name());

            if file_type.is_dir() {
                self.copy_dir_recursive(&entry.path(), &dest_path)?;
            } else {
                fs::copy(&entry.path(), &dest_path)?;
            }
        }

        Ok(())
    }

    /// Virtual rmdir: effectively "rm -rf" the upper layer's whiteouts for this dir,
    /// then rmdir the dir itself, then create a whiteout for the dir.
    /// Returns Ok(()) if successful, or Err(ENOTEMPTY) if real files exist.
    pub fn rmdir_virtual(&self, pid: Pid, guest_path: &Path) -> io::Result<()> {
        let span = tracing::debug_span!("rmdir_virtual", path = %guest_path.display());
        let _enter = span.enter();

        let guest_path = normalize_path(guest_path);

        // 1. Find the upper layer path
        let upper_path = if let Some(m) = self
            .mounts
            .iter()
            .find(|m| m.mode == MountMode::ReadWrite && guest_path.starts_with(&m.guest_path))
        {
            let sub = guest_path.strip_prefix(&m.guest_path).unwrap();
            m.host_path.join(sub)
        } else {
            return Err(io::Error::from_raw_os_error(libc::EACCES));
        };

        if !upper_path.exists() {
            // If it doesn't exist in upper, we can just jump to whiteout creation
            debug!(
                ?upper_path,
                "rmdir_virtual: upper path doesn't exist, skipping scan"
            );
        } else if !upper_path.is_dir() {
            debug!(?upper_path, "rmdir_virtual: upper path is not a directory");
            return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
        } else {
            // 2. Scan upper directory to fail if real files exist
            //    and collect whiteouts to delete.
            let mut whiteouts_to_delete = Vec::new();

            for entry in fs::read_dir(&upper_path)? {
                let entry = entry?;
                let name = entry.file_name().to_string_lossy().into_owned();

                if name == "." || name == ".." {
                    continue;
                }

                if name.starts_with(".wh.") {
                    // This includes standard whiteouts and .wh..wh..opq
                    whiteouts_to_delete.push(entry.path());
                } else if name.starts_with(".mirage_") {
                    // Internal transient files should also be cleaned up
                    whiteouts_to_delete.push(entry.path());
                } else {
                    // Start of non-whiteout file -> Directory not empty!
                    debug!(?name, path = ?upper_path, "rmdir_virtual: directory not empty (found real file)");
                    return Err(io::Error::from_raw_os_error(libc::ENOTEMPTY));
                }
            }

            // 3. Delete all whiteouts / internal files
            for wh in whiteouts_to_delete {
                debug!(?wh, "rmdir_virtual: cleaning up internal/whiteout file");
                fs::remove_file(wh)?;
            }

            // 4. Remove the now-empty upper directory
            debug!(path = ?upper_path, "rmdir_virtual: removing upper directory");
            if let Err(e) = fs::remove_dir(&upper_path) {
                if e.raw_os_error() == Some(libc::ENOTEMPTY) {
                    // Race condition: someone added a file between scan and remove.
                    // We return ENOTEMPTY to the guest so it can retry or fail correctly.
                    return Err(e);
                }
                return Err(e);
            }
        }

        // 5. Create whiteout for the directory itself in the parent
        // We use an atomic plant-then-reveal strategy with a unique staging name
        // to prevent race conditions during concurrent rmdir/mkdir operations.
        if let Some(parent_guest) = guest_path.parent() {
            if let Some(dirname) = guest_path.file_name() {
                let wh_name = format!(".wh.{}", dirname.to_string_lossy());
                if let Some(m) = self.mounts.iter().find(|m| {
                    m.mode == MountMode::ReadWrite && parent_guest.starts_with(&m.guest_path)
                }) {
                    let sub = parent_guest.strip_prefix(&m.guest_path).unwrap();
                    let parent_host = m.host_path.join(sub);
                    let final_wh_path = parent_host.join(wh_name);

                    // Use a unique staging name (same pattern as other VFS ops)
                    let mut staging_name = std::ffi::OsString::from(".mirage_tmp_rmdir_wh.");
                    staging_name.push(dirname);
                    staging_name.push(".");
                    staging_name.push(pid.as_raw().to_string());
                    let staging_path = parent_host.join(staging_name);

                    fs::File::create(&staging_path)?;
                    if let Err(e) = fs::rename(&staging_path, &final_wh_path) {
                        if e.raw_os_error() == Some(18) {
                            let _ = fs::copy(&staging_path, &final_wh_path);
                            let _ = fs::remove_file(&staging_path);
                        } else if e.kind() == io::ErrorKind::AlreadyExists {
                            let _ = fs::remove_file(&staging_path);
                        } else {
                            if !final_wh_path.exists() {
                                return Err(e);
                            }
                            let _ = fs::remove_file(&staging_path);
                        }
                    }
                }
            }
        }

        Ok(())
    }

    pub fn open_readdir_session(&self, pid: Pid, fd: u64, guest_path: &Path) -> io::Result<()> {
        let entries = self.readdir(guest_path)?;
        self.readdir_sessions.borrow_mut().insert(
            (pid, fd),
            ReaddirSession {
                entries,
                cursor: 0,
                current_offset: 0,
                is_exhausted: false,
            },
        );
        Ok(())
    }

    pub fn ensure_readdir_session(&self, pid: Pid, fd: u64, guest_path: &Path) -> io::Result<()> {
        if !self.readdir_sessions.borrow().contains_key(&(pid, fd)) {
            self.open_readdir_session(pid, fd, guest_path)?;
        }
        Ok(())
    }

    pub fn read_readdir_session(
        &self,
        pid: Pid,
        fd: u64,
        max_bytes: u64,
    ) -> io::Result<(Vec<u8>, bool)> {
        let mut sessions = self.readdir_sessions.borrow_mut();
        if let Some(session) = sessions.get_mut(&(pid, fd)) {
            if session.is_exhausted {
                return Ok((Vec::new(), true));
            }
            let mut buf = Vec::new();
            let mut consumed = 0;

            for entry in session.entries.iter().skip(session.cursor) {
                let mut name_bytes = entry.name.clone().into_bytes();
                name_bytes.push(0);

                let raw_reclen = 8 + 8 + 2 + 1 + name_bytes.len();
                let reclen = arch_word_align(raw_reclen);

                if (buf.len() + reclen) as u64 <= max_bytes {
                    let guest_ino = if entry.host_dev == 0 && entry.host_ino == 0 {
                        // Dummy inode for virtual entries: stable across calls
                        let mut hasher = std::collections::hash_map::DefaultHasher::new();
                        std::hash::Hasher::write(&mut hasher, entry.name.as_bytes());
                        std::hash::Hasher::finish(&hasher)
                    } else {
                        self.get_guest_inode(entry.host_dev, entry.host_ino)
                    };

                    session.current_offset += reclen as u64;

                    buf.extend_from_slice(&guest_ino.to_ne_bytes()); // d_ino
                    buf.extend_from_slice(&session.current_offset.to_ne_bytes()); // d_off
                    buf.extend_from_slice(&(reclen as u16).to_ne_bytes()); // d_reclen
                    buf.push(entry.d_type); // d_type
                    buf.extend_from_slice(&name_bytes); // d_name

                    let current_len = buf.len();
                    buf.resize(arch_word_align(current_len), 0);

                    consumed += 1;
                } else {
                    if buf.is_empty() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "Buffer too small",
                        ));
                    }
                    break;
                }
            }

            session.cursor += consumed;
            if session.cursor >= session.entries.len() {
                session.is_exhausted = true;
            }
            let is_empty = buf.is_empty();
            Ok((buf, is_empty && session.is_exhausted))
        } else {
            Ok((Vec::new(), true))
        }
    }

    pub fn close_readdir_session(&self, pid: Pid, fd: u64) {
        self.readdir_sessions.borrow_mut().remove(&(pid, fd));
    }

    pub fn close_all_sessions_for_pid(&self, pid: Pid) {
        self.readdir_sessions
            .borrow_mut()
            .retain(|(p, _), _| *p != pid);
    }
}

fn sub_path_slice(components: &[&std::ffi::OsStr]) -> PathBuf {
    let mut p = PathBuf::new();
    for c in components {
        p.push(c);
    }
    p
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_vfs_transparent_passthrough() -> io::Result<()> {
        let vfs = VFS::new();
        let res = vfs.resolve(Path::new("/etc/passwd"), FsOp::Read, Symlinks::Leave, None)?;
        assert_eq!(res.host_path, PathBuf::from("/etc/passwd"));
        Ok(())
    }

    #[test]
    fn test_vfs_virtual_appearance() -> io::Result<()> {
        let mut vfs = VFS::new();
        let host_dir = TempDir::new()?;
        vfs.add_mount(
            host_dir.path().to_path_buf(),
            PathBuf::from("/work/mount"),
            MountMode::ReadOnly,
            None,
        );

        // /work should virtually exist
        let res = vfs.resolve(Path::new("/work"), FsOp::Read, Symlinks::Leave, None)?;
        assert!(res.is_virtual);

        // readdir on / should see work
        let entries = vfs.readdir(Path::new("/"))?;
        let names: std::collections::HashSet<_> = entries.into_iter().map(|e| e.name).collect();
        assert!(names.contains("work"));

        // readdir on /work should see mount
        let entries2 = vfs.readdir(Path::new("/work"))?;
        let names2: std::collections::HashSet<_> = entries2.into_iter().map(|e| e.name).collect();
        assert!(names2.contains("mount"));

        Ok(())
    }

    #[test]
    fn test_vfs_file_binding_safety() -> io::Result<()> {
        let mut vfs = VFS::new();
        let tmp = TempDir::new()?;
        let host_file = tmp.path().join("file.txt");
        File::create(&host_file)?;
        vfs.add_mount(
            host_file.clone(),
            PathBuf::from("/passwd"),
            MountMode::ReadOnly,
            None,
        );

        // Exact match
        let res = vfs.resolve(Path::new("/passwd"), FsOp::Read, Symlinks::Leave, None)?;
        assert_eq!(res.host_path, host_file);

        // Sub-path should fail
        let res_sub = vfs.resolve(
            Path::new("/passwd/shadow"),
            FsOp::Read,
            Symlinks::Leave,
            None,
        );
        assert!(res_sub.is_err());
        Ok(())
    }

    #[test]
    fn test_vfs_delta_root() -> io::Result<()> {
        let mut vfs = VFS::new();
        let jail = TempDir::new()?;
        let delta = TempDir::new()?;

        fs::write(jail.path().join("existing.txt"), "jail")?;
        vfs.add_mount(
            jail.path().to_path_buf(),
            PathBuf::from("/"),
            MountMode::ReadOnly,
            None,
        );
        vfs.add_mount(
            delta.path().to_path_buf(),
            PathBuf::from("/"),
            MountMode::ReadWrite,
            None,
        );

        // 1. Read existing from jail
        let res = vfs.resolve(
            Path::new("/existing.txt"),
            FsOp::Read,
            Symlinks::Leave,
            None,
        )?;
        assert_eq!(res.host_path, jail.path().join("existing.txt"));

        // 2. Write (Copy-up) to delta
        let res_w = vfs.resolve(
            Path::new("/existing.txt"),
            FsOp::Write,
            Symlinks::Leave,
            None,
        )?;
        assert_eq!(res_w.host_path, delta.path().join("existing.txt"));
        assert!(delta.path().join("existing.txt").exists());

        // 3. New file in delta
        let res_new = vfs.resolve(Path::new("/new.txt"), FsOp::Write, Symlinks::Leave, None)?;
        assert_eq!(res_new.host_path, delta.path().join("new.txt"));

        Ok(())
    }

    #[test]
    fn test_vfs_nested_ro_rw() -> io::Result<()> {
        let mut vfs = VFS::new();
        let low = TempDir::new()?;
        let sub = TempDir::new()?;

        vfs.add_mount(
            low.path().to_path_buf(),
            PathBuf::from("/work"),
            MountMode::ReadOnly,
            None,
        );
        vfs.add_mount(
            sub.path().to_path_buf(),
            PathBuf::from("/work/sub"),
            MountMode::ReadWrite,
            None,
        );

        // 1. Read from RO parent
        let res1 = vfs.resolve(
            Path::new("/work/base.txt"),
            FsOp::Read,
            Symlinks::Leave,
            None,
        )?;
        assert_eq!(res1.host_path, low.path().join("base.txt"));

        let res_fail = vfs.resolve(
            Path::new("/work/new.txt"),
            FsOp::Write,
            Symlinks::Leave,
            None,
        );
        assert!(res_fail.is_err()); // Parent is RO

        // 2. Write to RW child
        let res2 = vfs.resolve(
            Path::new("/work/sub/new.txt"),
            FsOp::Write,
            Symlinks::Leave,
            None,
        )?;
        assert_eq!(res2.host_path, sub.path().join("new.txt"));

        Ok(())
    }

    #[test]
    fn test_vfs_multi_lower_overlay() -> io::Result<()> {
        let mut vfs = VFS::new();
        let low1 = TempDir::new()?;
        let low2 = TempDir::new()?;
        let up = TempDir::new()?;

        fs::write(low1.path().join("f1.txt"), "1")?;
        fs::write(low2.path().join("f2.txt"), "2")?;

        vfs.add_mount(
            low1.path().to_path_buf(),
            PathBuf::from("/work"),
            MountMode::ReadOnly,
            None,
        );
        vfs.add_mount(
            low2.path().to_path_buf(),
            PathBuf::from("/work"),
            MountMode::ReadOnly,
            None,
        );
        vfs.add_mount(
            up.path().to_path_buf(),
            PathBuf::from("/work"),
            MountMode::ReadWrite,
            None,
        );

        // Should see both files (low1 has priority if same name, but here distinct)
        let res1 = vfs.resolve(Path::new("/work/f1.txt"), FsOp::Read, Symlinks::Leave, None)?;
        assert_eq!(res1.host_path, low1.path().join("f1.txt"));

        let res2 = vfs.resolve(Path::new("/work/f2.txt"), FsOp::Read, Symlinks::Leave, None)?;
        assert_eq!(res2.host_path, low2.path().join("f2.txt"));

        // Copy up of f2 should go to up
        let res_up = vfs.resolve(
            Path::new("/work/f2.txt"),
            FsOp::Write,
            Symlinks::Leave,
            None,
        )?;
        assert_eq!(res_up.host_path, up.path().join("f2.txt"));

        Ok(())
    }

    #[test]
    fn test_vfs_atomic_copy_up_wk() -> io::Result<()> {
        let mut vfs = VFS::new();
        let low = TempDir::new()?;
        let up = TempDir::new()?;
        let wk = TempDir::new()?;

        fs::write(low.path().join("big.txt"), "data")?;

        vfs.add_mount(
            low.path().to_path_buf(),
            PathBuf::from("/work"),
            MountMode::ReadOnly,
            None,
        );
        vfs.add_mount(
            up.path().to_path_buf(),
            PathBuf::from("/work"),
            MountMode::ReadWrite,
            None,
        );
        vfs.add_mount(
            wk.path().to_path_buf(),
            PathBuf::from("/work"),
            MountMode::WorkDir,
            None,
        );

        let res = vfs.resolve(
            Path::new("/work/big.txt"),
            FsOp::Write,
            Symlinks::Leave,
            None,
        )?;
        assert_eq!(res.host_path, up.path().join("big.txt"));

        Ok(())
    }

    #[test]
    fn test_vfs_scenario_whiteout() -> io::Result<()> {
        let mut vfs = VFS::new();
        let low = TempDir::new()?;
        let up = TempDir::new()?;

        fs::write(low.path().join("dead.txt"), "ghost")?;
        vfs.add_mount(
            low.path().to_path_buf(),
            PathBuf::from("/work"),
            MountMode::ReadOnly,
            None,
        );
        vfs.add_mount(
            up.path().to_path_buf(),
            PathBuf::from("/work"),
            MountMode::ReadWrite,
            None,
        );

        // 1. Delete the file
        let res = vfs.resolve(
            Path::new("/work/dead.txt"),
            FsOp::Delete,
            Symlinks::Leave,
            None,
        )?;
        assert!(res.suppress_syscall);
        assert!(up.path().join(".wh.dead.txt").exists());

        // 2. Read should now fail
        let res_read = vfs.resolve(
            Path::new("/work/dead.txt"),
            FsOp::Read,
            Symlinks::Leave,
            None,
        );
        assert!(res_read.is_err());

        // 3. readdir should not show it
        let entries = vfs.readdir(Path::new("/work"))?;
        let names: std::collections::HashSet<_> = entries.into_iter().map(|e| e.name).collect();
        assert!(!names.contains("dead.txt"));
        Ok(())
    }

    #[test]
    fn test_vfs_relative_mount_normalization() -> io::Result<()> {
        let mut vfs = VFS::new();
        let host = TempDir::new()?;
        // Simulation of main.rs logic
        let guest_rel = PathBuf::from("work/rel");
        let guest_abs = PathBuf::from("/home/user").join(guest_rel);

        vfs.add_mount(
            host.path().to_path_buf(),
            guest_abs.clone(),
            MountMode::ReadOnly,
            None,
        );

        let res = vfs.resolve(
            Path::new("/home/user/work/rel/file.txt"),
            FsOp::Read,
            Symlinks::Leave,
            None,
        )?;
        assert_eq!(res.host_path, host.path().join("file.txt"));
        Ok(())
    }

    #[test]
    fn test_vfs_scenario_mixed_hierarchy() -> io::Result<()> {
        let mut vfs = VFS::new();
        let host_root = TempDir::new()?;
        let host_etc = TempDir::new()?;

        fs::write(host_root.path().join("app.bin"), "bin")?;
        fs::write(host_etc.path().join("config"), "cfg")?;

        // -b host_root:/work:ro -b host_etc:/work/etc:rw
        vfs.add_mount(
            host_root.path().to_path_buf(),
            PathBuf::from("/work"),
            MountMode::ReadOnly,
            None,
        );
        vfs.add_mount(
            host_etc.path().to_path_buf(),
            PathBuf::from("/work/etc"),
            MountMode::ReadWrite,
            None,
        );

        // 1. App should be in /work (RO)
        let res1 = vfs.resolve(
            Path::new("/work/app.bin"),
            FsOp::Read,
            Symlinks::Leave,
            None,
        )?;
        assert_eq!(res1.host_path, host_root.path().join("app.bin"));

        // 2. Config should be in /work/etc (RW)
        let res2 = vfs.resolve(
            Path::new("/work/etc/config"),
            FsOp::Read,
            Symlinks::Leave,
            None,
        )?;
        assert_eq!(res2.host_path, host_etc.path().join("config"));

        // 3. Write to /work/etc works
        let res_w = vfs.resolve(
            Path::new("/work/etc/new.log"),
            FsOp::Write,
            Symlinks::Leave,
            None,
        )?;
        assert_eq!(res_w.host_path, host_etc.path().join("new.log"));

        // 4. Write to /work fails
        let res_fail = vfs.resolve(Path::new("/work/oops"), FsOp::Write, Symlinks::Leave, None);
        assert!(res_fail.is_err());

        Ok(())
    }

    #[test]
    fn test_vfs_scenario_delta_root_multi() -> io::Result<()> {
        let mut vfs = VFS::new();
        let jail = TempDir::new()?;
        let delta = TempDir::new()?;

        vfs.add_mount(
            jail.path().to_path_buf(),
            PathBuf::from("/"),
            MountMode::ReadOnly,
            None,
        );
        vfs.add_mount(
            delta.path().to_path_buf(),
            PathBuf::from("/"),
            MountMode::ReadWrite,
            None,
        );

        // Scenario: mirage -b jail:/:ro -b delta:/:rw
        let res = vfs.resolve(Path::new("/new_file"), FsOp::Write, Symlinks::Leave, None)?;
        assert_eq!(res.host_path, delta.path().join("new_file"));
        Ok(())
    }

    #[test]
    fn test_vfs_transparent_relative_mount() -> io::Result<()> {
        let mut vfs = VFS::new();
        let host_src = TempDir::new()?;

        // Scenario: mirage -b src:./work:ro
        // Initial guest CWD: /home/user (inherited)
        let guest_initial_cwd = PathBuf::from("/home/user");
        let guest_target = guest_initial_cwd.join("work");

        vfs.add_mount(
            host_src.path().to_path_buf(),
            guest_target.clone(),
            MountMode::ReadOnly,
            None,
        );

        // Guest is at /home/user, does 'ls work'
        // resolve("work") with pid contextual CWD
        let _res = vfs.resolve(
            Path::new("work/file.txt"),
            FsOp::Read,
            Symlinks::Leave,
            None,
        )?; // Contextless default is /
            // Wait, if no pid, resolve uses / as base.
            // Let's simulate pid context

        // We'll mock mask_path/get_virtual_cwd behavior in a real run,
        // but here we just check if the absolute resolution works.
        let res_abs = vfs.resolve(
            &guest_target.join("file.txt"),
            FsOp::Read,
            Symlinks::Leave,
            None,
        )?;
        assert_eq!(res_abs.host_path, host_src.path().join("file.txt"));

        Ok(())
    }

    #[test]
    fn test_vfs_cli_precedence() -> io::Result<()> {
        let mut vfs = VFS::new();
        let low1 = TempDir::new()?;
        let low2 = TempDir::new()?;

        fs::write(low1.path().join("precedence.txt"), "first")?;
        fs::write(low2.path().join("precedence.txt"), "second")?;

        // mirage -b low1:/work:ro -b low2:/work:ro
        vfs.add_mount(
            low1.path().to_path_buf(),
            PathBuf::from("/work"),
            MountMode::ReadOnly,
            None,
        );
        vfs.add_mount(
            low2.path().to_path_buf(),
            PathBuf::from("/work"),
            MountMode::ReadOnly,
            None,
        );

        let res = vfs.resolve(
            Path::new("/work/precedence.txt"),
            FsOp::Read,
            Symlinks::Leave,
            None,
        )?;

        // "second" should win because it was specified last
        assert_eq!(res.host_path, low2.path().join("precedence.txt"));

        Ok(())
    }

    #[test]
    fn test_vfs_atomic_copy_up_no_wk() -> io::Result<()> {
        let mut vfs = VFS::new();
        let low = TempDir::new()?;
        let up = TempDir::new()?;

        fs::write(low.path().join("base.txt"), "data")?;
        vfs.add_mount(
            low.path().to_path_buf(),
            PathBuf::from("/work"),
            MountMode::ReadOnly,
            None,
        );
        vfs.add_mount(
            up.path().to_path_buf(),
            PathBuf::from("/work"),
            MountMode::ReadWrite,
            None,
        );

        // This should trigger the "sister-file" logic because no 'wk' is mounted
        let res = vfs.resolve(
            Path::new("/work/base.txt"),
            FsOp::Write,
            Symlinks::Leave,
            None,
        )?;
        assert_eq!(res.host_path, up.path().join("base.txt"));
        assert!(up.path().join("base.txt").exists());

        Ok(())
    }

    #[test]
    fn test_vfs_deep_nested_whiteout() -> io::Result<()> {
        let mut vfs = VFS::new();
        let low = TempDir::new()?;
        let up = TempDir::new()?;

        // 1. Create a deep structure in lower
        let deep_path = low.path().join("a/b/c");
        fs::create_dir_all(&deep_path)?;
        fs::write(deep_path.join("file.txt"), "hidden")?;

        vfs.add_mount(
            low.path().to_path_buf(),
            PathBuf::from("/work"),
            MountMode::ReadOnly,
            None,
        );
        vfs.add_mount(
            up.path().to_path_buf(),
            PathBuf::from("/work"),
            MountMode::ReadWrite,
            None,
        );

        // 2. Whiteout the middle directory 'b'
        // This simulates: 'rm -rf /work/a/b'
        let res_del = vfs.resolve(Path::new("/work/a/b"), FsOp::Delete, Symlinks::Leave, None)?;
        assert!(res_del.suppress_syscall);
        assert!(up.path().join("a/.wh.b").exists());

        // 3. Resolve the deep file. It should return NotFound because 'b' is whited out.
        let res_file = vfs.resolve(
            Path::new("/work/a/b/c/file.txt"),
            FsOp::Read,
            Symlinks::Leave,
            None,
        );
        assert!(res_file.is_err());
        assert_eq!(res_file.unwrap_err().kind(), io::ErrorKind::NotFound);

        // 4. readdir on 'a' should NOT see 'b'
        let entries = vfs.readdir(Path::new("/work/a"))?;
        let names: std::collections::HashSet<_> = entries.into_iter().map(|e| e.name).collect();
        assert!(!names.contains("b"));

        Ok(())
    }

    #[test]
    fn test_vfs_whiteout_resurrection() -> io::Result<()> {
        let mut vfs = VFS::new();
        let low = TempDir::new()?;
        let up = TempDir::new()?;

        fs::write(low.path().join("ghost.txt"), "I am old")?;
        vfs.add_mount(
            low.path().to_path_buf(),
            PathBuf::from("/work"),
            MountMode::ReadOnly,
            None,
        );
        vfs.add_mount(
            up.path().to_path_buf(),
            PathBuf::from("/work"),
            MountMode::ReadWrite,
            None,
        );

        // 1. Delete it
        vfs.resolve(
            Path::new("/work/ghost.txt"),
            FsOp::Delete,
            Symlinks::Leave,
            None,
        )?;
        assert!(up.path().join(".wh.ghost.txt").exists());

        // 2. Resurrection: open for Write
        let res = vfs.resolve(
            Path::new("/work/ghost.txt"),
            FsOp::Write,
            Symlinks::Leave,
            None,
        )?;

        // 3. Marker should be gone
        assert!(
            !up.path().join(".wh.ghost.txt").exists(),
            "Whiteout marker must be cleared on resurrection"
        );
        assert_eq!(res.host_path, up.path().join("ghost.txt"));

        Ok(())
    }

    #[test]
    fn test_vfs_recursive_directory_rename() -> io::Result<()> {
        let mut vfs = VFS::new();
        let low = TempDir::new()?;
        let up = TempDir::new()?;

        let src_dir = low.path().join("source_dir");
        fs::create_dir(&src_dir)?;
        fs::write(src_dir.join("a.txt"), "A")?;
        fs::write(src_dir.join("b.txt"), "B")?;

        vfs.add_mount(
            low.path().to_path_buf(),
            PathBuf::from("/work"),
            MountMode::ReadOnly,
            None,
        );
        vfs.add_mount(
            up.path().to_path_buf(),
            PathBuf::from("/work"),
            MountMode::ReadWrite,
            None,
        );

        // Rename across virtual namespace
        vfs.rename(
            Pid::from_raw(1),
            Path::new("/work/source_dir"),
            Path::new("/work/target_dir"),
        )?;

        // Verify target content
        let target_path = up.path().join("target_dir");
        assert!(target_path.exists());
        assert_eq!(fs::read_to_string(target_path.join("a.txt"))?, "A");
        assert_eq!(fs::read_to_string(target_path.join("b.txt"))?, "B");

        // Verify source whiteout
        assert!(up.path().join(".wh.source_dir").exists());

        Ok(())
    }

    #[test]
    fn test_vfs_relative_symlink_move() -> io::Result<()> {
        let mut vfs = VFS::new();
        let low = TempDir::new()?;
        let up = TempDir::new()?;

        let link_src = low.path().join("my_link");
        #[cfg(unix)]
        std::os::unix::fs::symlink("../outside_dir/target.txt", &link_src)?;

        vfs.add_mount(
            low.path().to_path_buf(),
            PathBuf::from("/work"),
            MountMode::ReadOnly,
            None,
        );
        vfs.add_mount(
            up.path().to_path_buf(),
            PathBuf::from("/work"),
            MountMode::ReadWrite,
            None,
        );

        // 1. Create target parent directory first
        let res_dir = vfs.resolve(
            Path::new("/work/new_dir"),
            FsOp::Mkdir,
            Symlinks::Leave,
            None,
        )?;
        fs::create_dir_all(res_dir.host_path)?;

        // 2. Move the link to a new virtual location
        vfs.rename(
            Pid::from_raw(1),
            Path::new("/work/my_link"),
            Path::new("/work/new_dir/link_copy"),
        )?;

        // Verify that the link target is PRESERVED exactly (Standard Unix behavior)
        let final_path = up.path().join("new_dir/link_copy");
        assert!(final_path.is_symlink());
        let target = fs::read_link(final_path)?;
        assert_eq!(target, PathBuf::from("../outside_dir/target.txt"));

        Ok(())
    }

    #[test]
    fn test_vfs_rename_exdev() -> io::Result<()> {
        let mut vfs = VFS::new();
        let h1 = TempDir::new()?;
        let h2 = TempDir::new()?;

        fs::write(h1.path().join("a.txt"), "A")?;

        vfs.add_mount(
            h1.path().to_path_buf(),
            PathBuf::from("/a"),
            MountMode::ReadWrite,
            None,
        );
        vfs.add_mount(
            h2.path().to_path_buf(),
            PathBuf::from("/b"),
            MountMode::ReadWrite,
            None,
        );

        let res = vfs.rename(
            Pid::from_raw(1),
            Path::new("/a/a.txt"),
            Path::new("/b/a.txt"),
        );
        assert!(res.is_err());
        assert_eq!(res.unwrap_err().raw_os_error(), Some(18)); // EXDEV

        Ok(())
    }

    #[test]
    fn test_vfs_opaque_directory_resurrection() -> io::Result<()> {
        let mut vfs = VFS::new();
        let low = TempDir::new()?;
        let up = TempDir::new()?;

        // 1. Setup: lower/dir/ghost.txt
        let lower_dir = low.path().join("dir");
        fs::create_dir(&lower_dir)?;
        fs::write(lower_dir.join("ghost.txt"), "I should disappear")?;

        vfs.add_mount(
            low.path().to_path_buf(),
            PathBuf::from("/work"),
            MountMode::ReadOnly,
            None,
        );
        vfs.add_mount(
            up.path().to_path_buf(),
            PathBuf::from("/work"),
            MountMode::ReadWrite,
            None,
        );

        // 2. Delete 'dir' (creates whiteout)
        vfs.resolve(Path::new("/work/dir"), FsOp::Delete, Symlinks::Leave, None)?;
        assert!(up.path().join(".wh.dir").exists());

        // 3. Recreate 'dir' (should resolve whiteout -> create opaque dir)
        vfs.resolve(Path::new("/work/dir"), FsOp::Mkdir, Symlinks::Leave, None)?;

        // 4. Verify Opaque Marker exists
        assert!(
            up.path().join("dir").join(".wh..wh..opq").exists(),
            "Opaque marker missing!"
        );

        // 5. Verify Content is hidden (Ghosting prevention)
        let entries = vfs.readdir(Path::new("/work/dir"))?;
        let names: std::collections::HashSet<_> = entries.into_iter().map(|e| e.name).collect();
        assert!(
            !names.contains("ghost.txt"),
            "Ghost file leaked through opaque directory!"
        );
        assert!(names.contains("."), "Dot missing");

        // 6. Verify Whiteout is gone
        assert!(
            !up.path().join(".wh.dir").exists(),
            "Whiteout file should be gone"
        );

        Ok(())
    }

    #[test]
    fn test_destructo_long_name_overflow() -> io::Result<()> {
        let mut vfs = VFS::new();
        let jail = TempDir::new()?;
        let lower = TempDir::new()?;
        let upper = TempDir::new()?;

        vfs.add_mount(
            jail.path().to_path_buf(),
            PathBuf::from("/"),
            MountMode::ReadOnly,
            None,
        );
        vfs.add_mount(
            lower.path().to_path_buf(),
            PathBuf::from("/work"),
            MountMode::ReadOnly,
            None,
        );
        vfs.add_mount(
            upper.path().to_path_buf(),
            PathBuf::from("/work"),
            MountMode::ReadWrite,
            None,
        );

        File::create(lower.path().join("a"))?; // 1 byte name
        vfs.open_readdir_session(Pid::from_raw(1), 1, Path::new("/work"))?;

        // Header(19) + "a\0"(2) = 21 -> Aligned 24 (8-byte) or 32 (16-byte).
        // "." and ".." are also there!
        // "." -> 19 + 2 = 21
        // ".." -> 19 + 3 = 22
        // "a" -> 19 + 2 = 21
        let expected_size = arch_word_align(21) + arch_word_align(22) + arch_word_align(21);

        let (buf, _) = vfs.read_readdir_session(Pid::from_raw(1), 1, 1024).unwrap();
        assert_eq!(buf.len(), expected_size, "Should have 3 entries (., .., a)");

        #[cfg(not(target_arch = "aarch64"))]
        assert_eq!(buf.len() % 8, 0, "Buffer MUST be 8-byte aligned");
        #[cfg(target_arch = "aarch64")]
        assert_eq!(buf.len() % 16, 0, "Buffer MUST be 16-byte aligned");

        // Check alignment of individual entries
        let reclen1 = u16::from_ne_bytes([buf[16], buf[17]]);
        let reclen_val = arch_word_align(21) as u16;
        assert_eq!(reclen1, reclen_val);
        Ok(())
    }

    #[test]
    fn test_destructo_buffer_torture_too_small() -> io::Result<()> {
        let mut vfs = VFS::new();
        let jail = TempDir::new()?;
        let lower = TempDir::new()?;
        let upper = TempDir::new()?;

        vfs.add_mount(
            jail.path().to_path_buf(),
            PathBuf::from("/"),
            MountMode::ReadOnly,
            None,
        );
        vfs.add_mount(
            lower.path().to_path_buf(),
            PathBuf::from("/work"),
            MountMode::ReadOnly,
            None,
        );
        vfs.add_mount(
            upper.path().to_path_buf(),
            PathBuf::from("/work"),
            MountMode::ReadWrite,
            None,
        );

        File::create(lower.path().join("long_filename_to_test_limits.txt"))?;
        vfs.open_readdir_session(Pid::from_raw(1), 1, Path::new("/work"))?;

        // Attack: Pass a buffer size of 1 byte.
        // Our logic now returns Err!
        let res = vfs.read_readdir_session(Pid::from_raw(1), 1, 1);

        assert!(res.is_err());
        assert_eq!(res.unwrap_err().kind(), io::ErrorKind::InvalidInput);
        Ok(())
    }

    #[test]
    fn test_destructo_symlink_wormhole() -> io::Result<()> {
        let mut vfs = VFS::new();
        let jail = TempDir::new()?;
        let lower = TempDir::new()?;
        let upper = TempDir::new()?;

        vfs.add_mount(
            jail.path().to_path_buf(),
            PathBuf::from("/"),
            MountMode::ReadOnly,
            None,
        );
        vfs.add_mount(
            lower.path().to_path_buf(),
            PathBuf::from("/work"),
            MountMode::ReadOnly,
            None,
        );
        vfs.add_mount(
            upper.path().to_path_buf(),
            PathBuf::from("/work"),
            MountMode::ReadWrite,
            None,
        );

        // Escape attempt: symlink in lower pointing to host root
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("/etc/passwd", lower.path().join("escape"))?;
            // Create intermediate directory so resolution doesn't fail with NotFound
            fs::create_dir(jail.path().join("etc"))?;
        }

        // resolve should NOT return /etc/passwd on the host.
        // It should resolve iteratively: /work/escape -> /etc/passwd (guest) -> jail/etc/passwd (host)
        let res = vfs.resolve(
            Path::new("/work/escape"),
            FsOp::Read,
            Symlinks::Follow,
            None,
        )?;

        // Since we mounted 'jail' at '/', it should map to jail/etc/passwd
        let expected = jail.path().join("etc/passwd");
        // Note: 'expected' won't exist physically unless we create it, so we check path string logic.
        assert_eq!(
            res.host_path, expected,
            "WORMHOLE DETECTED! Resovled path escaped jail: {:?}",
            res.host_path
        );
        Ok(())
    }

    #[test]
    fn test_destructo_infinite_symlink_loop() -> io::Result<()> {
        let mut vfs = VFS::new();
        let jail = TempDir::new()?;
        let lower = TempDir::new()?;

        vfs.add_mount(
            jail.path().to_path_buf(),
            PathBuf::from("/"),
            MountMode::ReadOnly,
            None,
        );
        vfs.add_mount(
            lower.path().to_path_buf(),
            PathBuf::from("/work"),
            MountMode::ReadOnly,
            None,
        );

        // Cycle: a -> b, b -> a
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("/work/b", lower.path().join("a"))?;
            std::os::unix::fs::symlink("/work/a", lower.path().join("b"))?;
        }

        // Wait, loop limit is 40.
        let res = vfs.resolve(Path::new("/work/a"), FsOp::Read, Symlinks::Follow, None);
        assert!(res.is_err(), "Infinite loop should trigger an error");

        let err_str = res.unwrap_err().to_string();
        assert!(err_str.contains("exceeded") || err_str.contains("Too many"));
        Ok(())
    }

    #[test]
    fn test_destructo_null_byte_injection() -> io::Result<()> {
        let mut vfs = VFS::new();
        let jail = TempDir::new()?;
        let lower = TempDir::new()?;

        vfs.add_mount(
            jail.path().to_path_buf(),
            PathBuf::from("/"),
            MountMode::ReadOnly,
            None,
        );
        vfs.add_mount(
            lower.path().to_path_buf(),
            PathBuf::from("/work"),
            MountMode::ReadOnly,
            None,
        );

        // Rust Path handles null bytes but OS might not.
        // Our resolve shouldn't choke or let it pass if unsafe.
        let evil_path = Path::new("/work/base.txt\0/etc/passwd");
        let res = vfs.resolve(evil_path, FsOp::Read, Symlinks::Follow, None);

        if let Ok(r) = res {
            // If it resolved, it better be inside the jail
            assert!(
                r.host_path.starts_with(jail.path()) || r.host_path.starts_with(lower.path()),
                "Resolved path escaped jail via null injection: {:?}",
                r.host_path
            );
        }
        Ok(())
    }

    #[test]
    fn test_destructo_depth_charge() -> io::Result<()> {
        let mut vfs = VFS::new();
        let jail = TempDir::new()?;

        vfs.add_mount(
            jail.path().to_path_buf(),
            PathBuf::from("/"),
            MountMode::ReadOnly,
            None,
        );

        let mut deep_path = PathBuf::from("/work");
        let mut host_deep = jail.path().join("work");
        fs::create_dir_all(&host_deep)?;

        for _ in 0..100 {
            deep_path.push("a");
            host_deep.push("a");
            fs::create_dir(&host_deep)?;
        }

        let res = vfs.resolve(&deep_path, FsOp::Read, Symlinks::Follow, None);
        assert!(
            res.is_ok(),
            "Iterative VFS should handle deep paths without crashing"
        );
        Ok(())
    }

    #[test]
    fn test_mask_path_prefix_safety() {
        let mut vfs = VFS::new();
        vfs.add_mount(
            PathBuf::from("/host/work"),
            PathBuf::from("/work"),
            MountMode::ReadOnly,
            None,
        );

        // Exact match
        assert_eq!(
            vfs.mask_path(Path::new("/host/work")),
            Some(PathBuf::from("/work"))
        );
        // Sub-path match
        assert_eq!(
            vfs.mask_path(Path::new("/host/work/file")),
            Some(PathBuf::from("/work/file"))
        );
        // Sibling path match (prefix but not component boundary) - SHOULD BE NONE
        assert_eq!(
            vfs.mask_path(Path::new("/host/workspace")),
            None,
            "Should not match partial component prefix '/host/work' to '/host/workspace'"
        );
    }

    #[test]
    fn test_mask_path_best_match() {
        let mut vfs = VFS::new();
        vfs.add_mount(
            PathBuf::from("/host"),
            PathBuf::from("/"),
            MountMode::ReadOnly,
            None,
        );
        vfs.add_mount(
            PathBuf::from("/host/sub"),
            PathBuf::from("/sub"),
            MountMode::ReadOnly,
            None,
        );

        // Should pick /host/sub mapping over /host mapping
        assert_eq!(
            vfs.mask_path(Path::new("/host/sub/file")),
            Some(PathBuf::from("/sub/file"))
        );
    }

    #[test]
    fn test_vfs_rename_ro_security() -> io::Result<()> {
        let mut vfs = VFS::new();
        let jail = TempDir::new()?;
        let work = TempDir::new()?;

        // Source is in a RO mount
        vfs.add_mount(
            jail.path().to_path_buf(),
            PathBuf::from("/"),
            MountMode::ReadOnly,
            None,
        );
        // Target is ALSO in a RO mount
        vfs.add_mount(
            work.path().to_path_buf(),
            PathBuf::from("/work"),
            MountMode::ReadOnly,
            None,
        );

        fs::write(jail.path().join("src.txt"), "hello")?;

        // This should fail because the target resolves to a RO mount with no upper layer
        let res = vfs.rename(
            Pid::from_raw(1),
            Path::new("/src.txt"),
            Path::new("/work/dst.txt"),
        );
        assert!(res.is_err(), "Rename to RO mount should fail");
        assert_eq!(
            res.unwrap_err().kind(),
            io::ErrorKind::ReadOnlyFilesystem,
            "Should return ReadOnlyFilesystem"
        );

        Ok(())
    }

    #[test]
    fn test_destructo_symlink_depth_limit() -> io::Result<()> {
        let mut vfs = VFS::new();
        let jail = TempDir::new()?;
        vfs.add_mount(
            jail.path().to_path_buf(),
            PathBuf::from("/"),
            MountMode::ReadWrite,
            None,
        );

        // Create a chain of 41 symlinks: link40 -> link39 -> ... -> link0 -> target
        fs::write(jail.path().join("target"), "goal")?;
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("target", jail.path().join("link0"))?;
            for i in 1..=40 {
                std::os::unix::fs::symlink(
                    format!("link{}", i - 1),
                    jail.path().join(format!("link{}", i)),
                )?;
            }
        }

        let res = vfs.resolve(Path::new("/link40"), FsOp::Read, Symlinks::Follow, None);
        assert!(res.is_err());
        assert_eq!(res.unwrap_err().raw_os_error(), Some(libc::ELOOP));

        Ok(())
    }

    #[test]
    fn test_destructo_path_length_limit() -> io::Result<()> {
        let vfs = VFS::new();
        let mut long_name = String::new();
        for _ in 0..4097 {
            long_name.push('a');
        }
        let res = vfs.resolve(Path::new(&long_name), FsOp::Read, Symlinks::Follow, None);
        assert!(res.is_err());
        assert_eq!(res.unwrap_err().raw_os_error(), Some(libc::ENAMETOOLONG));
        Ok(())
    }

    #[test]
    fn test_vfs_readdir_opaque_clearing() -> io::Result<()> {
        let mut vfs = VFS::new();
        let low = TempDir::new()?;
        let up = TempDir::new()?;

        // Lower: file1, file2
        fs::write(low.path().join("file1"), "1")?;
        fs::write(low.path().join("file2"), "2")?;

        // Upper: .wh..wh..opq, file3
        fs::write(up.path().join(".wh..wh..opq"), "")?;
        fs::write(up.path().join("file3"), "3")?;

        vfs.add_mount(
            low.path().to_path_buf(),
            PathBuf::from("/work"),
            MountMode::ReadOnly,
            None,
        );
        vfs.add_mount(
            up.path().to_path_buf(),
            PathBuf::from("/work"),
            MountMode::ReadWrite,
            None,
        );

        let entries = vfs.readdir(Path::new("/work"))?;
        let names: std::collections::HashSet<_> = entries.into_iter().map(|e| e.name).collect();

        assert!(names.contains("file3"));
        assert!(!names.contains("file1"));
        assert!(!names.contains("file2"));
        assert!(names.contains("."));
        assert!(names.contains(".."));

        Ok(())
    }

    #[test]
    fn test_vfs_mask_path_overlapping() {
        let mut vfs = VFS::new();
        vfs.add_mount(
            PathBuf::from("/host/a"),
            PathBuf::from("/guest/a"),
            MountMode::ReadOnly,
            None,
        );
        vfs.add_mount(
            PathBuf::from("/host/a/b"),
            PathBuf::from("/guest/a/b"),
            MountMode::ReadOnly,
            None,
        );

        // Should pick the longest host prefix
        assert_eq!(
            vfs.mask_path(Path::new("/host/a/b/c")),
            Some(PathBuf::from("/guest/a/b/c"))
        );
        assert_eq!(
            vfs.mask_path(Path::new("/host/a/x")),
            Some(PathBuf::from("/guest/a/x"))
        );
    }

    #[test]
    fn test_vfs_resolve_resurrection_file_vs_dir() -> io::Result<()> {
        let mut vfs = VFS::new();
        let low = TempDir::new()?;
        let up = TempDir::new()?;
        let pid = Pid::from_raw(1);

        fs::write(low.path().join("file"), "f")?;
        fs::create_dir(low.path().join("dir"))?;

        vfs.add_mount(
            low.path().to_path_buf(),
            PathBuf::from("/work"),
            MountMode::ReadOnly,
            None,
        );
        vfs.add_mount(
            up.path().to_path_buf(),
            PathBuf::from("/work"),
            MountMode::ReadWrite,
            None,
        );

        // 1. Whiteout the file, then Mkdir it
        vfs.resolve(
            Path::new("/work/file"),
            FsOp::Delete,
            Symlinks::Leave,
            Some(pid),
        )?;
        assert!(up.path().join(".wh.file").exists());
        vfs.resolve(
            Path::new("/work/file"),
            FsOp::Mkdir,
            Symlinks::Leave,
            Some(pid),
        )?;
        assert!(up.path().join("file").is_dir());
        assert!(up.path().join("file/.wh..wh..opq").exists());
        assert!(!up.path().join(".wh.file").exists());

        // 2. Whiteout the dir, then Write to it
        vfs.resolve(
            Path::new("/work/dir"),
            FsOp::Delete,
            Symlinks::Leave,
            Some(pid),
        )?;
        assert!(up.path().join(".wh.dir").exists());
        vfs.resolve(
            Path::new("/work/dir"),
            FsOp::Write,
            Symlinks::Leave,
            Some(pid),
        )?;
        assert!(up.path().join("dir").is_file());
        assert!(!up.path().join(".wh.dir").exists());

        Ok(())
    }

    #[test]
    fn test_vfs_rmdir_virtual_internal_cleanup() -> io::Result<()> {
        let mut vfs = VFS::new();
        let up = TempDir::new()?;
        let pid = Pid::from_raw(1);

        vfs.add_mount(
            up.path().to_path_buf(),
            PathBuf::from("/work"),
            MountMode::ReadWrite,
            None,
        );

        let target = up.path().join("dir");
        fs::create_dir(&target)?;
        fs::write(target.join(".wh.some_file"), "")?;
        fs::write(target.join(".mirage_staging.tmp.123"), "")?;

        // Should succeed because it only contains virtual files
        vfs.rmdir_virtual(pid, Path::new("/work/dir"))?;
        assert!(!target.exists());
        assert!(up.path().join(".wh.dir").exists());

        Ok(())
    }
}
