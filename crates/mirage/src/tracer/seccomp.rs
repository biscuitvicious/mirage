// BPF Design Philosophy
// =====================
// - BPF is a filter, not a logic layer. It optimizes which syscalls cause ptrace stops — it does
//   not dictate handler behavior.
// - Program behavior is identical with or without the BPF filter. If the filter is removed, every
//   syscall triggers a ptrace stop and the handler processes them exactly as before (including
//   SECCOMP_ENOSYS_SYSCALLS and SECCOMP_EPERM_SYSCALLS enforced in handle.rs).
// - Trust but verify. Handlers never rely on filtering for correctness. If fcntl reaches the
//   handler, it still checks the command argument.
// - No BPF-sourced flags. All six syscall arguments are already available from
//   PTRACE_GET_SYSCALL_INFO at the seccomp stop.
// - BPF-side early rejections fail closed for non-native ABIs (non-native AUDIT_ARCH and x86_64 x32
//   -> ENOSYS), VFS-bypassing async/LSM interfaces (io_uring_setup, landlock_* -> ENOSYS), modern
//   fd-mount syscalls not virtualized by Mirage (open_tree/open_tree_attr/fspick/statmount/listmount
//   -> ENOSYS), and host namespace/handle escapes (pivot_root/setns/open_by_handle_at -> EPERM).

use libc::{PR_SET_NO_NEW_PRIVS, PR_SET_SECCOMP, SECCOMP_MODE_FILTER, sock_filter};

#[cfg(not(target_os = "android"))]
use libc::{
    BPF_ABS, BPF_ALU, BPF_AND, BPF_JEQ, BPF_JMP, BPF_K, BPF_LD, BPF_RET, BPF_W, SECCOMP_RET_ALLOW,
    SECCOMP_RET_ERRNO, SECCOMP_RET_TRACE,
};

#[cfg(target_os = "android")]
const BPF_ABS: u32 = 0x20;
#[cfg(target_os = "android")]
const BPF_ALU: u32 = 0x04;
#[cfg(target_os = "android")]
const BPF_AND: u32 = 0x50;
#[cfg(target_os = "android")]
const BPF_JEQ: u32 = 0x10;
#[cfg(any(target_arch = "x86_64", test))]
const BPF_JGE: u32 = 0x30;
#[cfg(target_os = "android")]
const BPF_JMP: u32 = 0x05;
#[cfg(target_os = "android")]
const BPF_K: u32 = 0x00;
#[cfg(target_os = "android")]
const BPF_LD: u32 = 0x00;
#[cfg(target_os = "android")]
const BPF_RET: u32 = 0x06;
#[cfg(target_os = "android")]
const BPF_W: u32 = 0x00;
#[cfg(target_os = "android")]
const SECCOMP_RET_ALLOW: u32 = 0x7fff0000;
#[cfg(target_os = "android")]
const SECCOMP_RET_TRACE: u32 = 0x7ff00000;
#[cfg(target_os = "android")]
const SECCOMP_RET_ERRNO: u32 = 0x00050000;
const EPERM: u32 = 1;
const ENOSYS: u32 = 38;

const fn ret_errno(v: u32) -> sock_filter {
    ret_val(SECCOMP_RET_ERRNO | (v & 0x0000ffff))
}

// Architecture constants.
#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH: u32 = 0xc000_003e;
#[cfg(target_arch = "x86_64")]
const X32_SYSCALL_BIT: u32 = 0x4000_0000;

#[cfg(target_arch = "aarch64")]
const AUDIT_ARCH: u32 = 0xc000_00b7;

// seccomp_data field offsets.
const OFF_NR: u32 = 0;
const OFF_ARCH: u32 = 4;
const OFF_ARG0_LO: u32 = 16;
const OFF_ARG0_HI: u32 = 20;
const OFF_ARG1_LO: u32 = 24;
const OFF_ARG1_HI: u32 = 28;
const OFF_ARG2_LO: u32 = 32;
const OFF_ARG2_HI: u32 = 36;

// TTY foreground process group and pidfd ioctl request codes (Linux UAPI, identical on x86_64/aarch64).
const TIOCGPGRP: u32 = 0x540F;
const TIOCSPGRP: u32 = 0x5410;
const PIDFD_GET_INFO_MASK: u32 = 0xC000_FFFF;
const PIDFD_GET_INFO_BASE: u32 = 0xC000_FF0B;

// Socket peer-credential option codes (Linux UAPI, identical on x86_64/aarch64).
const SOL_SOCKET_U32: u32 = 1;
const SO_PEERCRED_U32: u32 = 17;

// prctl(2) option codes (Linux UAPI, identical on x86_64/aarch64).
const PR_GET_KEEPCAPS_U32: u32 = 7;
const PR_SET_KEEPCAPS_U32: u32 = 8;
const PR_SET_NAME_U32: u32 = 15;
const PR_GET_NAME_U32: u32 = 16;
const PR_CAPBSET_READ_U32: u32 = 23;
const PR_CAPBSET_DROP_U32: u32 = 24;
const PR_GET_SECUREBITS_U32: u32 = 27;
const PR_SET_SECUREBITS_U32: u32 = 28;
const PR_CAP_AMBIENT_U32: u32 = 47;

const fn alu_and(val: u32) -> sock_filter {
    insn(BPF_ALU | BPF_AND | BPF_K, 0, 0, val)
}

const fn insn(code: u32, jt: u8, jf: u8, k: u32) -> sock_filter {
    sock_filter {
        code: code as u16,
        jt,
        jf,
        k,
    }
}

const fn ret_val(v: u32) -> sock_filter {
    insn(BPF_RET | BPF_K, 0, 0, v)
}

const fn jeq(val: u32, jt: u8, jf: u8) -> sock_filter {
    insn(BPF_JMP | BPF_JEQ | BPF_K, jt, jf, val)
}

#[cfg(target_arch = "x86_64")]
const fn jge(val: u32, jt: u8, jf: u8) -> sock_filter {
    insn(BPF_JMP | BPF_JGE | BPF_K, jt, jf, val)
}

const fn ld_abs(offset: u32) -> sock_filter {
    insn(BPF_LD | BPF_W | BPF_ABS, 0, 0, offset)
}

/// Syscalls rejected with `ENOSYS` (in BPF when seccomp is enabled, and in
/// `handle.rs` when seccomp is disabled) because they execute host-kernel
/// filesystem operations outside ptrace interception or enforce host-path LSM
/// rules against virtualized paths.
pub const SECCOMP_ENOSYS_SYSCALLS: &[Sysnr] = &[
    Sysnr::io_uring_setup,
    Sysnr::landlock_create_ruleset,
    Sysnr::landlock_add_rule,
    Sysnr::landlock_restrict_self,
    // Remaining fd-based mount syscalls not yet virtualized: returning ENOSYS
    // keeps util-linux mount(8) falling back cleanly where supported.
    // (`fsopen`, `fsconfig`, `fsmount`, `move_mount`, and `mount_setattr` are
    // virtualized in `handle/mount.rs` for systemd 263+ credentials.)
    Sysnr::open_tree,
    Sysnr::open_tree_attr,
    Sysnr::fspick,
    Sysnr::statmount,
    Sysnr::listmount,
];

/// Syscalls rejected with `EPERM` (in BPF when seccomp is enabled, and in
/// `handle.rs` when seccomp is disabled) to prevent host namespace or
/// file-handle escapes outside the virtual filesystem.
pub const SECCOMP_EPERM_SYSCALLS: &[Sysnr] =
    &[Sysnr::pivot_root, Sysnr::setns, Sysnr::open_by_handle_at];

/// Syscalls traced via SECCOMP_RET_TRACE — the set the hypervisor needs to
/// intercept.
///
/// Also used by the hypervisor to determine whether a `PtraceSyscall` stop
/// should be short-circuited with minimal processing after allowing for mmap
/// injection.
use crate::registry::generated::Sysnr;

#[cfg(target_arch = "x86_64")]
pub const SECCOMP_TRACE_SYSCALLS: &[Sysnr] = &[
    Sysnr::accept,            // AF_UNIX peer sockaddr reverse-mapping
    Sysnr::accept4,           // AF_UNIX peer sockaddr reverse-mapping
    Sysnr::access,            // path permission check
    Sysnr::bind,              // AF_UNIX socket bind (path rewrite)
    Sysnr::capget,            // Linux capabilities query (virtualization)
    Sysnr::capset,            // Linux capabilities modification (virtualization)
    Sysnr::chdir,             // working directory change
    Sysnr::chmod,             // file mode change
    Sysnr::chown,             // file ownership change
    Sysnr::chroot,            // virtual root directory change
    Sysnr::clone,             // process/thread creation
    Sysnr::clone3,            // modern process/thread creation (glibc >= 2.34 pthread_create)
    Sysnr::close,             // fd closure (synthetic fd cleanup)
    Sysnr::close_range,       // bulk fd closure
    Sysnr::connect,           // AF_UNIX socket connect (path rewrite)
    Sysnr::creat,             // file create (legacy open with O_CREAT|O_WRONLY|O_TRUNC)
    Sysnr::dup,               // fd duplication
    Sysnr::dup2,              // fd duplication
    Sysnr::dup3,              // fd duplication with flags
    Sysnr::epoll_ctl,         // virtual /proc epoll watch emulation
    Sysnr::execve,            // program execution
    Sysnr::execveat,          // program execution with fd
    Sysnr::exit_group,        // process exit
    Sysnr::faccessat,         // path permission check (dirfd variant)
    Sysnr::faccessat2,        // path permission check (with flags)
    Sysnr::fanotify_mark,     // filesystem event watch (path rewrite)
    Sysnr::fchdir,            // working directory change via fd
    Sysnr::fchmod,            // fd mode change (synthetic fd virtualization)
    Sysnr::fchmodat,          // file mode change (dirfd variant)
    Sysnr::fchmodat2,         // file mode change (dirfd variant, newer)
    Sysnr::fchown,            // fd ownership change (synthetic fd virtualization)
    Sysnr::fchownat,          // file ownership change (dirfd variant)
    Sysnr::fallocate,         // fd space allocation (synthetic fd virtualization)
    Sysnr::fgetxattr,         // fd extended attribute read
    Sysnr::flistxattr,        // fd extended attribute list
    Sysnr::fork,              // legacy process fork (explicit clone flags = 0)
    Sysnr::fremovexattr,      // fd extended attribute remove
    Sysnr::fsetxattr,         // fd extended attribute write
    Sysnr::fstatfs,           // fd filesystem stat (for synthetic fd virtualization)
    Sysnr::ftruncate,         // fd truncation (synthetic fd virtualization)
    Sysnr::file_getattr,      // Linux 6.17+ file attributes query (dirfd + path)
    Sysnr::file_setattr,      // Linux 6.17+ file attributes update (dirfd + path)
    Sysnr::futimesat,         // file timestamp update (dirfd variant, x86_64 legacy)
    Sysnr::getdents,          // directory listing (x86_64 legacy, VFS entry merging)
    Sysnr::getpeername,       // AF_UNIX peer sockaddr reverse-mapping
    Sysnr::getsockname,       // AF_UNIX local sockaddr reverse-mapping
    Sysnr::getxattr,          // path extended attribute read
    Sysnr::getxattrat,        // Linux 6.13+ dirfd extended attribute read
    Sysnr::lgetxattr,         // symlink extended attribute read
    Sysnr::link,              // hard link creation (x86_64 legacy)
    Sysnr::linkat,            // hard link creation (dirfd variant)
    Sysnr::listxattr,         // path extended attribute list
    Sysnr::listxattrat,       // Linux 6.13+ dirfd extended attribute list
    Sysnr::llistxattr,        // symlink extended attribute list
    Sysnr::lremovexattr,      // symlink extended attribute remove
    Sysnr::lsetxattr,         // symlink extended attribute write
    Sysnr::mknod,             // device/node creation (x86_64 legacy, device escape guard)
    Sysnr::mknodat,           // device/node creation (dirfd variant, device escape guard)
    Sysnr::name_to_handle_at, // file handle lookup (dirfd + path)
    Sysnr::pidfd_getfd,       // cross-process fd duplication (fd tracking)
    Sysnr::recvfrom,          // AF_UNIX sender sockaddr reverse-mapping
    Sysnr::recvmmsg,          // AF_UNIX sender sockaddr reverse-mapping + SCM_RIGHTS
    Sysnr::recvmsg,           // AF_UNIX sender sockaddr reverse-mapping + SCM_RIGHTS
    Sysnr::removexattr,       // path extended attribute remove
    Sysnr::removexattrat,     // Linux 6.13+ dirfd extended attribute remove
    Sysnr::sendmmsg,          // AF_UNIX destination sockaddr rewrite
    Sysnr::sendmsg,           // AF_UNIX destination sockaddr rewrite
    Sysnr::sendto,            // AF_UNIX destination sockaddr rewrite
    Sysnr::setxattr,          // path extended attribute write
    Sysnr::setxattrat,        // Linux 6.13+ dirfd extended attribute write
    Sysnr::fcntl,             // fd control operations
    Sysnr::fstat,             // fd stat (for synthetic fd virtualization)
    Sysnr::getcwd,            // get working directory (path rewrite)
    Sysnr::getdents64,        // directory listing (VFS entry merging)
    Sysnr::getegid,           // effective group identity (virtualization)
    Sysnr::geteuid,           // effective user identity (virtualization)
    Sysnr::getgid,            // group identity (virtualization)
    Sysnr::getgroups,         // group list (virtualization)
    Sysnr::getresgid,         // real/effective/saved gid (virtualization)
    Sysnr::getresuid,         // real/effective/saved uid (virtualization)
    Sysnr::getrlimit,         // resource limit query
    Sysnr::getuid,            // user identity (virtualization)
    Sysnr::inotify_add_watch, // filesystem event watch (path rewrite)
    Sysnr::setfsgid,          // filesystem gid (virtualization)
    Sysnr::setfsuid,          // filesystem uid (virtualization)
    Sysnr::setgroups,         // group list (virtualization)
    Sysnr::sethostname,       // host name (virtualization)
    Sysnr::setdomainname,     // NIS domain name (virtualization)
    Sysnr::setuid,            // user identity modification (virtualization)
    Sysnr::setgid,            // group identity modification (virtualization)
    Sysnr::setreuid,          // user identity modification (virtualization)
    Sysnr::setregid,          // group identity modification (virtualization)
    Sysnr::setresuid,         // user identity modification (virtualization)
    Sysnr::setresgid,         // group identity modification (virtualization)
    Sysnr::setrlimit,         // resource limit modification
    Sysnr::prlimit64,         // flexible resource limit query/modification
    Sysnr::lseek,             // directory fd seeking (rewinddir/seekdir/telldir)
    Sysnr::lstat,             // stat without symlink follow
    Sysnr::lchown,            // file ownership change without following symlinks
    Sysnr::mkdir,             // directory creation
    Sysnr::mkdirat,           // directory creation (dirfd variant)
    Sysnr::mount,             // virtual mount / host passthrough
    Sysnr::fsopen,            // virtual fd-mount context creation
    Sysnr::fsconfig,          // virtual fd-mount configuration
    Sysnr::fsmount,           // virtual detached mount creation
    Sysnr::move_mount,        // virtual detached mount attach / move
    Sysnr::mount_setattr,     // virtual mount attributes / propagation
    Sysnr::umount2,           // virtual unmount / host passthrough
    Sysnr::newfstatat,        // stat (dirfd variant)
    Sysnr::open,              // file open (path rewrite)
    Sysnr::openat,            // file open (dirfd variant, path rewrite)
    Sysnr::openat2,           // file open with resolve flags (path rewrite)
    Sysnr::readlink,          // read symlink target
    Sysnr::readlinkat,        // read symlink target (dirfd variant)
    Sysnr::reboot,            // container poweroff/halt/restart (never reaches host)
    Sysnr::rename,            // file rename
    Sysnr::renameat,          // file rename (dirfd variant)
    Sysnr::renameat2,         // file rename with flags (dirfd variant)
    Sysnr::rmdir,             // directory removal
    Sysnr::stat,              // file stat
    Sysnr::statfs,            // filesystem stat
    Sysnr::statx,             // extended file stat
    Sysnr::symlink,           // symlink creation
    Sysnr::symlinkat,         // symlink creation (dirfd variant)
    Sysnr::truncate,          // file truncation by path
    Sysnr::uname,             // system name (UTS virtualization)
    Sysnr::unlink,            // file removal
    Sysnr::unlinkat,          // file removal (dirfd variant)
    Sysnr::unshare,           // namespace blocking + CLONE_FS/CLONE_FILES unshare
    Sysnr::uselib,            // legacy shared library load (x86_64, path rewrite)
    Sysnr::utime,             // file timestamp update (x86_64 legacy)
    Sysnr::utimes,            // file timestamp update (x86_64 legacy)
    Sysnr::utimensat,         // file timestamp update
    Sysnr::vfork,             // legacy vfork (explicit CLONE_VM | CLONE_VFORK)
];

#[cfg(target_arch = "aarch64")]
pub const SECCOMP_TRACE_SYSCALLS: &[Sysnr] = &[
    Sysnr::accept,            // AF_UNIX peer sockaddr reverse-mapping
    Sysnr::accept4,           // AF_UNIX peer sockaddr reverse-mapping
    Sysnr::bind,              // AF_UNIX socket bind (path rewrite)
    Sysnr::capget,            // Linux capabilities query (virtualization)
    Sysnr::capset,            // Linux capabilities modification (virtualization)
    Sysnr::chdir,             // working directory change
    Sysnr::chroot,            // virtual root directory change
    Sysnr::clone,             // process/thread creation
    Sysnr::clone3,            // modern process/thread creation (glibc >= 2.34 pthread_create)
    Sysnr::close,             // fd closure (synthetic fd cleanup)
    Sysnr::close_range,       // bulk fd closure
    Sysnr::connect,           // AF_UNIX socket connect (path rewrite)
    Sysnr::dup,               // fd duplication
    Sysnr::dup3,              // fd duplication with flags
    Sysnr::epoll_ctl,         // virtual /proc epoll watch emulation
    Sysnr::execve,            // program execution
    Sysnr::execveat,          // program execution with fd
    Sysnr::exit_group,        // process exit
    Sysnr::faccessat,         // path permission check (dirfd variant)
    Sysnr::faccessat2,        // path permission check (with flags)
    Sysnr::fanotify_mark,     // filesystem event watch (path rewrite)
    Sysnr::fchdir,            // working directory change via fd
    Sysnr::fchmod,            // fd mode change (synthetic fd virtualization)
    Sysnr::fchmodat,          // file mode change (dirfd variant)
    Sysnr::fchmodat2,         // file mode change (dirfd variant, newer)
    Sysnr::fchown,            // fd ownership change (synthetic fd virtualization)
    Sysnr::fchownat,          // file ownership change (dirfd variant)
    Sysnr::fallocate,         // fd space allocation (synthetic fd virtualization)
    Sysnr::fgetxattr,         // fd extended attribute read
    Sysnr::flistxattr,        // fd extended attribute list
    Sysnr::fremovexattr,      // fd extended attribute remove
    Sysnr::fsetxattr,         // fd extended attribute write
    Sysnr::fstatfs,           // fd filesystem stat (for synthetic fd virtualization)
    Sysnr::ftruncate,         // fd truncation (synthetic fd virtualization)
    Sysnr::file_getattr,      // Linux 6.17+ file attributes query (dirfd + path)
    Sysnr::file_setattr,      // Linux 6.17+ file attributes update (dirfd + path)
    Sysnr::getpeername,       // AF_UNIX peer sockaddr reverse-mapping
    Sysnr::getsockname,       // AF_UNIX local sockaddr reverse-mapping
    Sysnr::getxattr,          // path extended attribute read
    Sysnr::getxattrat,        // Linux 6.13+ dirfd extended attribute read
    Sysnr::lgetxattr,         // symlink extended attribute read
    Sysnr::linkat,            // hard link creation (dirfd variant)
    Sysnr::listxattr,         // path extended attribute list
    Sysnr::listxattrat,       // Linux 6.13+ dirfd extended attribute list
    Sysnr::llistxattr,        // symlink extended attribute list
    Sysnr::lremovexattr,      // symlink extended attribute remove
    Sysnr::lseek,             // directory fd seeking (rewinddir/seekdir/telldir)
    Sysnr::lsetxattr,         // symlink extended attribute write
    Sysnr::mknodat,           // device/node creation (dirfd variant, device escape guard)
    Sysnr::name_to_handle_at, // file handle lookup (dirfd + path)
    Sysnr::pidfd_getfd,       // cross-process fd duplication (fd tracking)
    Sysnr::recvfrom,          // AF_UNIX sender sockaddr reverse-mapping
    Sysnr::recvmmsg,          // AF_UNIX sender sockaddr reverse-mapping + SCM_RIGHTS
    Sysnr::recvmsg,           // AF_UNIX sender sockaddr reverse-mapping + SCM_RIGHTS
    Sysnr::removexattr,       // path extended attribute remove
    Sysnr::removexattrat,     // Linux 6.13+ dirfd extended attribute remove
    Sysnr::sendmmsg,          // AF_UNIX destination sockaddr rewrite
    Sysnr::sendmsg,           // AF_UNIX destination sockaddr rewrite
    Sysnr::sendto,            // AF_UNIX destination sockaddr rewrite
    Sysnr::setxattr,          // path extended attribute write
    Sysnr::setxattrat,        // Linux 6.13+ dirfd extended attribute write
    Sysnr::fcntl,             // fd control operations
    Sysnr::fstat,             // fd stat (for synthetic fd virtualization)
    Sysnr::newfstatat,        // stat (dirfd variant)
    Sysnr::getrlimit,         // resource limit query
    Sysnr::setrlimit,         // resource limit modification
    Sysnr::prlimit64,         // flexible resource limit query/modification
    Sysnr::getcwd,            // get working directory (path rewrite)
    Sysnr::getdents64,        // directory listing (VFS entry merging)
    Sysnr::inotify_add_watch, // filesystem event watch (path rewrite)
    Sysnr::getuid,            // user identity (virtualization)
    Sysnr::geteuid,           // effective user identity (virtualization)
    Sysnr::getgid,            // group identity (virtualization)
    Sysnr::getegid,           // effective group identity (virtualization)
    Sysnr::getresuid,         // real/effective/saved uid (virtualization)
    Sysnr::getresgid,         // real/effective/saved gid (virtualization)
    Sysnr::getgroups,         // group list (virtualization)
    Sysnr::setgroups,         // group list (virtualization)
    Sysnr::sethostname,       // host name (virtualization)
    Sysnr::setdomainname,     // NIS domain name (virtualization)
    Sysnr::setfsuid,          // filesystem uid (virtualization)
    Sysnr::setfsgid,          // filesystem gid (virtualization)
    Sysnr::setuid,            // user identity modification (virtualization)
    Sysnr::setgid,            // group identity modification (virtualization)
    Sysnr::setreuid,          // user identity modification (virtualization)
    Sysnr::setregid,          // group identity modification (virtualization)
    Sysnr::setresuid,         // user identity modification (virtualization)
    Sysnr::setresgid,         // group identity modification (virtualization)
    Sysnr::mkdirat,           // directory creation (dirfd variant)
    Sysnr::mount,             // virtual mount / host passthrough
    Sysnr::fsopen,            // virtual fd-mount context creation
    Sysnr::fsconfig,          // virtual fd-mount configuration
    Sysnr::fsmount,           // virtual detached mount creation
    Sysnr::move_mount,        // virtual detached mount attach / move
    Sysnr::mount_setattr,     // virtual mount attributes / propagation
    Sysnr::umount2,           // virtual unmount / host passthrough
    Sysnr::openat,            // file open (path rewrite)
    Sysnr::openat2,           // file open with resolve flags (path rewrite)
    Sysnr::readlinkat,        // read symlink target (dirfd variant)
    Sysnr::reboot,            // container poweroff/halt/restart (never reaches host)
    Sysnr::renameat,          // file rename (dirfd variant)
    Sysnr::renameat2,         // file rename with flags (dirfd variant)
    Sysnr::statfs,            // filesystem stat
    Sysnr::statx,             // extended file stat
    Sysnr::symlinkat,         // symlink creation (dirfd variant)
    Sysnr::truncate,          // file truncation by path
    Sysnr::uname,             // system name (UTS virtualization)
    Sysnr::unlinkat,          // file removal (dirfd variant)
    Sysnr::unshare,           // namespace blocking + CLONE_FS/CLONE_FILES unshare
    Sysnr::utimensat,         // file timestamp update
];

/// Additional syscalls traced only when `--init` mode is enabled (coherent PID
/// namespace virtualization).
///
/// Default VFS mode never traps these syscalls, keeping `getpid`/`kill`/
/// `wait4` pure host calls with zero overhead. `read`, `pread64`, `mmap`, and
/// `lseek` remain permanently untraced in both modes.
pub const SECCOMP_INIT_TRACE_SYSCALLS: &[Sysnr] = &[
    Sysnr::getpid,
    Sysnr::getppid,
    Sysnr::gettid,
    Sysnr::kill,
    Sysnr::tkill,
    Sysnr::tgkill,
    Sysnr::wait4,
    Sysnr::waitid,
    #[cfg(target_arch = "x86_64")]
    Sysnr::getpgrp,
    Sysnr::getpgid,
    Sysnr::getsid,
    Sysnr::setpgid,
    Sysnr::setsid,
    Sysnr::set_tid_address,
    Sysnr::pidfd_open,
];

/// Check if a syscall number is in the base (VFS-mode) seccomp trace list.
///
/// # Arguments
///
/// * `sysnr` - The syscall number to check.
///
/// # Returns
///
/// `true` if the syscall is in `SECCOMP_TRACE_SYSCALLS`, `false` otherwise.
///
/// # Purpose of SECCOMP_TRACE_SYSCALLS
///
/// The `SECCOMP_TRACE_SYSCALLS` constant serves a dual purpose:
///
/// 1. **BPF Filter Construction** (primary): The list is used to build the seccomp-BPF filter
///    program that tells the kernel which syscalls should trigger ptrace `PTRACE_EVENT_SECCOMP`
///    stops. Traced syscalls return `SECCOMP_RET_TRACE`, while untraced syscalls return
///    `SECCOMP_RET_ALLOW`.
///
/// 2. **Runtime Shortcut Check** (secondary): External modules (e.g., thread.rs) can use this
///    constant to determine whether a syscall should be processed by handlers without additional
///    filtering logic. This enables fast-path shortcuts that skip handler execution for untraced
///    syscalls.
///
/// # Usage
///
/// This function provides a fast path in syscall handlers to skip processing
/// for syscalls that aren't meant to be traced. This reduces overhead
/// when:
/// - Not in seccomp mode (all syscalls cause ptrace stops)
/// - In seccomp trace-all mode (benefits mmap injection by avoiding unnecessary handler execution)
///
/// # Examples
///
/// ```ignore
/// use crate::registry::generated::Sysnr;
/// use crate::tracer::seccomp::is_seccomp_traced_syscall;
///
/// if !is_seccomp_traced_syscall(Sysnr::getpid) {
///     return Ok(());  // Skip handler for untraced syscalls
/// }
/// ```
pub fn is_seccomp_traced_syscall(sysnr: Sysnr) -> bool {
    SECCOMP_TRACE_SYSCALLS.contains(&sysnr)
}

/// Check if a syscall number is traced under the given mode (`init_mode`).
pub fn is_seccomp_traced_syscall_for_mode(sysnr: Sysnr, init_mode: bool) -> bool {
    SECCOMP_TRACE_SYSCALLS.contains(&sysnr)
        || (init_mode && SECCOMP_INIT_TRACE_SYSCALLS.contains(&sysnr))
}

/// Build the BPF filter program for the current architecture and mode.
///
/// Pattern for each rule: `JEQ nr, 0, 1; RET_<ACTION>`
/// - If match: jt=0, fall through to `RET_<ACTION>`
/// - If no match: jf=1, skip `RET_<ACTION>`, fall through to next check
pub fn bpf_program(init_mode: bool) -> Vec<sock_filter> {
    let mut prog = vec![
        // Prologue: fail closed with ENOSYS on non-native AUDIT_ARCH, then load
        // the syscall number.
        ld_abs(OFF_ARCH),
        jeq(AUDIT_ARCH, 1, 0),
        ret_errno(ENOSYS),
        ld_abs(OFF_NR),
    ];

    // On x86_64, fail closed with ENOSYS on x32 ABI syscalls (nr >= 0x4000_0000).
    #[cfg(target_arch = "x86_64")]
    {
        prog.push(jge(X32_SYSCALL_BIT, 0, 1));
        prog.push(ret_errno(ENOSYS));
    }

    for sysnr in SECCOMP_ENOSYS_SYSCALLS {
        prog.push(jeq(sysnr.id() as u32, 0, 1));
        prog.push(ret_errno(ENOSYS));
    }

    for sysnr in SECCOMP_EPERM_SYSCALLS {
        prog.push(jeq(sysnr.id() as u32, 0, 1));
        prog.push(ret_errno(EPERM));
    }

    for sysnr in SECCOMP_TRACE_SYSCALLS {
        prog.push(jeq(sysnr.id() as u32, 0, 1));
        prog.push(ret_val(SECCOMP_RET_TRACE));
    }

    if init_mode {
        for sysnr in SECCOMP_INIT_TRACE_SYSCALLS {
            prog.push(jeq(sysnr.id() as u32, 0, 1));
            prog.push(ret_val(SECCOMP_RET_TRACE));
        }

        // Only trap ioctl(fd, TIOCGPGRP | TIOCSPGRP | PIDFD_GET_INFO, ...) in
        // Init mode so unrelated terminal/device ioctls incur zero ptrace overhead.
        // PIDFD_GET_INFO also accepts musl's sign-extended upper word (0xFFFF_FFFF).
        // Accumulator still holds OFF_NR.
        prog.push(jeq(Sysnr::ioctl.id() as u32, 0, 11));
        prog.push(ld_abs(OFF_ARG1_HI));
        prog.push(jeq(0, 1, 0));
        prog.push(jeq(0xFFFF_FFFF, 3, 7));
        prog.push(ld_abs(OFF_ARG1_LO));
        prog.push(jeq(TIOCGPGRP, 4, 0));
        prog.push(jeq(TIOCSPGRP, 3, 0));
        prog.push(ld_abs(OFF_ARG1_LO));
        prog.push(alu_and(PIDFD_GET_INFO_MASK));
        prog.push(jeq(PIDFD_GET_INFO_BASE, 0, 1));
        prog.push(ret_val(SECCOMP_RET_TRACE));
        prog.push(ret_val(SECCOMP_RET_ALLOW));

        // Only trap getsockopt(fd, SOL_SOCKET, SO_PEERCRED, ...) in Init mode.
        // Accumulator still holds OFF_NR when skipped above.
        prog.push(jeq(Sysnr::getsockopt.id() as u32, 0, 10));
        prog.push(ld_abs(OFF_ARG1_HI));
        prog.push(jeq(0, 0, 7));
        prog.push(ld_abs(OFF_ARG1_LO));
        prog.push(jeq(SOL_SOCKET_U32, 0, 5));
        prog.push(ld_abs(OFF_ARG2_HI));
        prog.push(jeq(0, 0, 3));
        prog.push(ld_abs(OFF_ARG2_LO));
        prog.push(jeq(SO_PEERCRED_U32, 0, 1));
        prog.push(ret_val(SECCOMP_RET_TRACE));
        prog.push(ret_val(SECCOMP_RET_ALLOW));
    }

    // Trap capability prctl options in both modes, plus PR_{GET,SET}_NAME in
    // Init mode. Accumulator still holds OFF_NR when earlier blocks miss.
    let prctl_opts: &[u32] = if init_mode {
        &[
            PR_GET_KEEPCAPS_U32,
            PR_SET_KEEPCAPS_U32,
            PR_SET_NAME_U32,
            PR_GET_NAME_U32,
            PR_CAPBSET_READ_U32,
            PR_CAPBSET_DROP_U32,
            PR_GET_SECUREBITS_U32,
            PR_SET_SECUREBITS_U32,
            PR_CAP_AMBIENT_U32,
        ]
    } else {
        &[
            PR_GET_KEEPCAPS_U32,
            PR_SET_KEEPCAPS_U32,
            PR_CAPBSET_READ_U32,
            PR_CAPBSET_DROP_U32,
            PR_GET_SECUREBITS_U32,
            PR_SET_SECUREBITS_U32,
            PR_CAP_AMBIENT_U32,
        ]
    };
    let n_opts = prctl_opts.len();
    prog.push(jeq(Sysnr::prctl.id() as u32, 0, (4 + n_opts) as u8));
    prog.push(ld_abs(OFF_ARG0_HI));
    prog.push(jeq(0, 0, (2 + n_opts) as u8));
    prog.push(ld_abs(OFF_ARG0_LO));
    for (i, &opt) in prctl_opts.iter().enumerate() {
        let jt = (n_opts - 1 - i) as u8;
        let jf = if i + 1 == n_opts { 1 } else { 0 };
        prog.push(jeq(opt, jt, jf));
    }
    prog.push(ret_val(SECCOMP_RET_TRACE));

    prog.push(ret_val(SECCOMP_RET_ALLOW));
    prog
}

/// Install the seccomp-BPF filter for the current process.
///
/// This function calls `prctl(PR_SET_SECCOMP)` with `SECCOMP_MODE_FILTER`
/// to install the BPF program generated by `bpf_program(init_mode)`. Once
/// installed, traced syscalls will trigger `PTRACE_EVENT_SECCOMP` stops, while
/// all other syscalls execute without ptrace interception.
///
/// # Errors
///
/// Returns `Err(Errno)` if the `prctl` syscall fails (e.g., invalid
/// filter program, permissions denied).
///
/// # Safety
///
/// The `prctl` syscall is unsafe and requires the BPF program to be valid.
/// This function constructs the filter from `bpf_program(init_mode)` which
/// generates architecture-correct BPF bytecode.
///
/// # Examples
///
/// ```ignore
/// use crate::tracer::seccomp::install_filter;
///
/// match install_filter(false) {
///     Ok(()) => println!("Seccomp filter installed successfully"),
///     Err(e) => eprintln!("Failed to install seccomp filter: {:?}", e),
/// }
/// ```
pub fn install_filter(init_mode: bool) -> std::result::Result<(), nix::errno::Errno> {
    let prog = bpf_program(init_mode);
    let filter = libc::sock_fprog {
        len: prog.len() as u16,
        filter: prog.as_ptr() as *mut _,
    };

    let ret = unsafe {
        libc::prctl(
            PR_SET_SECCOMP,
            SECCOMP_MODE_FILTER as libc::c_ulong,
            &filter as *const libc::sock_fprog as libc::c_ulong,
            0,
            0,
        )
    };

    if ret == 0 {
        Ok(())
    } else {
        Err(nix::errno::Errno::last())
    }
}

/// Set `PR_SET_NO_NEW_PRIVS` on the current process.
///
/// This prevents the process from gaining new Linux capabilities through
/// setuid-like syscalls or file capability bits. This is typically called
/// before `prctl(PR_SET_SECCOMP)` to ensure the seccomp filter remains
/// effective without privilege escalation bypasses.
///
/// # Errors
///
/// Returns `Err(Errno)` if the `prctl` syscall fails (e.g., if
/// the process has already created threads or if capability bits are already
/// set).
///
/// # Safety
///
/// The `prctl` syscall is unsafe and requires valid option arguments.
///
/// # Examples
///
/// ```ignore
/// use crate::tracer::seccomp::set_no_new_privs;
///
/// match set_no_new_privs() {
///     Ok(()) => println!("No-new-privs set successfully"),
///     Err(e) => eprintln!("Failed to set no-new-privs: {:?}", e),
/// }
/// ```
pub fn set_no_new_privs() -> std::result::Result<(), nix::errno::Errno> {
    let ret = unsafe { libc::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
    if ret == 0 {
        Ok(())
    } else {
        Err(nix::errno::Errno::last())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bpf_program_not_empty() {
        let prog = bpf_program(false);
        assert!(!prog.is_empty(), "BPF program should not be empty");
        assert!(
            prog.len() < 4096,
            "BPF program should be under 4096 instructions (got {})",
            prog.len()
        );
    }

    #[test]
    fn test_bpf_program_starts_with_arch_check() {
        let prog = bpf_program(false);
        assert_eq!(
            prog[0].code,
            (BPF_LD | BPF_W | BPF_ABS) as u16,
            "First instruction should be LD [arch]"
        );
        assert_eq!(prog[0].k, OFF_ARCH, "First load should be at arch offset");
    }

    #[test]
    fn test_bpf_program_ends_with_ret() {
        let prog = bpf_program(false);
        let last = prog.last().expect("BPF program should not be empty");
        assert_eq!(
            last.code & (BPF_RET as u16),
            BPF_RET as u16,
            "Last instruction should be a RET"
        );
    }

    #[test]
    fn test_bpf_program_has_trace_and_allow() {
        let prog = bpf_program(false);
        let trace_count = prog
            .iter()
            .filter(|i| i.code == (BPF_RET | BPF_K) as u16 && i.k == SECCOMP_RET_TRACE)
            .count();
        let allow_count = prog
            .iter()
            .filter(|i| i.code == (BPF_RET | BPF_K) as u16 && i.k == SECCOMP_RET_ALLOW)
            .count();
        // Match any ERRNO-class instruction (high 16 bits == SECCOMP_RET_ERRNO),
        // regardless of the errno value encoded in the low 16 bits.
        let errno_count = prog
            .iter()
            .filter(|i| {
                i.code == (BPF_RET | BPF_K) as u16 && (i.k & 0xFFFF0000) == SECCOMP_RET_ERRNO
            })
            .count();
        assert!(
            trace_count > 10,
            "BPF program should have many TRACE instructions (got {})",
            trace_count
        );
        assert!(
            allow_count >= 1,
            "BPF program should have at least one ALLOW instruction"
        );
        assert!(
            errno_count >= 1,
            "BPF program should have at least one ERRNO instruction (got {})",
            errno_count
        );
    }

    /// Simulate the BPF program for a given `(arch, syscall_nr, arg0, arg1, arg2, init_mode)`.
    fn simulate_with_all_args(
        arch: u32,
        syscall_nr: u32,
        arg0: u64,
        arg1: u64,
        arg2: u64,
        init_mode: bool,
    ) -> u32 {
        let prog = bpf_program(init_mode);
        let mut acc = 0u32;
        let mut pc = 0usize;

        loop {
            if pc >= prog.len() {
                return SECCOMP_RET_ALLOW;
            }
            let inst = &prog[pc];
            let code = inst.code as u32;

            if code == (BPF_RET | BPF_K) {
                return inst.k;
            }

            if code == (BPF_JMP | BPF_JEQ | BPF_K) {
                if acc == inst.k {
                    pc += 1 + inst.jt as usize;
                } else {
                    pc += 1 + inst.jf as usize;
                }
                continue;
            }

            if code == (BPF_JMP | BPF_JGE | BPF_K) {
                if acc >= inst.k {
                    pc += 1 + inst.jt as usize;
                } else {
                    pc += 1 + inst.jf as usize;
                }
                continue;
            }

            if code == (BPF_ALU | BPF_AND | BPF_K) {
                acc &= inst.k;
                pc += 1;
                continue;
            }

            if code == (BPF_LD | BPF_W | BPF_ABS) {
                if inst.k == OFF_NR {
                    acc = syscall_nr;
                } else if inst.k == OFF_ARCH {
                    acc = arch;
                } else if inst.k == OFF_ARG0_LO {
                    acc = arg0 as u32;
                } else if inst.k == OFF_ARG0_HI {
                    acc = (arg0 >> 32) as u32;
                } else if inst.k == OFF_ARG1_LO {
                    acc = arg1 as u32;
                } else if inst.k == OFF_ARG1_HI {
                    acc = (arg1 >> 32) as u32;
                } else if inst.k == OFF_ARG2_LO {
                    acc = arg2 as u32;
                } else if inst.k == OFF_ARG2_HI {
                    acc = (arg2 >> 32) as u32;
                }
                pc += 1;
                continue;
            }

            pc += 1;
        }
    }

    /// Simulate the BPF program for a given `(arch, syscall_nr, arg1, arg2, init_mode)`.
    fn simulate_with_args(
        arch: u32,
        syscall_nr: u32,
        arg1: u64,
        arg2: u64,
        init_mode: bool,
    ) -> u32 {
        simulate_with_all_args(arch, syscall_nr, 0, arg1, arg2, init_mode)
    }

    /// Simulate the BPF program for a given `(arch, syscall_nr, init_mode)`.
    fn simulate_with_mode(arch: u32, syscall_nr: u32, init_mode: bool) -> u32 {
        simulate_with_args(arch, syscall_nr, 0, 0, init_mode)
    }

    /// Simulate the BPF program for a given `(arch, syscall_nr)` in VFS mode.
    fn simulate_with_arch(arch: u32, syscall_nr: u32) -> u32 {
        simulate_with_mode(arch, syscall_nr, false)
    }

    /// Simulate the BPF program for a given syscall number under native `AUDIT_ARCH`.
    fn simulate(syscall_nr: u32) -> u32 {
        simulate_with_arch(AUDIT_ARCH, syscall_nr)
    }

    #[test]
    fn test_simulate_mock_syscall_returns_errno() {
        use crate::registry::generated::Sysnr::*;
        // setuid/setgid are handled via ptrace (they update virtual identity state),
        // so the BPF program routes them to TRACE, not ERRNO.
        assert_eq!(simulate(setuid.id() as u32), SECCOMP_RET_TRACE);
        assert_eq!(simulate(setgid.id() as u32), SECCOMP_RET_TRACE);
        // mount/umount2 are handled via ptrace (virtual mount stack / host passthrough).
        assert_eq!(simulate(mount.id() as u32), SECCOMP_RET_TRACE);
        assert_eq!(simulate(umount2.id() as u32), SECCOMP_RET_TRACE);
    }

    #[test]
    fn test_simulate_traced_syscall_returns_trace() {
        use crate::registry::generated::Sysnr::*;
        assert_eq!(simulate(openat.id() as u32), SECCOMP_RET_TRACE);
        assert_eq!(simulate(execve.id() as u32), SECCOMP_RET_TRACE);
        assert_eq!(simulate(close.id() as u32), SECCOMP_RET_TRACE);
        assert_eq!(simulate(fchmod.id() as u32), SECCOMP_RET_TRACE);
        assert_eq!(simulate(fchown.id() as u32), SECCOMP_RET_TRACE);
        assert_eq!(simulate(fstat.id() as u32), SECCOMP_RET_TRACE);
        assert_eq!(simulate(ftruncate.id() as u32), SECCOMP_RET_TRACE);
        assert_eq!(simulate(fallocate.id() as u32), SECCOMP_RET_TRACE);
        assert_eq!(simulate(truncate.id() as u32), SECCOMP_RET_TRACE);
        assert_eq!(simulate(linkat.id() as u32), SECCOMP_RET_TRACE);
        assert_eq!(simulate(lseek.id() as u32), SECCOMP_RET_TRACE);
        assert_eq!(simulate(mknodat.id() as u32), SECCOMP_RET_TRACE);
        assert_eq!(simulate(fchmodat2.id() as u32), SECCOMP_RET_TRACE);
        assert_eq!(simulate(getrlimit.id() as u32), SECCOMP_RET_TRACE);
        assert_eq!(simulate(setrlimit.id() as u32), SECCOMP_RET_TRACE);
        assert_eq!(simulate(statfs.id() as u32), SECCOMP_RET_TRACE);
        assert_eq!(simulate(fstatfs.id() as u32), SECCOMP_RET_TRACE);
        assert_eq!(simulate(prlimit64.id() as u32), SECCOMP_RET_TRACE);
        for sysnr in [
            bind,
            connect,
            inotify_add_watch,
            fanotify_mark,
            getxattr,
            lgetxattr,
            fgetxattr,
            setxattr,
            lsetxattr,
            fsetxattr,
            listxattr,
            llistxattr,
            flistxattr,
            removexattr,
            lremovexattr,
            fremovexattr,
        ] {
            assert_eq!(
                simulate(sysnr.id() as u32),
                SECCOMP_RET_TRACE,
                "expected {sysnr} to be traced by BPF"
            );
        }

        #[cfg(target_arch = "x86_64")]
        {
            assert_eq!(simulate(link.id() as u32), SECCOMP_RET_TRACE);
            assert_eq!(simulate(mknod.id() as u32), SECCOMP_RET_TRACE);
            assert_eq!(simulate(newfstatat.id() as u32), SECCOMP_RET_TRACE);
            assert_eq!(simulate(access.id() as u32), SECCOMP_RET_TRACE);
            assert_eq!(simulate(lchown.id() as u32), SECCOMP_RET_TRACE);
            assert_eq!(simulate(getdents.id() as u32), SECCOMP_RET_TRACE);
            assert_eq!(simulate(utime.id() as u32), SECCOMP_RET_TRACE);
            assert_eq!(simulate(utimes.id() as u32), SECCOMP_RET_TRACE);
            assert_eq!(simulate(futimesat.id() as u32), SECCOMP_RET_TRACE);
        }

        #[cfg(target_arch = "aarch64")]
        {
            assert_eq!(simulate(newfstatat.id() as u32), SECCOMP_RET_TRACE);
            assert_eq!(simulate(faccessat.id() as u32), SECCOMP_RET_TRACE);
        }
    }

    #[test]
    fn test_simulate_unknown_syscall_returns_allow() {
        assert_eq!(simulate(99999), SECCOMP_RET_ALLOW);
    }

    #[test]
    fn test_bpf_rejects_non_native_arch_x32_and_bypass_syscalls() {
        use crate::registry::generated::Sysnr::*;
        const ENOSYS_VAL: u32 = 38;

        // 1. mount/umount2 are traced, not blocked in BPF.
        assert!(SECCOMP_TRACE_SYSCALLS.contains(&mount));
        assert!(SECCOMP_TRACE_SYSCALLS.contains(&umount2));

        // 2. Non-native AUDIT_ARCH must fail closed with ENOSYS (not ALLOW).
        assert_eq!(
            simulate_with_arch(0x4000_0003, openat.id() as u32),
            SECCOMP_RET_ERRNO | ENOSYS_VAL,
            "non-native AUDIT_ARCH (i386) must return SECCOMP_RET_ERRNO | ENOSYS"
        );

        #[cfg(target_arch = "x86_64")]
        assert_eq!(
            simulate(0x4000_0000 | (openat.id() as u32)),
            SECCOMP_RET_ERRNO | ENOSYS_VAL,
            "x32 ABI syscall must return SECCOMP_RET_ERRNO | ENOSYS"
        );

        // 3. Bypass / unimplemented fd-mount syscalls blocked in BPF.
        for nr in [
            io_uring_setup,
            landlock_create_ruleset,
            landlock_add_rule,
            landlock_restrict_self,
            open_tree,
            open_tree_attr,
            fspick,
            statmount,
            listmount,
        ] {
            assert_eq!(
                simulate(nr.id() as u32),
                SECCOMP_RET_ERRNO | ENOSYS_VAL,
                "expected {nr} to return ENOSYS"
            );
        }
        for nr in [pivot_root, setns, open_by_handle_at] {
            assert_eq!(
                simulate(nr.id() as u32),
                SECCOMP_RET_ERRNO | EPERM,
                "expected {nr} to return EPERM"
            );
        }

        // 4. Newly traced syscalls.
        for nr in [
            unshare,
            chroot,
            capget,
            capset,
            getxattrat,
            setxattrat,
            listxattrat,
            removexattrat,
            file_getattr,
            file_setattr,
            name_to_handle_at,
            pidfd_getfd,
            reboot,
            fsopen,
            fsconfig,
            fsmount,
            move_mount,
            mount_setattr,
            epoll_ctl,
        ] {
            assert_eq!(
                simulate(nr.id() as u32),
                SECCOMP_RET_TRACE,
                "expected {nr} to be traced"
            );
        }
        assert_eq!(
            simulate_with_mode(AUDIT_ARCH, reboot.id() as u32, true),
            SECCOMP_RET_TRACE,
            "expected reboot to be traced in --init mode"
        );

        #[cfg(target_arch = "x86_64")]
        {
            assert_eq!(simulate(uselib.id() as u32), SECCOMP_RET_TRACE);
        }
    }

    #[test]
    fn test_is_seccomp_traced_syscall() {
        use crate::registry::generated::Sysnr::*;

        assert!(is_seccomp_traced_syscall(openat));
        assert!(is_seccomp_traced_syscall(execve));
        assert!(is_seccomp_traced_syscall(close));
        assert!(is_seccomp_traced_syscall(fchmod));
        assert!(is_seccomp_traced_syscall(fchown));
        assert!(is_seccomp_traced_syscall(fstat));
        assert!(is_seccomp_traced_syscall(ftruncate));
        assert!(is_seccomp_traced_syscall(fallocate));
        assert!(is_seccomp_traced_syscall(truncate));
        assert!(is_seccomp_traced_syscall(linkat));
        assert!(is_seccomp_traced_syscall(lseek));
        assert!(is_seccomp_traced_syscall(mknodat));
        assert!(is_seccomp_traced_syscall(getrlimit));
        assert!(is_seccomp_traced_syscall(setrlimit));
        assert!(is_seccomp_traced_syscall(statfs));
        assert!(is_seccomp_traced_syscall(fstatfs));
        assert!(is_seccomp_traced_syscall(prlimit64));
        for sysnr in [
            bind,
            connect,
            inotify_add_watch,
            fanotify_mark,
            getxattr,
            lgetxattr,
            fgetxattr,
            setxattr,
            lsetxattr,
            fsetxattr,
            listxattr,
            llistxattr,
            flistxattr,
            removexattr,
            lremovexattr,
            fremovexattr,
        ] {
            assert!(
                is_seccomp_traced_syscall(sysnr),
                "expected {sysnr} in SECCOMP_TRACE_SYSCALLS"
            );
        }
        #[cfg(target_arch = "x86_64")]
        {
            assert!(is_seccomp_traced_syscall(rename));
            assert!(is_seccomp_traced_syscall(mkdir));
            assert!(is_seccomp_traced_syscall(unlink));
            assert!(is_seccomp_traced_syscall(readlink));
            assert!(is_seccomp_traced_syscall(symlink));
            assert!(is_seccomp_traced_syscall(getdents));
            assert!(is_seccomp_traced_syscall(utime));
            assert!(is_seccomp_traced_syscall(utimes));
            assert!(is_seccomp_traced_syscall(futimesat));
        }
    }

    #[test]
    fn test_is_seccomp_traced_syscall_untraced() {
        use crate::registry::generated::Sysnr::*;

        #[cfg(target_arch = "x86_64")]
        {
            assert!(!is_seccomp_traced_syscall(read));
            assert!(!is_seccomp_traced_syscall(write));
        }

        assert!(!is_seccomp_traced_syscall(brk));
        assert!(!is_seccomp_traced_syscall(mmap));
        assert!(!is_seccomp_traced_syscall(munmap));
        assert!(!is_seccomp_traced_syscall(mprotect));
        assert!(!is_seccomp_traced_syscall(rt_sigaction));
        assert!(!is_seccomp_traced_syscall(rt_sigprocmask));
        assert!(!is_seccomp_traced_syscall(rt_sigreturn));
        assert!(!is_seccomp_traced_syscall(nanosleep));
        assert!(!is_seccomp_traced_syscall(getpid));
    }

    #[test]
    fn test_init_mode_bpf_program_traces_pid_syscalls_and_keeps_io_untraced() {
        use crate::registry::generated::Sysnr::*;

        for &sysnr in SECCOMP_INIT_TRACE_SYSCALLS {
            assert_eq!(
                simulate_with_mode(AUDIT_ARCH, sysnr.id() as u32, false),
                SECCOMP_RET_ALLOW,
                "VFS mode must not trace {sysnr}"
            );
            assert_eq!(
                simulate_with_mode(AUDIT_ARCH, sysnr.id() as u32, true),
                SECCOMP_RET_TRACE,
                "Init mode must trace {sysnr}"
            );
            assert!(!is_seccomp_traced_syscall_for_mode(sysnr, false));
            assert!(is_seccomp_traced_syscall_for_mode(sysnr, true));
        }

        // read, pread64, mmap must stay permanently untraced in both modes.
        for sysnr in [read, pread64, mmap] {
            assert_eq!(
                simulate_with_mode(AUDIT_ARCH, sysnr.id() as u32, true),
                SECCOMP_RET_ALLOW,
                "Init mode must never trace {sysnr}"
            );
            assert!(!is_seccomp_traced_syscall_for_mode(sysnr, true));
        }
    }

    #[test]
    fn test_init_mode_bpf_program_filters_ioctl_pgid_only() {
        use crate::registry::generated::Sysnr::ioctl;
        const TCGETS: u64 = 0x5401;

        for cmd in [TIOCGPGRP as u64, TIOCSPGRP as u64] {
            assert_eq!(
                simulate_with_args(AUDIT_ARCH, ioctl.id() as u32, cmd, 0, false),
                SECCOMP_RET_ALLOW,
                "VFS mode must not trace ioctl({cmd:#x})"
            );
            assert_eq!(
                simulate_with_args(AUDIT_ARCH, ioctl.id() as u32, cmd, 0, true),
                SECCOMP_RET_TRACE,
                "Init mode must trace ioctl({cmd:#x})"
            );
            // High 32 bits non-zero spoof must NOT match TIOCGPGRP/TIOCSPGRP.
            let spoof = (1u64 << 32) | cmd;
            assert_eq!(
                simulate_with_args(AUDIT_ARCH, ioctl.id() as u32, spoof, 0, true),
                SECCOMP_RET_ALLOW,
                "Init mode must not trace spoofed ioctl({spoof:#x})"
            );
        }

        // Unrelated ioctls remain ALLOW in both modes.
        for init in [false, true] {
            assert_eq!(
                simulate_with_args(AUDIT_ARCH, ioctl.id() as u32, TCGETS, 0, init),
                SECCOMP_RET_ALLOW,
                "TCGETS must remain untraced (init={init})"
            );
        }
    }

    #[test]
    fn test_init_mode_bpf_program_filters_ioctl_pidfd_get_info() {
        use crate::registry::generated::Sysnr::ioctl;
        const PIDFD_GET_INFO_VER0: u64 = 0xC040_FF0B;
        const PIDFD_GET_INFO_EXT: u64 = 0xC058_FF0B;
        const PIDFD_OTHER_IOCTL: u64 = 0xC040_FF01;

        for cmd in [PIDFD_GET_INFO_VER0, PIDFD_GET_INFO_EXT] {
            assert_eq!(
                simulate_with_args(AUDIT_ARCH, ioctl.id() as u32, cmd, 0, false),
                SECCOMP_RET_ALLOW,
                "VFS mode must not trace PIDFD_GET_INFO({cmd:#x})"
            );
            assert_eq!(
                simulate_with_args(AUDIT_ARCH, ioctl.id() as u32, cmd, 0, true),
                SECCOMP_RET_TRACE,
                "Init mode must trace PIDFD_GET_INFO({cmd:#x})"
            );
            let spoof = (1u64 << 32) | cmd;
            assert_eq!(
                simulate_with_args(AUDIT_ARCH, ioctl.id() as u32, spoof, 0, true),
                SECCOMP_RET_ALLOW,
                "Init mode must not trace spoofed PIDFD_GET_INFO({spoof:#x})"
            );
            // musl sign-extends 32-bit int ioctl requests with bit 31 set.
            let sign_ext = (0xFFFF_FFFFu64 << 32) | cmd;
            assert_eq!(
                simulate_with_args(AUDIT_ARCH, ioctl.id() as u32, sign_ext, 0, true),
                SECCOMP_RET_TRACE,
                "Init mode must trace sign-extended PIDFD_GET_INFO({sign_ext:#x})"
            );
        }

        assert_eq!(
            simulate_with_args(AUDIT_ARCH, ioctl.id() as u32, PIDFD_OTHER_IOCTL, 0, true),
            SECCOMP_RET_ALLOW
        );
    }

    #[test]
    fn test_init_mode_bpf_program_filters_getsockopt_peercred_only() {
        use crate::registry::generated::Sysnr::getsockopt;
        let sol = SOL_SOCKET_U32 as u64;
        let cred = SO_PEERCRED_U32 as u64;

        assert_eq!(
            simulate_with_args(AUDIT_ARCH, getsockopt.id() as u32, sol, cred, false),
            SECCOMP_RET_ALLOW
        );
        assert_eq!(
            simulate_with_args(AUDIT_ARCH, getsockopt.id() as u32, sol, cred, true),
            SECCOMP_RET_TRACE
        );
        // Wrong level, wrong optname, or high-32-bit spoof on arg1/arg2 remain ALLOW.
        for (lvl, opt) in [
            (6, cred),
            (sol, 2),
            ((1u64 << 32) | sol, cred),
            (sol, (1u64 << 32) | cred),
        ] {
            assert_eq!(
                simulate_with_args(AUDIT_ARCH, getsockopt.id() as u32, lvl, opt, true),
                SECCOMP_RET_ALLOW,
                "expected ALLOW for getsockopt level={lvl:#x} opt={opt:#x}"
            );
        }
    }

    #[test]
    fn test_bpf_program_filters_prctl_caps_both_modes_and_name_init_only() {
        use crate::registry::generated::Sysnr::prctl;
        const PR_GET_DUMPABLE: u64 = 3;
        const PR_SET_NO_NEW_PRIVS: u64 = 38;
        const CAP_PRCTL_OPTS: [u64; 7] = [7, 8, 23, 24, 27, 28, 47];

        for opt in CAP_PRCTL_OPTS {
            for init in [false, true] {
                assert_eq!(
                    simulate_with_all_args(AUDIT_ARCH, prctl.id() as u32, opt, 0, 0, init),
                    SECCOMP_RET_TRACE,
                    "prctl({opt}) must be traced in init={init}"
                );
                let spoof = (1u64 << 32) | opt;
                assert_eq!(
                    simulate_with_all_args(AUDIT_ARCH, prctl.id() as u32, spoof, 0, 0, init),
                    SECCOMP_RET_ALLOW,
                    "spoofed prctl({spoof:#x}) must remain untraced in init={init}"
                );
            }
        }

        for opt in [PR_SET_NAME_U32 as u64, PR_GET_NAME_U32 as u64] {
            assert_eq!(
                simulate_with_all_args(AUDIT_ARCH, prctl.id() as u32, opt, 0, 0, false),
                SECCOMP_RET_ALLOW
            );
            assert_eq!(
                simulate_with_all_args(AUDIT_ARCH, prctl.id() as u32, opt, 0, 0, true),
                SECCOMP_RET_TRACE
            );
            let spoof = (1u64 << 32) | opt;
            assert_eq!(
                simulate_with_all_args(AUDIT_ARCH, prctl.id() as u32, spoof, 0, 0, true),
                SECCOMP_RET_ALLOW
            );
        }

        for opt in [PR_GET_DUMPABLE, PR_SET_NO_NEW_PRIVS] {
            for init in [false, true] {
                assert_eq!(
                    simulate_with_all_args(AUDIT_ARCH, prctl.id() as u32, opt, 0, 0, init),
                    SECCOMP_RET_ALLOW,
                    "unrelated prctl({opt}) must remain untraced in init={init}"
                );
            }
        }
    }
}
