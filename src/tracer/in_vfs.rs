//! In-VFS closures (Phase 10): run embedder-registered Rust entries *inside*
//! the virtual filesystem with fork-like call/return semantics — pass a
//! serialized environment in, get a typed result out — without ever calling
//! `fork()`.
//!
//! # Why not literal closures
//!
//! A call-site *anonymous* closure cannot cross the exec boundary: the guest
//! is a fresh `posix_spawn` of `/proc/self/exe` (a new process — no heap, so
//! no captures), the closure is an anonymous symbol the child cannot name
//! (and PIE/ASLR means a code pointer can't be handed over), and the
//! trampoline never runs `main`, so call-site code never executes in the
//! child. "True" cross-process closures have exactly two mechanisms — `fork`
//! (copies the heap) or bytecode (serializes code) — and neither fits the
//! no-fork embeddability contract. So the "closure" ships as a **registered,
//! non-capturing entry** whose state is an explicit `Serialize` environment:
//!
//! ```ignore
//! mirage::register_in_vfs_entry!("double", |env: DoubleEnv| -> Result<DoubleOut> {
//!     Ok(DoubleOut { value: env.value * 2 })
//! });
//!
//! let out: DoubleOut = mirage::Mirage::new().run_in_vfs("double", DoubleEnv { value: 21 })?;
//! ```
//!
//! # How it works
//!
//! * **Registry.** `register_in_vfs_entry!` places a `LazyLock<InVfsEntry>` in
//!   the `mirage_entries` linker section (the linkme pattern); `build_registry`
//!   scans the section (via the linker's `__start_`/`__stop_` symbols) and is
//!   idempotent, so constructor ordering is never load-bearing — the trampoline
//!   in the child calls it before any lookup.
//! * **Payload channel.** The parent serializes the environment into a memfd
//!   (`O_TMPFILE`/temp-file fallback) and passes it, plus a result memfd, to
//!   the child through the existing trampoline payload pipe; the child runs the
//!   entry **in place of a guest exec** — the child process *is* the traced
//!   guest, so every path syscall the entry makes is virtualized by the
//!   hypervisor. The serialized `Result<R, String>` comes back through the
//!   result memfd; the exit status byte encodes success/failure so `wait()`
//!   works even when deserialization fails.
//!
//! Live OS objects (already-open fds) cross via **fd inheritance**, not
//! serialization (documented extension; not built into v1). For genuine
//! capture semantics use the guarded `fork_in_vfs` power-tool (not yet
//! implemented).

use std::{
    collections::HashMap,
    ffi::{CString, OsStr},
    io,
    os::unix::{
        ffi::OsStrExt,
        io::{AsRawFd, FromRawFd, OwnedFd, RawFd},
    },
    path::PathBuf,
    sync::{LazyLock, Mutex, OnceLock},
};

use anyhow::{Context, Result, anyhow};
use nix::errno::Errno;

use crate::tracer::{
    bootstrap::{Bootstrap, BootstrapOptions},
    process::Child,
};

/// A registered in-VFS entry: a non-capturing closure coerced to a `fn`
/// pointer (a plain data symbol present identically in the parent and any
/// re-exec'd child) plus its type-erased adapter. Entries live in the
/// `mirage_entries` linker section as `LazyLock`s, so registration needs no
/// constructor ordering.
pub struct InVfsEntry {
    pub(crate) name: &'static str,
    /// `call(env_bytes)` → serialized `Result<R, String>` bytes (the adapter
    /// bakes the entry's `E`/`R` types in). A leaked `'static` trait object —
    /// the closure captures the typed fn pointer, so it can't coerce to a
    /// plain `fn`, and the leak is exactly one per entry per process.
    pub(crate) call: &'static (dyn Fn(&[u8]) -> Result<Vec<u8>, String> + Send + Sync),
}

impl InVfsEntry {
    /// Entry constructor used by `register_in_vfs_entry!` (the only intended
    /// caller).
    pub fn new(
        name: &'static str,
        call: &'static (dyn Fn(&[u8]) -> Result<Vec<u8>, String> + Send + Sync),
    ) -> Self {
        Self { name, call }
    }
}

/// Type-erasure bridge used by `register_in_vfs_entry!`: `f` (a coerced
/// non-capturing closure) becomes the entry's erased callable. `Box::leak` is
/// fine here — entries are process-lifetime.
pub fn adapter<E, R>(
    f: fn(E) -> Result<R>,
) -> &'static (dyn Fn(&[u8]) -> Result<Vec<u8>, String> + Send + Sync)
where
    E: serde::de::DeserializeOwned + 'static,
    R: serde::Serialize + 'static,
{
    Box::leak(Box::new(
        move |env_bytes: &[u8]| -> Result<Vec<u8>, String> {
            let env: E = serde_json::from_slice(env_bytes).map_err(|e| e.to_string())?;
            let result: Result<R, String> = f(env).map_err(|e| format!("{e:?}"));
            serde_json::to_vec(&result).map_err(|e| e.to_string())
        },
    ))
}

/// Registers a non-capturing closure as an in-VFS entry.
///
/// The closure must be fully type-annotated (`|env: E| -> Result<R>`) and must
/// not capture anything; it coerces to a `fn(E) -> Result<R>` and is stored in
/// the `mirage_entries` linker section, so it exists identically in the
/// embedder and any re-exec'd child. `E: DeserializeOwned`, `R: Serialize`.
///
/// ```ignore
/// register_in_vfs_entry!("double", |env: DoubleEnv| -> Result<DoubleOut> {
///     Ok(DoubleOut { value: env.value * 2 })
/// });
/// ```
#[macro_export]
macro_rules! register_in_vfs_entry {
    ($name:literal, $closure:expr) => {
        const _: () = {
            #[used]
            #[unsafe(link_section = "mirage_entries")]
            static MIRAGE_VFS_ENTRY: ::std::sync::LazyLock<$crate::tracer::in_vfs::InVfsEntry> =
                ::std::sync::LazyLock::new(|| {
                    let f = $closure;
                    $crate::tracer::in_vfs::InVfsEntry::new(
                        $name,
                        $crate::tracer::in_vfs::adapter(f),
                    )
                });
        };
    };
}

/// The registry: entry name → type-erased call. Built lazily by scanning the
/// `mirage_entries` section (linkme pattern), so constructor order is never
/// load-bearing.
static REGISTRY: OnceLock<
    Mutex<HashMap<&'static str, &'static (dyn Fn(&[u8]) -> Result<Vec<u8>, String> + Send + Sync)>>,
> = OnceLock::new();

/// The lib's own dummy entry so the section always exists (and the linker's
/// `__start_`/`__stop_` symbols are defined) whenever this code is linked.
fn dummy_call(_: &[u8]) -> Result<Vec<u8>, String> {
    unreachable!("the dummy entry is never invoked")
}

#[used]
#[unsafe(link_section = "mirage_entries")]
static MIRAGE_ENTRIES_DUMMY: LazyLock<InVfsEntry> = LazyLock::new(|| InVfsEntry {
    name: "__mirage_entries_dummy__",
    call: &dummy_call,
});

/// Scan the `mirage_entries` section and populate the registry. Idempotent;
/// call before any lookup (the child-side trampoline does this too).
pub(crate) fn build_registry() -> &'static Mutex<
    HashMap<&'static str, &'static (dyn Fn(&[u8]) -> Result<Vec<u8>, String> + Send + Sync)>,
> {
    REGISTRY.get_or_init(|| {
        // Force the dummy's object to be linked even when codegen units split
        // this module: the linker needs the `mirage_entries` section to exist
        // for the `__start_`/`__stop_` symbols it defines. (black_box: opaque,
        // so the reference survives optimization.)
        std::hint::black_box(&MIRAGE_ENTRIES_DUMMY);
        // SAFETY: the linker defines these symbols for the `mirage_entries`
        // section (GNU ld and lld); the dummy above guarantees the section
        // exists whenever this code is linked. All elements are the same type
        // (same size/alignment), so the section scans as a contiguous slice.
        #[allow(improper_ctypes)]
        unsafe extern "C" {
            #[link_name = "__start_mirage_entries"]
            static START: LazyLock<InVfsEntry>;
            #[link_name = "__stop_mirage_entries"]
            static STOP: LazyLock<InVfsEntry>;
        }
        let start = std::ptr::addr_of!(START) as usize;
        let stop = std::ptr::addr_of!(STOP) as usize;
        let count = (stop - start) / std::mem::size_of::<LazyLock<InVfsEntry>>();
        let entries: &[LazyLock<InVfsEntry>] =
            unsafe { std::slice::from_raw_parts(start as *const _, count) };

        let mut map = HashMap::new();
        for entry in entries {
            let entry = LazyLock::force(entry);
            if !entry.name.starts_with("__mirage_") {
                map.insert(entry.name, entry.call);
            }
        }
        Mutex::new(map)
    })
}

/// The child-side payload: everything the trampoline needs to run an entry
/// instead of exec'ing a guest binary. Serialized over the payload pipe (same
/// framing as `TrampolinePayload`).
pub(crate) struct ClosurePayload {
    pub(crate) write_error_fd: i32,
    pub(crate) sync_pipe_read: i32,
    pub(crate) host_workdir: PathBuf,
    pub(crate) name: CString,
    pub(crate) env_fd: i32,
    pub(crate) result_fd: i32,
    pub(crate) seccomp: bool,
}

impl ClosurePayload {
    pub(crate) fn serialize(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&self.write_error_fd.to_le_bytes());
        buf.extend_from_slice(&self.sync_pipe_read.to_le_bytes());
        buf.extend_from_slice(&self.env_fd.to_le_bytes());
        buf.extend_from_slice(&self.result_fd.to_le_bytes());
        buf.push(self.seccomp as u8);

        let workdir_bytes = self.host_workdir.as_os_str().as_bytes();
        buf.extend_from_slice(&(workdir_bytes.len() as u32).to_le_bytes());
        buf.extend_from_slice(workdir_bytes);

        let name_bytes = self.name.as_bytes_with_nul();
        buf.extend_from_slice(&(name_bytes.len() as u32).to_le_bytes());
        buf.extend_from_slice(name_bytes);

        buf
    }

    pub(crate) fn read_from_fd(fd: i32) -> Result<Self> {
        let data = read_fd_to_end(fd)?;
        let mut cursor = 0usize;

        let write_error_fd = read_i32(&data, &mut cursor)?;
        let sync_pipe_read = read_i32(&data, &mut cursor)?;
        let env_fd = read_i32(&data, &mut cursor)?;
        let result_fd = read_i32(&data, &mut cursor)?;
        let seccomp = read_u8(&data, &mut cursor)? != 0;

        let workdir_len = read_u32(&data, &mut cursor)? as usize;
        let workdir = OsStr::from_bytes(take(&data, &mut cursor, workdir_len)?).to_os_string();

        let name_len = read_u32(&data, &mut cursor)? as usize;
        let name_bytes = take(&data, &mut cursor, name_len)?;
        let name = CString::new(name_bytes[..name_bytes.len().saturating_sub(1)].to_vec())
            .context("entry name contains a NUL")?;

        Ok(Self {
            write_error_fd,
            sync_pipe_read,
            host_workdir: PathBuf::from(workdir),
            name,
            env_fd,
            result_fd,
            seccomp,
        })
    }
}

fn take<'a>(data: &'a [u8], cursor: &mut usize, n: usize) -> Result<&'a [u8]> {
    if *cursor + n > data.len() {
        anyhow::bail!("ClosurePayload underflow");
    }
    let s = &data[*cursor..*cursor + n];
    *cursor += n;
    Ok(s)
}

fn read_i32(data: &[u8], cursor: &mut usize) -> Result<i32> {
    Ok(i32::from_le_bytes(take(data, cursor, 4)?.try_into()?))
}

fn read_u32(data: &[u8], cursor: &mut usize) -> Result<u32> {
    Ok(u32::from_le_bytes(take(data, cursor, 4)?.try_into()?))
}

fn read_u8(data: &[u8], cursor: &mut usize) -> Result<u8> {
    Ok(take(data, cursor, 1)?[0])
}

/// Child-side dispatch (runs in the trampoline, in the traced child): mirror
/// the guest bootstrap protocol — seize barrier / traceme, chdir, seccomp
/// install — then run the entry **in place of the guest exec**. The serialized
/// `Result<R, String>` is written to the result memfd; `_exit(0)` on success,
/// `_exit(1)` on failure (so `wait()` always works).
pub(crate) fn dispatch_closure(payload: ClosurePayload) {
    unsafe {
        libc::fcntl(payload.write_error_fd, libc::F_SETFD, libc::FD_CLOEXEC);
    }

    let outcome = (|| -> Result<()> {
        if payload.seccomp {
            crate::tracer::bootstrap::await_parent_seize(payload.sync_pipe_read)
                .map_err(|e| anyhow!("await parent seize: {e}"))?;
        } else {
            nix::sys::ptrace::traceme().map_err(|e| anyhow!("traceme: {e}"))?;
            nix::sys::signal::raise(nix::sys::signal::Signal::SIGSTOP)
                .map_err(|e| anyhow!("raise SIGSTOP: {e}"))?;
        }
        unsafe { libc::close(payload.sync_pipe_read) };

        if !payload.host_workdir.as_os_str().is_empty() {
            // chdir *before* the seccomp filter install (same rationale as the
            // guest path: the host-path chdir must never be VFS-rewritten).
            nix::unistd::chdir(payload.host_workdir.as_path())
                .map_err(|e| anyhow!("chdir: {e}"))?;
        }
        if payload.seccomp {
            crate::tracer::seccomp::set_no_new_privs()
                .map_err(|e| anyhow!("set_no_new_privs: {e}"))?;
            crate::tracer::seccomp::install_filter().map_err(|e| anyhow!("install_filter: {e}"))?;
        }
        // Bootstrap protocol done; the error pipe is no longer needed.
        unsafe { libc::close(payload.write_error_fd) };

        // There is no re-exec for closures, so no execve-stop fires; the
        // parent's setup wait (ForkParent::wait_for_closure_setup_stop) blocks
        // on this SIGSTOP. The stop is consumed by the parent and the
        // hypervisor resumes us — a clean, dispatch-free handover point.
        nix::sys::signal::raise(nix::sys::signal::Signal::SIGSTOP)
            .map_err(|e| anyhow!("raise SIGSTOP: {e}"))?;

        // Read + deserialize the environment.
        let env_bytes = {
            // The env memfd's cursor is wherever the parent left it.
            unsafe { libc::lseek(payload.env_fd, 0, libc::SEEK_SET) };
            read_fd_to_end(payload.env_fd)?
        };
        unsafe { libc::close(payload.env_fd) };

        // Look up the entry and run it.
        let call = build_registry()
            .lock()
            .unwrap()
            .get(
                payload
                    .name
                    .to_str()
                    .map_err(|_| anyhow!("name not UTF-8"))?,
            )
            .copied()
            .ok_or_else(|| anyhow!("no in-VFS entry {:?} registered", payload.name))?;

        let envelope: Vec<u8> =
            match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| call(&env_bytes))) {
                Ok(Ok(bytes)) => bytes,
                Ok(Err(e)) => {
                    // Adapter-level failure (env decode): write an Err envelope so
                    // the parent still surfaces a typed error.
                    serde_json::to_vec(&Err::<serde_json::Value, String>(e))
                        .map_err(|e| anyhow!("serialize error envelope: {e}"))?
                }
                Err(panic) => {
                    // A panic inside the entry must not abort the guest silently:
                    // surface it as an Err envelope.
                    let msg = panic
                        .downcast_ref::<&str>()
                        .map(|s| s.to_string())
                        .or_else(|| panic.downcast_ref::<String>().cloned())
                        .unwrap_or_else(|| "entry panicked".to_string());
                    serde_json::to_vec(&Err::<serde_json::Value, String>(format!(
                        "in-VFS entry panicked: {msg}"
                    )))
                    .map_err(|e| anyhow!("serialize panic envelope: {e}"))?
                }
            };

        // Write the result (overwriting whatever the memfd held).
        unsafe { libc::lseek(payload.result_fd, 0, libc::SEEK_SET) };
        write_fd_all(payload.result_fd, &envelope)?;
        unsafe { libc::close(payload.result_fd) };
        Ok(())
    })();

    match outcome {
        Ok(()) => unsafe { libc::_exit(0) },
        Err(e) => {
            // Best-effort: write an Err envelope so `join` surfaces the
            // failure, then exit 1.
            let envelope = serde_json::to_vec(&Err::<serde_json::Value, String>(format!("{e:#}")))
                .unwrap_or_default();
            unsafe {
                libc::lseek(payload.result_fd, 0, libc::SEEK_SET);
                let _ = libc::write(
                    payload.result_fd,
                    envelope.as_ptr() as *const libc::c_void,
                    envelope.len(),
                );
                libc::_exit(1);
            }
        }
    }
}

/// A live in-VFS task: the running closure guest plus the result memfd.
/// The piped stdio ends are reachable through [`InVfsTask::child`] while it
/// runs. Dropping the task does **not** kill the guest (standard `Child`
/// semantics); `join` reaps it.
pub struct InVfsTask<R> {
    /// The underlying guest handle (hypervisor thread, piped ends).
    pub child: Child,
    result_fd: OwnedFd,
    marker: std::marker::PhantomData<R>,
}

impl<R> std::fmt::Debug for InVfsTask<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InVfsTask")
            .field("child", &self.child)
            .finish()
    }
}

impl<R: serde::de::DeserializeOwned> InVfsTask<R> {
    /// Block until the entry finishes and return its typed result. A panic or
    /// error inside the entry surfaces as an `Err` (via the serialized
    /// `Result<R, String>` envelope).
    pub fn join(self) -> Result<R> {
        // The exit status is only the success/failure byte; the real payload
        // is the result memfd. Wait first so the memfd is fully written.
        self.child.wait()?;
        let bytes = {
            unsafe { libc::lseek(self.result_fd.as_raw_fd(), 0, libc::SEEK_SET) };
            read_fd_to_end(self.result_fd.as_raw_fd())?
        };
        let result: Result<R, String> = serde_json::from_slice(&bytes)
            .context("failed to decode the in-VFS result envelope")?;
        result.map_err(|e| anyhow!("in-VFS entry failed: {e}"))
    }

    /// Non-blocking probe for the guest's exit status ([`Child::exit_code`]).
    pub fn exit_code(&mut self) -> Option<std::process::ExitStatus> {
        self.child.exit_code()
    }
}

/// Parent-side spawn: serialize the env into a memfd, build the closure
/// bootstrap, and start the guest (thread-per-guest hypervisor, same as
/// `Mirage::start`).
pub(crate) fn spawn_closure<E, R>(
    opts: BootstrapOptions,
    name: &str,
    env: &E,
) -> Result<InVfsTask<R>>
where
    E: serde::Serialize + serde::de::DeserializeOwned + Send + 'static,
    R: serde::Serialize + serde::de::DeserializeOwned + Send + 'static,
{
    // Fail fast on unknown entries (before forking any guest).
    let registry = build_registry();
    if registry.lock().unwrap().get(name).is_none() {
        return Err(anyhow!(
            "no in-VFS entry {name:?} is registered — use mirage::register_in_vfs_entry! \
             in the binary that calls run_in_vfs/spawn_in_vfs"
        ));
    }

    let env_bytes =
        serde_json::to_vec(env).context("failed to serialize the in-VFS environment")?;
    let env_fd = create_secret_fd("mirage-vfs-env")?;
    write_fd_all(env_fd.as_raw_fd(), &env_bytes)?;

    let result_fd = create_secret_fd("mirage-vfs-result")?;

    let init = match Bootstrap::new_closure(
        opts,
        crate::tracer::bootstrap::ClosureSpec {
            name: CString::new(name).context("entry name contains a NUL")?,
            env_fd: env_fd.as_raw_fd(),
            result_fd: result_fd.as_raw_fd(),
        },
    )? {
        Bootstrap::Init(init) => init,
        _ => unreachable!("Bootstrap::new_closure must produce Bootstrap::Init"),
    };
    let child = Child::spawn(init)?;

    // The child inherited its own copies of the fds at posix_spawn; the
    // parent's env copy is no longer needed (closing it does not affect the
    // child's table entry). Mark both CLOEXEC for hygiene.
    drop(env_fd);
    unsafe {
        libc::fcntl(result_fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC);
    }

    Ok(InVfsTask {
        child,
        result_fd,
        marker: std::marker::PhantomData,
    })
}

/// A private file for payloads: `memfd_create` (Linux 3.17+), falling back to
/// an unlinked temp file (portable, incl. old Android/Termux kernels). Not
/// CLOEXEC — the child inherits these fds through posix_spawn's exec.
fn create_secret_fd(name: &str) -> Result<OwnedFd> {
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    const SYS_MEMFD_CREATE: libc::c_long = if cfg!(target_arch = "x86_64") {
        319
    } else {
        385
    };
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    const SYS_MEMFD_CREATE: libc::c_long = -1;

    let c_name = CString::new(name).unwrap_or_else(|_| CString::new("mirage-vfs").unwrap());
    let fd = unsafe { libc::syscall(SYS_MEMFD_CREATE, c_name.as_ptr(), 0) };
    if fd >= 0 {
        // SAFETY: fresh fd from the kernel, exclusively ours.
        return Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) });
    }

    // Fallback: an unlinked temp file (O_TMPFILE when available).
    let dir = std::env::temp_dir();
    let path = dir.join(format!(
        ".mirage-vfs-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&path)
        .with_context(|| {
            format!(
                "failed to create the in-VFS payload file at {}",
                path.display()
            )
        })?;
    let _ = std::fs::remove_file(&path); // unlinked: the fd stays valid
    Ok(file.into())
}

fn read_fd_to_end(fd: i32) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let n = unsafe { libc::read(fd, chunk.as_mut_ptr() as *mut libc::c_void, chunk.len()) };
        if n > 0 {
            data.extend_from_slice(&chunk[..n as usize]);
        } else if n == 0 {
            break;
        } else {
            let err = Errno::last();
            if err == Errno::EINTR {
                continue;
            }
            anyhow::bail!("read from in-VFS payload fd failed: {err}");
        }
    }
    Ok(data)
}

fn write_fd_all(fd: i32, bytes: &[u8]) -> Result<()> {
    let mut written = 0usize;
    while written < bytes.len() {
        let n = unsafe {
            libc::write(
                fd,
                bytes[written..].as_ptr() as *const libc::c_void,
                bytes.len() - written,
            )
        };
        if n > 0 {
            written += n as usize;
        } else if n == -1 && Errno::last() == Errno::EINTR {
            continue;
        } else {
            anyhow::bail!(
                "write to in-VFS payload fd failed: {}",
                io::Error::last_os_error()
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::{Deserialize, Serialize};

    #[derive(Serialize, Deserialize, PartialEq, Debug)]
    struct TestEnv {
        n: i64,
    }
    #[derive(Serialize, Deserialize, PartialEq, Debug)]
    struct TestOut {
        doubled: i64,
    }

    fn double(env: TestEnv) -> Result<TestOut> {
        Ok(TestOut { doubled: env.n * 2 })
    }

    /// The adapter erases a typed entry into the envelope channel and back.
    #[test]
    fn test_adapter_roundtrip() {
        let call = adapter::<TestEnv, TestOut>(double);
        let env = serde_json::to_vec(&TestEnv { n: 21 }).unwrap();
        let envelope = call(&env).unwrap();
        let result: Result<TestOut, String> = serde_json::from_slice(&envelope).unwrap();
        assert_eq!(result.unwrap(), TestOut { doubled: 42 });
    }

    /// An environment that fails to decode surfaces as an Err envelope
    /// (before the entry is ever called).
    #[test]
    fn test_adapter_env_decode_error() {
        let call = adapter::<TestEnv, TestOut>(double);
        let err = call(b"not-json").unwrap_err();
        assert!(!err.is_empty(), "expected a decode error message");
    }

    /// `build_registry` scans the section and filters the lib's own dummy;
    /// only macro-registered entries reach the map.
    #[test]
    fn test_build_registry_filters_dummy() {
        let reg = build_registry();
        let map = reg.lock().unwrap();
        assert_eq!(map.len(), 1, "only the macro-registered test entry");
        assert!(
            map.keys().all(|k| !k.starts_with("__mirage_")),
            "reserved names never reach the map"
        );
    }

    /// A macro-registered entry appears in the registry via the section scan
    /// and actually runs (macro → section → scan → LazyLock force → call).
    #[test]
    fn test_registry_finds_and_runs_registered_entry() {
        let reg = build_registry();
        let map = reg.lock().unwrap();
        let call = *map
            .get("unit_test_entry")
            .expect("the macro-registered entry must be in the registry");
        drop(map);
        let env = serde_json::to_vec(&UnitTestEnv { n: 3 }).unwrap();
        let envelope = call(&env).unwrap();
        let result: Result<UnitTestOut, String> = serde_json::from_slice(&envelope).unwrap();
        assert_eq!(result.unwrap(), UnitTestOut { doubled: 6 });
    }

    /// The payload fds (memfd, with a temp-file fallback) round-trip bytes.
    #[test]
    fn test_secret_fd_roundtrip() {
        let fd = create_secret_fd("mirage-vfs-test").unwrap();
        write_fd_all(fd.as_raw_fd(), b"payload").unwrap();
        unsafe { libc::lseek(fd.as_raw_fd(), 0, libc::SEEK_SET) };
        let data = read_fd_to_end(fd.as_raw_fd()).unwrap();
        assert_eq!(data, b"payload");
    }
}

// A real entry registered through the macro, for the in-process registry test
// below: the section scan must find it (and run it) in this test binary.
crate::register_in_vfs_entry!(
    "unit_test_entry",
    |env: UnitTestEnv| -> anyhow::Result<UnitTestOut> { Ok(UnitTestOut { doubled: env.n * 2 }) }
);

#[derive(serde::Serialize, serde::Deserialize)]
struct UnitTestEnv {
    n: i64,
}
#[derive(serde::Serialize, serde::Deserialize, PartialEq, Debug)]
struct UnitTestOut {
    doubled: i64,
}
