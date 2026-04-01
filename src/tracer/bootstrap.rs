use anyhow::{Context, Result, anyhow, bail};
use libc::{O_CLOEXEC, O_NONBLOCK, pipe2};
use nix::errno::Errno;
use nix::sys::signal::Signal;
use nix::sys::wait::{WaitPidFlag, WaitStatus, waitpid};
use nix::sys::{ptrace, signal, wait};
use nix::unistd::{ForkResult, Pid, chdir, execve, fork};
use std::collections::HashMap;
use std::ffi::CString;
use std::fmt::Display;
use std::iter::once;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};
use util::into_c_strings;

use tracing::info;

use crate::{
    tracee::process::TraceeProcess,
    tracer::{
        process::SupervisedProcess,
        vfs::{FsOp, Symlinks, VFS},
    },
};

use util::{format::truncating_join, into_c_string};

#[repr(i32)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Ord, PartialOrd, Debug)]
pub enum StartupStage {
    Traceme = 1,
    RaiseStop,
    Chdir,
    Execve,
    ICantEven,
}

impl StartupStage {
    pub fn from(i: i32) -> Self {
        match i {
            1 => StartupStage::Traceme,
            2 => StartupStage::RaiseStop,
            3 => StartupStage::Chdir,
            4 => StartupStage::Execve,
            5 => StartupStage::ICantEven,
            invalid => panic!("Invalid startup stage: {}", invalid),
        }
    }

    fn errno_decorator(self) -> impl FnOnce(Errno) -> (StartupStage, Errno) {
        move |err| (self, err)
    }
}

impl Display for StartupStage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StartupStage::Traceme => write!(f, "Traceme"),
            StartupStage::RaiseStop => write!(f, "RaiseStop"),
            StartupStage::Chdir => write!(f, "Chdir"),
            StartupStage::Execve => write!(f, "Execve"),
            StartupStage::ICantEven => write!(f, "ICantEven"),
        }
    }
}

#[derive(Debug)]
pub struct BootstrapInit {
    pub vfs: VFS,
    pub host_workdir: PathBuf,
    pub guest_workdir: PathBuf,
    pub c_host_cmd: CString,
    pub argv: Vec<CString>,
    pub envp: Vec<CString>,
    pub quiet: bool,
}

#[derive(Debug)]
pub struct BootstrapForkChild {
    pub write_error_fd: i32,
    pub host_workdir: PathBuf,
    pub host_cmd: CString,
    pub argv: Vec<CString>,
    pub envp: Vec<CString>,
    pub quiet: bool,
}

#[derive(Debug)]
pub struct BootstrapForkParent {
    pub tracee: TraceeProcess,
    pub read_error_fd: i32,
    pub vfs: VFS,
    pub guest_workdir: PathBuf,
}

#[derive(Debug)]
pub struct BootstrapHandover {
    pub vfs: VFS,
    pub root_child: SupervisedProcess,
}

#[derive(Debug)]
pub enum Bootstrap {
    Init(BootstrapInit),
    ForkChild(BootstrapForkChild),
    ForkParent(BootstrapForkParent),
    Handover(Box<BootstrapHandover>),
}

impl Bootstrap {
    pub fn new(
        vfs: VFS,
        workdir: PathBuf,
        cmd: String,
        args: Vec<String>,
        keep_env: bool,
        quiet: bool,
    ) -> Result<Self> {
        let (c_cmd, c_argv, c_envp) = Self::build_execv_arguments(cmd, args, keep_env)?;

        let resolved_workdir = vfs
            .resolve(&workdir, FsOp::Read, Symlinks::Leave, &workdir)
            .with_context(|| format!("Failed to resolve workdir {:?}", workdir))?
            .host_path;

        let resolved_command = &vfs
            .resolve(
                Path::new(&*c_cmd.to_string_lossy()),
                FsOp::Read,
                Symlinks::Follow,
                &workdir,
            )
            .with_context(|| format!("Failed to resolve command {:?}", c_cmd))?
            .host_path;

        let c_resolved_command = into_c_string(resolved_command.to_string_lossy().into_owned())?;

        // Note: We used to do interpreter rewriting here, but that requires setting up
        // LD_LIBRARY_PATH and other environment variables which is complex.
        // Instead, we rely on the hypervisor to handle dynamically linked binaries
        // by intercepting the loader's open() calls.

        Ok(Bootstrap::Init(BootstrapInit {
            vfs,
            host_workdir: resolved_workdir,
            guest_workdir: workdir,
            c_host_cmd: c_resolved_command,
            argv: c_argv,
            envp: c_envp,
            quiet,
        }))
    }

    pub fn dispatch(self) -> Result<Self> {
        match self {
            Bootstrap::Init(i) => i.dispatch(),
            Bootstrap::ForkChild(c) => c.dispatch(),
            Bootstrap::ForkParent(p) => p.dispatch().map(|h| Bootstrap::Handover(Box::new(h))),
            res @ Bootstrap::Handover(_) => Ok(res),
        }
    }

    fn build_execv_arguments(
        cmd: String,
        args: Vec<String>,
        keep_env: bool,
    ) -> Result<(CString, Vec<CString>, Vec<CString>), anyhow::Error> {
        let c_cmd = into_c_string(cmd.clone())?;

        let c_argv: Vec<CString> = into_c_strings(
            once(cmd.clone()) // argv[0] is always the command itself
                .chain(args), // ... followed by its arguments
        )?;

        let env_map = if keep_env {
            std::env::vars().collect::<HashMap<String, String>>()
        } else {
            HashMap::with_capacity(0)
        };

        let c_envp: Vec<CString> = into_c_strings(env_map.iter().map(|(k, v)| format!("{k}={v}")))?;

        Ok((c_cmd, c_argv, c_envp))
    }
}

impl BootstrapInit {
    fn create_child_error_pipe() -> Result<(i32, i32)> {
        let mut error_fds = [0; 2];
        Errno::result(unsafe { pipe2(error_fds.as_mut_ptr(), O_CLOEXEC | O_NONBLOCK) })?;
        let [read_error_fd, write_error_fd] = error_fds;
        Ok((read_error_fd, write_error_fd))
    }

    pub fn dispatch(self) -> Result<Bootstrap> {
        let (read_error_fd, write_error_fd) = Self::create_child_error_pipe()?;

        let env_preview = truncating_join(
            self.envp.iter().map(|cs| cs.to_str().unwrap()),
            " ",
            250,
            "...",
        );

        info!(host_workdir = ?self.host_workdir, host_cmd = ?self.c_host_cmd, argv = ?self.argv, envp = env_preview, "Forking and executing command under tracing hypervisor");

        match unsafe { fork() } {
            Ok(ForkResult::Child) => {
                unsafe { libc::close(read_error_fd) };
                Bootstrap::ForkChild(BootstrapForkChild {
                    write_error_fd,
                    host_workdir: self.host_workdir,
                    host_cmd: self.c_host_cmd,
                    argv: self.argv,
                    envp: self.envp,
                    quiet: self.quiet,
                })
                .dispatch()
            }
            Ok(ForkResult::Parent { child }) => {
                unsafe { libc::close(write_error_fd) };
                Bootstrap::ForkParent(BootstrapForkParent {
                    tracee: TraceeProcess::new(child),
                    read_error_fd,
                    vfs: self.vfs,
                    guest_workdir: self.guest_workdir,
                })
                .dispatch()
            }
            Err(e) => Err(anyhow!(e).context("Fork failed")),
        }
    }
}

impl BootstrapForkChild {
    pub fn dispatch(self) -> Result<Bootstrap> {
        let result = (|| -> std::result::Result<(), (StartupStage, Errno)> {
            ptrace::traceme().map_err(StartupStage::Traceme.errno_decorator())?;
            signal::raise(Signal::SIGSTOP).map_err(StartupStage::RaiseStop.errno_decorator())?;

            if self.quiet {
                use std::os::unix::io::IntoRawFd;
                // Open /dev/null for reading (stdin) and writing (stdout/stderr)
                let dev_null_read = std::fs::File::open("/dev/null").unwrap();
                let dev_null_write = std::fs::File::create("/dev/null").unwrap();
                unsafe {
                    // Redirect stdin, stdout, stderr to /dev/null
                    let read_fd = dev_null_read.into_raw_fd();
                    libc::dup2(read_fd, 0);
                    // dup2 closes the target fd, so read_fd is now closed if != 0
                    // Only close explicitly if > 0 (wasn't fd 0)
                    if read_fd > 0 {
                        libc::close(read_fd);
                    }

                    let write_fd = dev_null_write.into_raw_fd();
                    libc::dup2(write_fd, 1);
                    libc::dup2(write_fd, 2);
                    // dup2 closes the target fd, so write_fd is now closed if != 1 && != 2
                    // Only close explicitly if > 2 (wasn't stdin/stdout/stderr)
                    if write_fd > 2 {
                        libc::close(write_fd);
                    }
                }
            }

            if !self.host_workdir.as_os_str().is_empty() {
                chdir(self.host_workdir.as_path())
                    .map_err(StartupStage::Chdir.errno_decorator())?;
            }

            execve(&self.host_cmd, &self.argv, &self.envp)
                .map(|_| ())
                .map_err(StartupStage::Execve.errno_decorator())?;

            // we should never reach here but let's keep the compiler happy
            Err((StartupStage::ICantEven, Errno::last()))
        })();

        if let Err((stage, errno)) = result {
            let err_data = [stage as i32, errno as i32];
            unsafe {
                libc::write(self.write_error_fd, err_data.as_ptr() as *const _, 8);
                libc::_exit(1);
            }
        }
        unsafe { libc::_exit(0) };
    }
}

impl BootstrapForkParent {
    fn read_child_status_pipe(
        read_fd: i32,
        child: Pid,
    ) -> Result<Option<(StartupStage, Errno)>, anyhow::Error> {
        let mut err_buf = [0i32; 2];
        let mut attempts = 0;

        // TODO: Reason around the possible failure modes of this read loop;
        // 1. Do the caught errors propagate correctly?
        // 2. Does success propagate correctly?
        // 3. Are there error conditions which aren't caught?
        // 4. Are there valid workflows which are handled incorrectly?
        let startup_err = loop {
            let bytes = unsafe { libc::read(read_fd, err_buf.as_mut_ptr() as *mut _, 8) };

            if bytes == 8 {
                let [stage, errno] = err_buf;

                let stage = StartupStage::from(stage);
                let errno = Errno::from_raw(errno);

                break Some((stage, errno));
            } else if bytes == 0 {
                break None; // SUCCESS: Pipe closed by CLOEXEC
            } else if bytes == -1
                && Errno::last() == Errno::EAGAIN
                && let Ok(WaitStatus::Exited(_, _)) | Ok(WaitStatus::Signaled(_, _, _)) =
                    wait::waitpid(child, Some(WaitPidFlag::WNOHANG))
            {
                return Err(anyhow!(Errno::last()).context("Child died during startup"));
            }

            attempts += 1;
            if attempts > 100 {
                let _ = signal::kill(child, Signal::SIGKILL);

                // Await the process so it doesn't become a zombie
                let _ = wait::waitpid(child, None);

                return Err(anyhow!(Errno::last()).context("No response from child (timeout)"));
            }

            thread::sleep(Duration::from_millis(2));
        };

        unsafe { libc::close(read_fd) };

        Ok(startup_err)
    }

    fn dispatch(self) -> anyhow::Result<BootstrapHandover> {
        let child_pid = self.tracee.pid;
        let total_start = Instant::now();

        // 1. Catch raise(SIGSTOP) from the child
        let status = waitpid(child_pid, None).context("Failed initial waitpid")?;
        match status {
            WaitStatus::Stopped(_, Signal::SIGSTOP) => {}
            _ => bail!("Unexpected status waiting for SIGSTOP: {:?}", status),
        }

        // 2. Set minimal flags. TRACEEXEC is key. EXITKILL for safety.
        let minimal_opts = ptrace::Options::PTRACE_O_EXITKILL
            | ptrace::Options::PTRACE_O_TRACESYSGOOD
            | ptrace::Options::PTRACE_O_TRACEEXEC;

        ptrace::setoptions(child_pid, minimal_opts).with_context(|| {
            format!(
                "Failed to set ptrace options for child {:?}: {:?}",
                child_pid, minimal_opts,
            )
        })?;

        // 3. Let the child continue until EXECVE is done.
        // We use CONT to skip the old address space's dying breaths.
        ptrace::cont(child_pid, None).context("Failed to continue child")?;

        // 4. WAIT FOR EXECVE STOP
        // The kernel stops the child exactly before the first instruction of the new binary.
        let status = waitpid(child_pid, None).context("Failed waiting for execve stop")?;

        // Check error pipe to see if execve (or previous steps) failed
        if let Ok(Some((stage, errno))) =
            Self::read_child_status_pipe(self.read_error_fd, child_pid)
        {
            return Err(errno).context(format!("Child startup failed at stage [{:?}]", stage));
        }

        if status
            == WaitStatus::PtraceEvent(
                child_pid,
                Signal::SIGTRAP,
                ptrace::Event::PTRACE_EVENT_EXEC as i32,
            )
        {
            // Enable fork/vfork/clone/exit tracing so the hypervisor can
            // supervise the entire process tree, not just the root child.
            let full_opts = ptrace::Options::PTRACE_O_EXITKILL
                | ptrace::Options::PTRACE_O_TRACESYSGOOD
                | ptrace::Options::PTRACE_O_TRACEEXEC
                | ptrace::Options::PTRACE_O_TRACEFORK
                | ptrace::Options::PTRACE_O_TRACEVFORK
                | ptrace::Options::PTRACE_O_TRACECLONE
                | ptrace::Options::PTRACE_O_TRACEEXIT;

            ptrace::setoptions(child_pid, full_opts).with_context(|| {
                format!(
                    "Failed to set full ptrace options for child {:?}",
                    child_pid
                )
            })?;

            // Create the root process context with the guest's intended cwd,
            // so that relative paths resolve correctly from the start.
            let root_ctx = SupervisedProcess::new(self.tracee);
            root_ctx.env.borrow_mut().cwd = self.guest_workdir.clone();

            // Snapshot inherited directory FDs so *at syscalls can resolve
            // relative paths against them.
            let mut root_ctx = root_ctx;
            self.populate_initial_fds(&mut root_ctx)?;

            info!(elapsed = ?total_start.elapsed(), "Bootstrap complete");

            Ok(BootstrapHandover {
                vfs: self.vfs,
                root_child: root_ctx,
            })
        } else {
            bail!("Child did not reach execve. Status: {:?}", status);
        }
    }

    fn populate_initial_fds(&self, ctx: &mut SupervisedProcess) -> Result<()> {
        // Only track directory FDs for path resolution.
        // Standard streams (0, 1, 2) and other non-directory FDs should NOT be tracked
        // because they can never be valid dirfd arguments for *at syscalls.
        // Tracking them causes path resolution bugs (e.g., resolving relative to /dev/pts/1).
        let process = match procfs::process::Process::new(ctx.pid.as_raw()) {
            Ok(p) => p,
            Err(e) => {
                tracing::warn!(
                    ?e,
                    "Failed to open process info via procfs during bootstrap"
                );
                return Ok(());
            }
        };

        match process.fd() {
            Ok(fds) => {
                for fd_info in fds {
                    match fd_info {
                        Ok(fd) => {
                            let raw_fd = fd.fd as u64;

                            // Skip standard streams - they are never directories
                            if raw_fd <= 2 {
                                continue;
                            }

                            match fd.target {
                                procfs::process::FDTarget::Path(path) => {
                                    // Only track if it's a directory
                                    if path.is_dir() {
                                        let guest_path = self.vfs.mask_path(&path).unwrap_or(path);
                                        ctx.env.borrow_mut().fd_paths.insert(raw_fd, guest_path);
                                    }
                                }
                                _ => {
                                    // Ignore non-path FDs (sockets, pipes, etc.)
                                }
                            }
                        }
                        Err(e) => {
                            tracing::warn!(?e, "Failed to read FD info");
                        }
                    }
                }
            }
            Err(e) => {
                tracing::warn!(?e, "Failed to read FDs from procfs");
            }
        }
        Ok(())
    }
}
