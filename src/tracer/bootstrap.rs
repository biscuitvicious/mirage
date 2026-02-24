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
use std::time::Duration;
use syscalls::Sysno;
use tracing::{debug, error, info, info_span};

use crate::{
    Data, Order, Serde,
    tracee::{
        arch::native::InstructionPointer, get_syscall_info::SyscallInfo, process::TraceeProcess,
    },
    tracer::{
        hypervisor::{ProcessContext, SyscallBoundary},
        memory::track::TracerScratchArea,
        vfs::{FsOp, Symlinks, VFS},
    },
    types::{into_c_string, truncating_join},
};

#[repr(i32)]
#[derive(Data!, Order!, Serde!, Debug)]
pub enum StartupStage {
    Traceme = 1,
    RaiseStop,
    Chdir,
    Execve,
    ICantEven,
    FilterEnv,
}

impl StartupStage {
    pub fn from(i: i32) -> Self {
        match i {
            1 => StartupStage::Traceme,
            2 => StartupStage::RaiseStop,
            3 => StartupStage::Chdir,
            4 => StartupStage::Execve,
            5 => StartupStage::ICantEven,
            6 => StartupStage::FilterEnv,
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
            StartupStage::FilterEnv => write!(f, "FilterEnv"),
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
    pub root_child: ProcessContext,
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
        let (c_cmd, mut c_argv, c_envp) = Self::build_execv_arguments(cmd, args, keep_env)?;

        let resolved_workdir = vfs
            .resolve(&workdir, FsOp::Read, Symlinks::Leave, None)
            .with_context(|| format!("Failed to resolve workdir {:?}", workdir))?
            .host_path;

        let mut c_resolved_command = into_c_string(
            vfs.resolve(
                Path::new(&*c_cmd.to_string_lossy()),
                FsOp::Read,
                Symlinks::Follow,
                None,
            )
            .with_context(|| format!("Failed to resolve command {:?}", c_cmd))?
            .host_path
            .to_string_lossy()
            .into_owned(),
        )?;

        // Check for PT_INTERP in the resolved host binary
        if let Some(interp) =
            crate::tracer::elf::read_elf_interp(Path::new(&*c_resolved_command.to_string_lossy()))?
        {
            // Resolve the interpreter path
            let interp_res = vfs.resolve(Path::new(&interp), FsOp::Read, Symlinks::Follow, None)?;

            // If the interpreter is virtualized (host path != guest path), we must rewrite the execve
            // to invoke the loader directly, passing the original binary as an argument.
            // This is critical during bootstrap because the hypervisor is not yet active to intercept
            // the loader's open() calls if we were to pass the guest path.
            if interp_res.guest_path != interp_res.host_path {
                info!(
                    ?interp,
                    host_interp = ?interp_res.host_path,
                    "Rewriting bootstrap execve for virtualized interpreter"
                );

                let c_host_interp =
                    into_c_string(interp_res.host_path.to_string_lossy().into_owned())?;

                // Prepend interpreter to argv: [loader, original_binary, args...]
                // Note: c_argv already contains [original_binary, args...]
                c_argv.insert(0, c_host_interp.clone());

                // Update command to execute the interpreter
                c_resolved_command = c_host_interp;
            }
        }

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

        let c_argv = once(cmd.clone()) // argv[0] is always the command itself
            .chain(args) // ... followed by its arguments
            .map(into_c_string)
            .collect::<Result<Vec<_>>>()?;

        let mut env_map = if keep_env {
            std::env::vars().collect::<HashMap<String, String>>()
        } else {
            HashMap::with_capacity(0)
        };
        env_map.remove("MIRAGE_TEST_MODE");

        let c_envp = env_map
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .map(into_c_string)
            .collect::<Result<Vec<_>>>()?;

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

            // Security: Remove internal env vars from guest process
            // FIXME: unsetenv is not async-signal-safe. Future implementations should build
            // the filtered environment array before forking and pass it directly to execve/execvpe.
            let env_name = std::ffi::CStr::from_bytes_with_nul(b"MIRAGE_TEST_MODE\0").unwrap();
            let ret = unsafe { libc::unsetenv(env_name.as_ptr()) };
            if ret != 0 {
                return Err((StartupStage::FilterEnv, Errno::last()));
            }

            if self.quiet {
                use std::os::unix::io::IntoRawFd;
                // Open /dev/null for reading (stdin) and writing (stdout/stderr)
                let dev_null_read = std::fs::File::open("/dev/null").unwrap();
                let dev_null_write = std::fs::File::create("/dev/null").unwrap();
                unsafe {
                    // Redirect stdin, stdout, stderr to /dev/null
                    let read_fd = dev_null_read.into_raw_fd();
                    libc::dup2(read_fd, 0);
                    if read_fd > 0 {
                        libc::close(read_fd);
                    }

                    let write_fd = dev_null_write.into_raw_fd();
                    libc::dup2(write_fd, 1);
                    libc::dup2(write_fd, 2);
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

#[allow(clippy::enum_variant_names)]
enum BootstrapSupervisorState {
    AwaitExecveSyscallExit,
    AwaitFirstSyscallEntry,
    AwaitMmapSyscallExit,
}

impl BootstrapForkParent {
    fn is_crash_signal(sig: Signal) -> bool {
        matches!(
            sig,
            Signal::SIGSEGV
                | Signal::SIGBUS
                | Signal::SIGILL
                | Signal::SIGFPE
                | Signal::SIGABRT
                | Signal::SIGSYS
        )
    }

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
        // 1. Wait for child to raise(SIGSTOP)
        waitpid(self.tracee.pid, None).context("Failed initial waitpid")?;

        // 2. Set options
        let minimal_bootstrap_ptrace_opts = ptrace::Options::PTRACE_O_EXITKILL
            | ptrace::Options::PTRACE_O_TRACESYSGOOD
            | ptrace::Options::PTRACE_O_TRACEEXEC;

        ptrace::setoptions(self.tracee.pid, minimal_bootstrap_ptrace_opts).with_context(|| {
            format!(
                "Failed to set ptrace options for child {:?}: {:?}",
                self.tracee.pid, minimal_bootstrap_ptrace_opts,
            )
        })?;

        // 3. Create a process context for the initial tracee and run the
        //    startup monitor bound to that context. This allows the bootstrap
        //    monitor to schedule async injections and finalize them while the
        //    tracee is still under bootstrap control.
        let mut root_ctx = ProcessContext::new(self.tracee);
        root_ctx.env.cwd = self.guest_workdir.clone();

        // Populate initial file descriptors (inherited ones like stdin/stdout/stderr)
        // so that fchdir and *at functions work correctly with inherited FDs.
        self.populate_initial_fds(&mut root_ctx)?;

        // Run the monitor loop in the context and let it populate
        // `root_ctx.pending_signals` and potentially `root_ctx.scratch_area`
        // (e.g. after an async mmap completes).
        self.monitor_startup_ctx(&mut root_ctx)?;

        // 4. Check status pipe (child reported startup failure or success)
        match Self::read_child_status_pipe(self.read_error_fd, root_ctx.pid) {
            Ok(None) => Ok(BootstrapHandover {
                vfs: self.vfs,
                root_child: root_ctx,
            }),
            Ok(Some((stage, errno))) => {
                Err(errno).context(format!("Child startup failed at stage [{:?}]", stage))
            }
            Err(e) => Err(e),
        }
    }

    fn populate_initial_fds(&self, ctx: &mut ProcessContext) -> Result<()> {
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
                                        ctx.env.fd_paths.insert(raw_fd, guest_path);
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

    fn monitor_startup_ctx(&self, ctx: &mut ProcessContext) -> Result<()> {
        let span = info_span!("startup_loop", child_pid = ?ctx.tracee.pid);
        let _ = span.enter();

        let mut next_injection = None;

        use BootstrapSupervisorState::*;

        let mut state = AwaitExecveSyscallExit;
        let mut exec_detected = false;

        loop {
            ptrace::syscall(ctx.tracee.pid, next_injection).context(
                "Failure requesting ptrace::syscall for child process in startup monitor",
            )?;

            // Reset injection unless we hit a crash
            next_injection = None;

            let status = waitpid(ctx.tracee.pid, None)
                .context("Failure waiting for child process in startup monitor")?;

            match status {
                WaitStatus::PtraceSyscall(_) => {
                    // `get_syscall_info` may fail for terminated processes, so treat it as Optional.
                    let sys_info = ctx.tracee.get_syscall_info().ok();

                    debug!(?sys_info, "Bootstrap syscall stop");

                    match state {
                        AwaitExecveSyscallExit => {
                            if let Some(SyscallInfo::SyscallExit { .. }) = &sys_info {
                                let exit_regs = ctx.tracee.registers.exit.load().context(
                                    "Failure loading registers for child process in startup monitor",
                                )?;

                                if exec_detected
                                    || exit_regs.syscall.try_sysno() == Some(Sysno::execve)
                                {
                                    // If execve failed, propagate the error (only if we didn't get EVENT_EXEC which implies success)
                                    if !exec_detected {
                                        exit_regs
                                            .nix_result()
                                            .context("Child process execve exited with failure")?;
                                    }

                                    info!(
                                        "Child process execve finished successfully, scheduling bootstrap mmap injection on next syscall"
                                    );

                                    state = AwaitFirstSyscallEntry;
                                }
                            }
                        }
                        AwaitFirstSyscallEntry => {
                            if let Some(SyscallInfo::SyscallEntry { .. }) = &sys_info {
                                debug!("Injected mmap syscall entry");
                                ctx.inject_mmap(
                                    TracerScratchArea::DEFAULT_SIZE,
                                    SyscallBoundary::Entry,
                                )?;
                                state = AwaitMmapSyscallExit;
                            }
                        }
                        AwaitMmapSyscallExit => {
                            if let Some(SyscallInfo::SyscallExit { .. }) = &sys_info {
                                let exit_regs = ctx.tracee.registers.exit.load().context(
                                    "Failure loading registers for child process in startup monitor",
                                )?;

                                if exit_regs.syscall.try_sysno() != Some(Sysno::mmap) {
                                    bail!(
                                        "Expected mmap syscall exit but syscall exit was for: {}",
                                        exit_regs.syscall.try_sysno().unwrap()
                                    );
                                }

                                // Check whether an async mmap we scheduled has just completed.
                                let Some(pending) = ctx.env.pending_mmap_injection.take() else {
                                    bail!("Expected pending mmap injection in process context");
                                };

                                let instruction_pointer = match pending.injected_at {
                                    SyscallBoundary::Entry => InstructionPointer::Rewind,
                                    SyscallBoundary::Exit => InstructionPointer::Restore,
                                };

                                pending.register_backup.restore(instruction_pointer)?;

                                let result = exit_regs.nix_result();

                                match result {
                                    Err(errno) => {
                                        error!(%errno, "mmap injection failed during bootstrap");

                                        return Err(errno)
                                            .context("Bootstrap mmap injection failed");
                                    }
                                    Ok(mmap_address) => {
                                        let scratch_area = TracerScratchArea::new(
                                            ctx.tracee,
                                            mmap_address,
                                            pending.size,
                                        );

                                        ctx.scratch_area = Some(scratch_area);

                                        info!(
                                            ?scratch_area,
                                            "mmap injection succeeded during bootstrap"
                                        );

                                        // We've finished the important bootstrap task; handover will occur.
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }

                WaitStatus::PtraceEvent(_, _, event)
                    if event == ptrace::Event::PTRACE_EVENT_EXEC as i32 =>
                {
                    debug!("PTRACE_EVENT_EXEC (child process execve success) detected");
                    exec_detected = true;
                }

                WaitStatus::Stopped(_, sig) => {
                    if sig == Signal::SIGTRAP {
                        // Internal ptrace stop, ignore.
                    } else if Self::is_crash_signal(sig) {
                        tracing::warn!(?sig, "Child crashed during bootstrap");
                        next_injection = Some(sig);
                    } else {
                        debug!(
                            ?sig,
                            "Captured signal during bootstrap, buffering for later dispatch post bootstrap"
                        );
                        // Move bootstrap pending signals into the ProcessContext's queue.
                        ctx.pending_signals.push_back(sig);
                    }
                }

                WaitStatus::Exited(_, _) | WaitStatus::Signaled(_, _, _) => {
                    debug!(?status, "Child terminated during startup");
                    break;
                }

                _ => {
                    debug!(?status, "Unhandled status during bootstrap");
                }
            }
        }

        if ctx.scratch_area.is_none() {
            bail!("Child process terminated or failed before completing bootstrap handover");
        }

        Ok(())
    }
}
