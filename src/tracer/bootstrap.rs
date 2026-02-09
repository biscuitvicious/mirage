use anyhow::{Result, anyhow};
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
use tracing::{debug, info, info_span};

use crate::tracee::process::TraceeProcess;
use crate::tracer::vfs::{FsOp, Symlinks, VFS};
use crate::types::{into_c_string, truncating_join};
use crate::{Data, Order, Serde};

#[repr(i32)]
#[derive(Data!, Order!, Serde!, Debug)]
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
            _ => panic!("Invalid startup stage: {}", i),
        }
    }

    fn decorate_err(&self) -> impl FnOnce(Errno) -> (StartupStage, Errno) {
        move |err| (*self, err)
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
pub struct Init {
    pub vfs: VFS,
    pub host_workdir: PathBuf,
    pub c_host_cmd: CString,
    pub argv: Vec<CString>,
    pub envp: Vec<CString>,
}

#[derive(Debug)]
pub struct ChildTracee {
    pub write_error_fd: i32,
    pub host_workdir: PathBuf,
    pub host_cmd: CString,
    pub argv: Vec<CString>,
    pub envp: Vec<CString>,
}

#[derive(Debug)]
pub struct ParentTracer {
    pub read_error_fd: i32,
    pub child_pid: Pid,
    pub vfs: VFS,
}

#[derive(Debug)]
pub enum Bootstrap {
    Init(Init),
    ChildTracee(ChildTracee),
    ParentTracer(ParentTracer),
    Success(Pid, VFS),
    Failure(anyhow::Error),
}

impl Bootstrap {
    pub fn new(
        vfs: VFS,
        workdir: PathBuf,
        cmd: String,
        args: Vec<String>,
        keep_env: bool,
    ) -> Result<Self> {
        let (c_cmd, c_argv, c_envp) = build_execv_arguments(cmd, args, keep_env)?;

        let resolved_workdir = vfs
            .resolve(&workdir, FsOp::Read, Symlinks::Leave, None)?
            .host_path;

        let c_resolved_command = into_c_string(
            vfs.resolve(
                Path::new(&*c_cmd.to_string_lossy()),
                FsOp::Read,
                Symlinks::Follow,
                None,
            )?
            .host_path
            .to_string_lossy()
            .into_owned(),
        )?;

        Ok(Bootstrap::Init(Init {
            vfs,
            host_workdir: resolved_workdir,
            c_host_cmd: c_resolved_command,
            argv: c_argv,
            envp: c_envp,
        }))
    }

    pub fn dispatch(self) -> Self {
        match self {
            Bootstrap::Init(i) => i.fork_and_exec(),
            Bootstrap::ChildTracee(c) => {
                let result = (|| -> std::result::Result<(), (StartupStage, Errno)> {
                    ptrace::traceme().map_err(StartupStage::Traceme.decorate_err())?;
                    signal::raise(Signal::SIGSTOP)
                        .map_err(StartupStage::RaiseStop.decorate_err())?;

                    chdir(c.host_workdir.as_path()).map_err(StartupStage::Chdir.decorate_err())?;

                    execve(&c.host_cmd, &c.argv, &c.envp)
                        .map(|_| ())
                        .map_err(StartupStage::Execve.decorate_err())?;

                    // we should never reach here but let's keep the compiler happy
                    Err((StartupStage::ICantEven, Errno::last()))
                })();

                if let Err((stage, errno)) = result {
                    let err_data = [stage as i32, errno as i32];
                    unsafe {
                        libc::write(c.write_error_fd, err_data.as_ptr() as *const _, 8);
                        libc::_exit(1);
                    }
                }
                unsafe { libc::_exit(0) };
            }
            Bootstrap::ParentTracer(p) => {
                let tracee = TraceeProcess::new(p.child_pid);

                // 1. Wait for child to raise(SIGSTOP)
                if let Err(e) = waitpid(p.child_pid, None) {
                    return Bootstrap::Failure(anyhow!(e).context("Failed initial waitpid"));
                }

                if let Err(e) = tracee.get_syscall_info() {
                    return Bootstrap::Failure(e.context("Failed to get initial syscall info"));
                }

                // 2. Set options
                let ptrace_opts = ptrace::Options::PTRACE_O_EXITKILL
                    | ptrace::Options::PTRACE_O_TRACESYSGOOD
                    | ptrace::Options::PTRACE_O_TRACEFORK
                    | ptrace::Options::PTRACE_O_TRACECLONE
                    | ptrace::Options::PTRACE_O_TRACEVFORK
                    | ptrace::Options::PTRACE_O_TRACEEXEC
                    | ptrace::Options::PTRACE_O_TRACEVFORKDONE
                    | ptrace::Options::PTRACE_O_TRACEEXIT
                    | ptrace::Options::PTRACE_O_TRACESECCOMP;

                if let Err(e) = ptrace::setoptions(p.child_pid, ptrace_opts) {
                    return Bootstrap::Failure(anyhow!(e).context(format!(
                        "Failed to set ptrace options for child {:?}",
                        p.child_pid
                    )));
                }

                // 3. Monitor loop
                match p.monitor_startup(&tracee) {
                    Ok(_) => {}
                    Err(e) => return Bootstrap::Failure(e),
                }

                // 4. Check status pipe
                let result = match read_child_status_pipe(p.read_error_fd, p.child_pid) {
                    Ok(Some((stage, errno))) => Bootstrap::Failure(
                        anyhow!(errno)
                            .context(format!("Child startup failed at stage [{:?}]", stage)),
                    ),
                    Ok(None) => Bootstrap::Success(p.child_pid, p.vfs),
                    Err(e) => Bootstrap::Failure(e),
                };

                info!("Child startup completed successfully: {:?}", result);

                result
            }
            res @ Bootstrap::Success(_, _) => res,
            res @ Bootstrap::Failure(_) => res,
        }
    }
}

impl Init {
    pub fn fork_and_exec(self) -> Bootstrap {
        let (read_error_fd, write_error_fd) = match create_child_error_pipe() {
            Ok(fds) => fds,
            Err(e) => return Bootstrap::Failure(e),
        };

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
                Bootstrap::ChildTracee(ChildTracee {
                    write_error_fd,
                    host_workdir: self.host_workdir,
                    host_cmd: self.c_host_cmd,
                    argv: self.argv,
                    envp: self.envp,
                })
                .dispatch()
            }
            Ok(ForkResult::Parent { child }) => {
                unsafe { libc::close(write_error_fd) };
                Bootstrap::ParentTracer(ParentTracer {
                    read_error_fd,
                    child_pid: child,
                    vfs: self.vfs,
                })
                .dispatch()
            }
            Err(e) => Bootstrap::Failure(anyhow!(e).context("Fork failed")),
        }
    }
}

impl ParentTracer {
    fn monitor_startup(&self, tracee: &TraceeProcess) -> Result<Vec<WaitStatus>> {
        let span = info_span!("startup_loop", child_pid = ?self.child_pid);
        let _ = span.enter();

        let mut captured_events = Vec::new();
        let mut pending_signal = None;
        loop {
            if let Err(e) = ptrace::syscall(self.child_pid, pending_signal.take()) {
                return Err(anyhow!(e).context("Failed ptrace::syscall in loop"));
            }

            let status = match waitpid(self.child_pid, None) {
                Ok(s) => s,
                Err(e) => return Err(anyhow!(e).context("Waitpid failed in loop")),
            };

            let info = match tracee.get_syscall_info() {
                Ok(i) => i,
                Err(e) => return Err(e.context("Failed to get syscall info in loop")),
            };

            debug!(?status, ?info, "Bootstrap stop");

            match status {
                WaitStatus::PtraceSyscall(_) => {
                    if let crate::tracee::get_syscall_info::SyscallInfo::Exit { .. } = info {
                        let regs = match tracee.registers.load::<crate::tracee::process::Exit>() {
                            Ok(r) => r,
                            Err(e) => {
                                return Err(anyhow!(e).context("Failed to load registers in loop"));
                            }
                        };
                        if regs.syscall.try_sysno() == Some(syscalls::Sysno::execve) {
                            if let Err(e) = Errno::result(regs.return_value as i64) {
                                return Err(anyhow!(e).context("Execve returned failure"));
                            }
                            debug!("Execve success detected");
                            break;
                        }
                    }
                }
                WaitStatus::PtraceEvent(_, _, event)
                    if event == ptrace::Event::PTRACE_EVENT_EXEC as i32 =>
                {
                    debug!("PTRACE_EVENT_EXEC (success) detected");
                }
                WaitStatus::Stopped(_, sig) => {
                    if sig != Signal::SIGTRAP {
                        debug!(?sig, "Captured signal during bootstrap");
                        captured_events.push(status);
                        pending_signal = Some(sig);
                    }
                }
                WaitStatus::Exited(_, _) | WaitStatus::Signaled(_, _, _) => {
                    debug!(?status, "Child terminated during startup");
                    captured_events.push(status);
                    break;
                }
                _ => {
                    captured_events.push(status);
                }
            }
        }
        Ok(captured_events)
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

    let env_map = if keep_env {
        std::env::vars().collect::<HashMap<String, String>>()
    } else {
        HashMap::with_capacity(0)
    };

    let c_envp = env_map
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .map(into_c_string)
        .collect::<Result<Vec<_>>>()?;

    Ok((c_cmd, c_argv, c_envp))
}

fn create_child_error_pipe() -> Result<(i32, i32), anyhow::Error> {
    let mut error_fds = [0; 2];
    as_result(unsafe { pipe2(error_fds.as_mut_ptr(), O_CLOEXEC | O_NONBLOCK) })?;
    let [read_error_fd, write_error_fd] = error_fds;
    Ok((read_error_fd, write_error_fd))
}

fn as_result(err_code: i32) -> anyhow::Result<()> {
    match err_code {
        0 => Ok(()),
        _ => {
            let errno = Errno::from_raw(err_code);
            Err(anyhow!(errno).context(format!("Failed to create error handling pipe: {}", errno)))
        }
    }
}

fn read_child_status_pipe(
    read_fd: i32,
    child: Pid,
) -> Result<Option<(StartupStage, Errno)>, anyhow::Error> {
    let mut err_buf = [0i32; 2];
    let mut attempts = 0;

    let startup_err = loop {
        let bytes = unsafe { libc::read(read_fd, err_buf.as_mut_ptr() as *mut _, 8) };

        if bytes == 8 {
            let [stage, errno] = err_buf;

            let stage = StartupStage::from(stage);
            let errno = Errno::from_raw(errno);

            break Some((stage, errno));
        } else if bytes == 0 {
            break None; // SUCCESS: Pipe closed by CLOEXEC
        } else if bytes == -1 {
            if Errno::last() == Errno::EAGAIN {
                if let Ok(WaitStatus::Exited(_, _)) | Ok(WaitStatus::Signaled(_, _, _)) =
                    wait::waitpid(child, Some(WaitPidFlag::WNOHANG))
                {
                    return Err(anyhow!(Errno::last()).context("Child died during startup"));
                }
            }
        }

        attempts += 1;
        if attempts > 150 {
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
