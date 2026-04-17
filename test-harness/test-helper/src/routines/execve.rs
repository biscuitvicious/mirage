use crate::execute::Logger;
use anyhow::Result;
use clap::ValueEnum;
use std::ffi::CString;
use std::io::Read;
use std::iter::once;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use util::ffi::{TryIntoCStrings, TryToCString};

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ExecVariant {
    Execve,
    Execveat,
}

pub async fn run(
    variant: ExecVariant,
    path: &Path,
    extra_args: &[String],
    thread_name: &str,
    logger: &dyn Logger,
) -> Result<i32> {
    let c_path = path.try_to_c_string()?;
    let c_argv = once(path.as_os_str().as_bytes())
        .chain(extra_args.iter().map(|s| s.as_bytes()))
        .try_into_c_strings()?;

    let (exit_code, child_stdout, child_stderr) = {
        let mut stdout_fds = [-1i32; 2];
        let mut stderr_fds = [-1i32; 2];
        unsafe {
            if libc::pipe(stdout_fds.as_mut_ptr()) < 0 {
                anyhow::bail!("pipe failed: {}", std::io::Error::last_os_error());
            }
            if libc::pipe(stderr_fds.as_mut_ptr()) < 0 {
                libc::close(stdout_fds[0]);
                libc::close(stdout_fds[1]);
                anyhow::bail!("pipe failed: {}", std::io::Error::last_os_error());
            }
        }
        let (stdout_read, stdout_write) = (stdout_fds[0], stdout_fds[1]);
        let (stderr_read, stderr_write) = (stderr_fds[0], stderr_fds[1]);

        let argv_ptrs: Vec<*const libc::c_void> = c_argv
            .iter()
            .map(|s: &CString| s.as_ptr() as *const libc::c_void)
            .chain(std::iter::once(std::ptr::null()))
            .collect();
        let envp_ptrs: Vec<*const libc::c_void> = vec![std::ptr::null()];

        let pid = unsafe { libc::fork() };
        if pid < 0 {
            unsafe {
                libc::close(stdout_read);
                libc::close(stdout_write);
                libc::close(stderr_read);
                libc::close(stderr_write);
            }
            anyhow::bail!("fork failed: {}", std::io::Error::last_os_error());
        }

        if pid == 0 {
            unsafe {
                libc::close(stdout_read);
                libc::close(stderr_read);
                libc::dup2(stdout_write, 1);
                libc::dup2(stderr_write, 2);
                libc::close(stdout_write);
                libc::close(stderr_write);

                let _res: i64 = match variant {
                    ExecVariant::Execve => libc::syscall(
                        libc::SYS_execve,
                        c_path.as_ptr(),
                        argv_ptrs.as_ptr(),
                        envp_ptrs.as_ptr(),
                    ),
                    ExecVariant::Execveat => libc::syscall(
                        libc::SYS_execveat,
                        libc::AT_FDCWD,
                        c_path.as_ptr(),
                        argv_ptrs.as_ptr(),
                        envp_ptrs.as_ptr(),
                        0u32,
                    ),
                };

                libc::_exit(127);
            }
        }

        unsafe {
            libc::close(stdout_write);
            libc::close(stderr_write);
        }

        let mut stdout_buf = Vec::new();
        let mut stdout_file = unsafe { std::fs::File::from_raw_fd(stdout_read) };
        stdout_file.read_to_end(&mut stdout_buf)?;
        drop(stdout_file);

        let mut stderr_buf = Vec::new();
        let mut stderr_file = unsafe { std::fs::File::from_raw_fd(stderr_read) };
        stderr_file.read_to_end(&mut stderr_buf)?;
        drop(stderr_file);

        let mut status = 0i32;
        unsafe {
            libc::waitpid(pid, &mut status, 0);
        }

        let code = if libc::WIFEXITED(status) {
            libc::WEXITSTATUS(status)
        } else {
            1
        };

        (code, stdout_buf, stderr_buf)
    };

    let variant_name = match variant {
        ExecVariant::Execve => "execve",
        ExecVariant::Execveat => "execveat",
    };

    let stdout_text = String::from_utf8_lossy(&child_stdout);
    for line in stdout_text.lines() {
        logger.log_stdout(thread_name, line.to_string()).await?;
    }

    let stderr_text = String::from_utf8_lossy(&child_stderr);
    for line in stderr_text.lines() {
        logger.log_stderr(thread_name, line.to_string()).await?;
    }

    logger
        .log_stdout(
            thread_name,
            format!(
                "{}({}) [args: {:?}] = exit({})",
                variant_name,
                path.display(),
                extra_args,
                exit_code
            ),
        )
        .await?;

    Ok(exit_code)
}

use std::os::unix::io::FromRawFd;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::execute::ChannelLogger;
    use tokio::sync::mpsc;

    #[tokio::test]
    async fn test_null_byte_in_path() {
        let (tx, _rx) = mpsc::channel(100);
        let logger = ChannelLogger { tx };
        let result = run(
            ExecVariant::Execve,
            Path::new("/tmp/test\x00.txt"),
            &[],
            "test-thread",
            &logger,
        )
        .await;
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("String contains null byte"));
    }

    #[tokio::test]
    async fn test_execve_nonexistent() {
        let (tx, mut rx) = mpsc::channel(100);
        let logger = ChannelLogger { tx };
        let result = run(
            ExecVariant::Execve,
            Path::new("/nonexistent_binary_12345"),
            &[],
            "test-thread",
            &logger,
        )
        .await;
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), 127);

        let msg = rx.try_recv().unwrap();
        match msg {
            crate::execute::LogMessage::Stdout { line, .. } => {
                assert!(line.contains("exit(127)"));
            }
            _ => panic!("expected stdout"),
        }
    }

    #[tokio::test]
    async fn test_execveat_nonexistent() {
        let (tx, mut rx) = mpsc::channel(100);
        let logger = ChannelLogger { tx };
        let result = run(
            ExecVariant::Execveat,
            Path::new("/nonexistent_binary_12345"),
            &[],
            "test-thread",
            &logger,
        )
        .await;
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), 127);

        let msg = rx.try_recv().unwrap();
        match msg {
            crate::execute::LogMessage::Stdout { line, .. } => {
                assert!(line.contains("execveat") && line.contains("exit(127)"));
            }
            _ => panic!("expected stdout"),
        }
    }

    #[tokio::test]
    async fn test_execve_true() {
        let (tx, mut rx) = mpsc::channel(100);
        let logger = ChannelLogger { tx };
        let result = run(
            ExecVariant::Execve,
            Path::new("/bin/true"),
            &[],
            "test-thread",
            &logger,
        )
        .await;
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), 0);

        let msg = rx.try_recv().unwrap();
        match msg {
            crate::execute::LogMessage::Stdout { line, .. } => {
                assert!(line.contains("exit(0)"));
            }
            _ => panic!("expected stdout"),
        }
    }

    #[tokio::test]
    async fn test_execveat_true() {
        let (tx, mut rx) = mpsc::channel(100);
        let logger = ChannelLogger { tx };
        let result = run(
            ExecVariant::Execveat,
            Path::new("/bin/true"),
            &[],
            "test-thread",
            &logger,
        )
        .await;
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), 0);

        let msg = rx.try_recv().unwrap();
        match msg {
            crate::execute::LogMessage::Stdout { line, .. } => {
                assert!(line.contains("execveat") && line.contains("exit(0)"));
            }
            _ => panic!("expected stdout"),
        }
    }

    #[tokio::test]
    async fn test_execve_ls() {
        let (tx, mut rx) = mpsc::channel(100);
        let logger = ChannelLogger { tx };
        let result = run(
            ExecVariant::Execve,
            Path::new("/bin/ls"),
            &["-1".to_string(), "/".to_string()],
            "test-thread",
            &logger,
        )
        .await;
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), 0);

        let mut lines = Vec::new();
        while let Ok(msg) = rx.try_recv() {
            match msg {
                crate::execute::LogMessage::Stdout { line, .. } => lines.push(line),
                _ => {}
            }
        }

        let last = lines.last().unwrap();
        assert!(last.contains("execve") && last.contains("exit(0)"));

        let child_lines = &lines[..lines.len() - 1];
        assert!(
            child_lines.iter().any(|l| l.contains("bin")),
            "expected ls output containing 'bin', got: {:?}",
            child_lines
        );
        assert!(
            child_lines.iter().any(|l| l.contains("dev")),
            "expected ls output containing 'dev', got: {:?}",
            child_lines
        );
    }
}
