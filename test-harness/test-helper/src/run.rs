use super::Args;
use super::Commands;
use anyhow::{Context, Result, bail};
use clap::Parser;

fn dispatch(cmd: Commands) -> Result<()> {
    match cmd {
        Commands::Openat2 { path, flags } => super::syscalls::openat2::run(path, flags),
        Commands::Rename { src, dst } => super::syscalls::rename::run(src, dst),
        Commands::Access { path, mode } => super::syscalls::access::run(path, mode),
        Commands::Utime { path, secs } => super::syscalls::utime::run(path, secs),
        Commands::CloseRange { first, last, flags } => {
            super::syscalls::close_range::run(first, last, flags)
        }
        Commands::Ebadf { syscall } => super::syscalls::ebadf::run(syscall),
        Commands::Fstat { path } => super::syscalls::fstat::run(path),
    }
}

fn run_syscall_command(i: usize, script: &str) -> Result<()> {
    let trimmed = script.trim();
    let words = shlex::split(trimmed)
        .with_context(|| format!("-c argument {}: failed to split: {:?}", i, trimmed))?;
    let mut full_args: Vec<String> = vec!["test-helper".to_string()];
    full_args.extend(words);
    let parsed = Args::try_parse_from(&full_args)
        .with_context(|| format!("-c argument {}: {:?}", i, script))?;
    match parsed.subcommand {
        Some(cmd) => dispatch(cmd),
        None => bail!(
            "-c argument {} did not specify a syscall command: {:?}",
            i,
            script
        ),
    }
}

fn run_shell_command(i: usize, script: &str) -> Result<()> {
    let trimmed = script.trim();
    if trimmed.is_empty() {
        bail!("-c argument {} is empty", i);
    }
    let status = std::process::Command::new("sh")
        .args(["-c", trimmed])
        .status()
        .with_context(|| format!("-c argument {}: failed to run sh -c {:?}", i, trimmed))?;
    if !status.success() {
        bail!(
            "-c argument {}: shell command exited with code {:?}",
            i,
            status.code()
        );
    }
    Ok(())
}

pub fn execute(args: &super::Args) -> Result<()> {
    for (i, script) in args.command.iter().enumerate() {
        let trimmed = script.trim();

        if let Some(syscall_cmd) = trimmed.strip_prefix('@') {
            run_syscall_command(i, syscall_cmd)?;
        } else {
            run_shell_command(i, trimmed)?;
        }
    }

    if let Some(cmd) = args.subcommand.clone() {
        dispatch(cmd)?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn test_run_syscall_ebadf() {
        let result = run_syscall_command(0, "ebadf openat");
        assert!(result.is_ok());
    }

    #[test]
    fn test_run_syscall_close_range() {
        let result = run_syscall_command(0, "close_range 1000 1100 0");
        assert!(result.is_ok());
    }

    #[test]
    fn test_run_syscall_unknown_fails() {
        let result = run_syscall_command(0, "nonexistent");
        assert!(result.is_err());
    }

    #[test]
    fn test_run_syscall_missing_args_fails() {
        let result = run_syscall_command(0, "openat2 /tmp/test.txt");
        assert!(result.is_err());
    }

    #[test]
    fn test_run_syscall_empty_fails() {
        let result = run_syscall_command(0, "   ");
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("did not specify"));
    }

    #[test]
    fn test_run_shell_simple() {
        let result = run_shell_command(0, "echo hello");
        assert!(result.is_ok());
    }

    #[test]
    fn test_run_shell_exit_fails() {
        let result = run_shell_command(0, "exit 42");
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("exited with code"));
    }

    #[test]
    fn test_run_shell_empty_fails() {
        let result = run_shell_command(0, "   ");
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("empty"));
    }

    #[test]
    fn test_execute_interleaved() {
        let args = Args::try_parse_from([
            "test-helper",
            "-c",
            "echo first",
            "-c",
            "@ebadf openat",
            "-c",
            "echo last",
        ])
        .unwrap();
        let result = execute(&args);
        assert!(result.is_ok());
    }

    #[test]
    fn test_execute_with_trailing_subcommand() {
        let args = Args::try_parse_from([
            "test-helper",
            "-c",
            "echo hello",
            "close_range",
            "1000",
            "1100",
            "0",
        ])
        .unwrap();
        let result = execute(&args);
        assert!(result.is_ok());
    }
}
