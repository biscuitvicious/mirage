use std::{
    io::Write,
    process::Stdio,
    sync::{Arc, Mutex},
};

use anyhow::{bail, Context, Result};
use async_trait::async_trait;

use tokio::{
    io::{AsyncBufReadExt, BufReader},
    process::Command as TokioCommand,
    sync::mpsc,
    task::JoinSet,
    time::{timeout as tokio_timeout, Duration},
};

use util::fmt::quote_shell_arg;

use crate::plan::{Exec, Group, Plan};

/// Trait for logging output from execution units.
#[async_trait]
pub trait Logger: Send + Sync {
    async fn log_stdout(&self, thread: &str, line: String) -> Result<()>;
    async fn log_stderr(&self, thread: &str, line: String) -> Result<()>;
}

/// A logger that sends messages over an mpsc channel to a background writer task.
pub struct ChannelLogger {
    pub tx: mpsc::Sender<LogMessage>,
}

#[async_trait]
impl Logger for ChannelLogger {
    async fn log_stdout(&self, thread: &str, line: String) -> Result<()> {
        self.tx
            .send(LogMessage::Stdout {
                thread: thread.to_string(),
                line,
            })
            .await
            .map_err(|e| anyhow::anyhow!("failed to send to channel: {}", e))
    }

    async fn log_stderr(&self, thread: &str, line: String) -> Result<()> {
        self.tx
            .send(LogMessage::Stderr {
                thread: thread.to_string(),
                line,
            })
            .await
            .map_err(|e| anyhow::anyhow!("failed to send to channel: {}", e))
    }
}

/// A logger that writes directly to stdout/stderr with optional prefixing.
pub struct DirectLogger<W: Write + Send + Sync, E: Write + Send + Sync> {
    pub out: Arc<Mutex<W>>,
    pub err: Arc<Mutex<E>>,
    pub prefix: bool,
}

#[async_trait]
impl<W: Write + Send + Sync, E: Write + Send + Sync> Logger for DirectLogger<W, E> {
    async fn log_stdout(&self, thread: &str, line: String) -> Result<()> {
        let mut lock = self.out.lock().unwrap();
        if self.prefix {
            writeln!(lock, "{}: {}", thread, line)?;
        } else {
            writeln!(lock, "{}", line)?;
        }
        Ok(())
    }

    async fn log_stderr(&self, thread: &str, line: String) -> Result<()> {
        let mut lock = self.err.lock().unwrap();
        if self.prefix {
            writeln!(lock, "{}: {}", thread, line)?;
        } else {
            writeln!(lock, "{}", line)?;
        }
        Ok(())
    }
}

/// Message type for passing stdout/stderr output from async tasks.
///
/// Used by the threaded dispatch system to route output from
/// concurrent execution threads back to the main writer task.
pub enum LogMessage {
    /// A line of stdout output with its associated thread name.
    Stdout { thread: String, line: String },
    /// A line of stderr output with its associated thread name.
    Stderr { thread: String, line: String },
}

/// Orchestrates the execution of a plan across synchronous and asynchronous groups.
pub struct ThreadingDispatch {
    pub executor: Executor,
}

impl ThreadingDispatch {
    pub async fn run<W, E>(
        &self,
        plan: &Plan,
        out: Arc<Mutex<W>>,
        err: Arc<Mutex<E>>,
        prefix_output: bool,
    ) -> Result<()>
    where
        W: Write + Send + Sync + 'static,
        E: Write + Send + Sync + 'static,
    {
        if plan.groups.is_empty() {
            return Ok(());
        }

        let (tx, mut rx) = mpsc::channel::<LogMessage>(1024);
        let mut background_tasks = JoinSet::new();

        // 1. Writer-task (Started in the background)
        let writer_out = Arc::clone(&out);
        let writer_err = Arc::clone(&err);

        let writer_handle = tokio::spawn(async move {
            while let Some(message) = rx.recv().await {
                match message {
                    LogMessage::Stdout { thread, line } => {
                        let mut lock = writer_out.lock().unwrap();
                        if prefix_output {
                            writeln!(lock, "{}: {}", thread, line)?;
                        } else {
                            writeln!(lock, "{}", line)?;
                        }
                    }
                    LogMessage::Stderr { thread, line } => {
                        let mut lock = writer_err.lock().unwrap();
                        if prefix_output {
                            writeln!(lock, "{}: {}", thread, line)?;
                        } else {
                            writeln!(lock, "{}", line)?;
                        }
                    }
                };
            }

            Ok::<(), std::io::Error>(())
        });

        // 2. Start all threaded groups
        for (i, group) in plan.groups.iter().enumerate() {
            if group.threads >= 1 {
                self.spawn_tasks(&mut background_tasks, tx.clone(), i + 1, group)
                    .await?;
            }
        }

        // 3. Run all synchronous (unthreaded) groups
        for (i, group) in plan.groups.iter().enumerate() {
            if group.threads == 0 {
                let logger = DirectLogger {
                    out: Arc::clone(&out),
                    err: Arc::clone(&err),
                    prefix: prefix_output,
                };
                self.run_inline(&logger, i + 1, group)
                    .await
                    .with_context(|| format!("foreground group {} failed", i + 1))?;
            }
        }

        // 4. Wait for background tasks with Fail-Fast logic
        while let Some(res) = background_tasks.join_next().await {
            match res {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    background_tasks.abort_all();
                    drop(tx);
                    let _ = writer_handle.await;
                    return Err(e).context("background task failed");
                }
                Err(e) if e.is_panic() => {
                    background_tasks.abort_all();
                    drop(tx);
                    let _ = writer_handle.await;
                    return Err(anyhow::anyhow!("Task panicked: {}", e));
                }
                Err(_) => {} // Task was cancelled (by us)
            }
        }

        // 5. Close the sender and wait for the writer to empty the queue
        drop(tx);
        writer_handle.await??;

        Ok(())
    }

    async fn spawn_tasks(
        &self,
        set: &mut JoinSet<Result<()>>,
        tx: mpsc::Sender<LogMessage>,
        group_id: usize,
        group: &Group,
    ) -> Result<()> {
        let thread_num_width = group.threads.ilog10() as usize + 1;
        let group_prefix = format!("group-{}", group_id);

        for t_num in 1..=group.threads {
            let tx_clone = tx.clone();
            let thread_name = format!(
                "{}|thread-{:0width$}",
                group_prefix,
                t_num,
                width = thread_num_width
            );
            let sequence = group.sequence.clone();
            let executor = self.executor;

            set.spawn(async move {
                let logger = ChannelLogger { tx: tx_clone };
                for (idx, exec) in sequence.into_iter().enumerate() {
                    let thread_name = thread_name.clone();

                    let exit_code = executor
                        .execute(&thread_name, &exec, &logger)
                        .await
                        .with_context(|| {
                            format!("Thread {} failed at sequence item {}", thread_name, idx + 1)
                        })?;

                    if exit_code != 0 {
                        bail!("Command failed with exit code: {} ({})", exit_code, exec);
                    }
                }
                Ok(())
            });
        }
        Ok(())
    }

    async fn run_inline(&self, logger: &dyn Logger, group_id: usize, group: &Group) -> Result<()> {
        let thread_name = format!("group-{}|main", group_id);

        for (idx, exec) in group.sequence.iter().enumerate() {
            let exit_code = self
                .executor
                .execute(&thread_name, exec, logger)
                .await
                .with_context(|| {
                    format!("Sequence item {} failed in group {}", idx + 1, group_id)
                })?;

            if exit_code != 0 {
                bail!("Command failed with exit code: {} ({})", exit_code, exec);
            }
        }
        Ok(())
    }
}

/// An execution strategy for the plan, either performing live operations or simulating them.
#[derive(Debug, Clone, Copy)]
pub enum Executor {
    /// Dry-run mode: simulates execution without running actual commands.
    DryRun,
    /// Live mode: executes commands and routines normally.
    Live {
        timeout: Duration,
        /// Whether to spawn a hard watchdog thread that exits the process on hang.
        watchdog: bool,
    },
}

impl Executor {
    /// Runs an execution item (shell script or routine) based on the executor strategy.
    pub async fn execute(
        &self,
        thread_name: &str,
        exec: &Exec,
        logger: &dyn Logger,
    ) -> Result<i32> {
        match self {
            Executor::DryRun => {
                let exec_spec = match exec {
                    Exec::Routine(routine) => format!("@{}", routine),
                    Exec::Shell { script } => format!("sh -c {}", quote_shell_arg(script)),
                };

                logger.log_stdout(thread_name, exec_spec).await?;
                Ok(0)
            }
            Executor::Live { timeout, watchdog } => {
                self.execute_live_streaming(thread_name, exec, logger, *timeout, *watchdog)
                    .await
            }
        }
    }

    async fn execute_live_streaming(
        &self,
        thread_name: impl AsRef<str>,
        exec: &Exec,
        logger: &dyn Logger,
        timeout: Duration,
        watchdog: bool,
    ) -> Result<i32> {
        let thread_name_str = thread_name.as_ref().to_string();

        // Optional hard watchdog for sequential/blocking tasks.
        // On current_thread runtime, tokio_timeout won't fire if the thread
        // is blocked in a libc call.
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let watchdog_handle = if watchdog {
            let t_name = thread_name_str.clone();
            let t_out = timeout;
            Some(std::thread::spawn(move || {
                if done_rx.recv_timeout(t_out).is_err() {
                    eprintln!(
                        "\nTIMEOUT: Task '{}' exceeded {}s and is likely hung in a syscall. Hard exit.",
                        t_name,
                        t_out.as_secs_f32()
                    );
                    std::process::exit(1);
                }
            }))
        } else {
            None
        };

        let res = match exec {
            Exec::Shell { script } => {
                let mut child = TokioCommand::new("/bin/sh")
                    .arg("-c")
                    .arg(script)
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()?;

                let stdout = child.stdout.take().expect("Failed to capture stdout");
                let stderr = child.stderr.take().expect("Failed to capture stderr");

                let mut out_reader = BufReader::new(stdout).lines();
                let mut err_reader = BufReader::new(stderr).lines();

                let mut out_done = false;
                let mut err_done = false;

                let run_res = tokio_timeout(timeout, async {
                    loop {
                        tokio::select! {
                            res = out_reader.next_line(), if !out_done => {
                                match res.map_err(anyhow::Error::from)? {
                                    Some(line) => {
                                        logger.log_stdout(&thread_name_str, line).await?;
                                    }
                                    None => out_done = true,
                                }
                            }
                            res = err_reader.next_line(), if !err_done => {
                                match res.map_err(anyhow::Error::from)? {
                                    Some(line) => {
                                        logger.log_stderr(&thread_name_str, line).await?;
                                    }
                                    None => err_done = true,
                                }
                            }
                        }

                        if out_done && err_done {
                            break;
                        }
                    }

                    let status = child.wait().await.map_err(anyhow::Error::from)?;
                    Ok(status.code().unwrap_or(1))
                })
                .await;

                match run_res {
                    Ok(Ok(code)) => Ok(code),
                    Ok(Err(e)) => Err(e),
                    Err(elapsed) => {
                        child.kill().await?;
                        logger
                            .log_stderr(
                                &thread_name_str,
                                format!("TIMEOUT: Process killed: {}", elapsed),
                            )
                            .await?;
                        Err(anyhow::Error::from(elapsed).context("Command timed out"))
                    }
                }
            }
            Exec::Routine(routine) => {
                let run_res =
                    tokio_timeout(timeout, routine.execute(&thread_name_str, logger)).await;

                match run_res {
                    Ok(res) => res,
                    Err(elapsed) => {
                        logger
                            .log_stderr(
                                &thread_name_str,
                                format!("TIMEOUT: Routine timed out: {}", elapsed),
                            )
                            .await?;
                        Err(anyhow::Error::from(elapsed).context("Routine timed out"))
                    }
                }
            }
        };

        if let Some(h) = watchdog_handle {
            let _ = done_tx.send(());
            let _ = h.join();
        }

        res
    }
}

#[cfg(test)]
mod tests {
    use crate::plan::tests::{cmd, shell};
    use crate::plan::Group;

    use super::*;

    async fn dry_run(plan: Plan) -> Result<(String, String)> {
        let out = Arc::new(Mutex::new(Vec::new()));
        let err = Arc::new(Mutex::new(Vec::new()));

        let dispatch = ThreadingDispatch {
            executor: Executor::DryRun,
        };

        dispatch
            .run(&plan, Arc::clone(&out), Arc::clone(&err), true)
            .await?;

        let out_txt = String::from_utf8(out.lock().unwrap().clone())?;
        let err_txt = String::from_utf8(err.lock().unwrap().clone())?;

        Ok((out_txt, err_txt))
    }

    #[tokio::test]
    async fn test_fake_executor_simple_group_unthreaded() -> Result<()> {
        let plan = Plan {
            groups: vec![Group {
                threads: 0,
                sequence: vec![cmd("fstat", &["/tmp/test.txt"])],
            }],
        };

        let (out, _) = dry_run(plan).await?;

        assert_eq!(
            out.lines().collect::<Vec<_>>(),
            vec!["group-1|main: @fstat /tmp/test.txt"]
        );

        Ok(())
    }

    #[tokio::test]
    async fn test_fake_executor_multi_group_unthreaded() -> Result<()> {
        let plan = Plan {
            groups: vec![
                Group {
                    threads: 0,
                    sequence: vec![cmd("fstat", &["/tmp/test.txt"]), shell("sh 1")],
                },
                Group {
                    threads: 0,
                    sequence: vec![shell("sh 2")],
                },
            ],
        };

        let (out, _) = dry_run(plan).await?;

        assert_eq!(
            out.lines().collect::<Vec<_>>(),
            vec!(
                "group-1|main: @fstat /tmp/test.txt",
                "group-1|main: sh -c 'sh 1'",
                "group-2|main: sh -c 'sh 2'",
            )
        );

        Ok(())
    }

    #[tokio::test]
    async fn test_fake_executor_multi_group_single_threaded() -> Result<()> {
        let plan = Plan {
            groups: vec![
                Group {
                    threads: 1,
                    sequence: vec![cmd("fstat", &["/tmp/test.txt"]), shell("sh 1")],
                },
                Group {
                    threads: 0,
                    sequence: vec![shell("sh 2")],
                },
            ],
        };

        let (out, _) = dry_run(plan).await?;

        let expected_main_lines = vec!["group-2|main: sh -c 'sh 2'"]
            .into_iter()
            .map(|s| s.to_string())
            .collect::<Vec<_>>();

        assert_eq!(
            out.lines()
                .filter(|l| l.contains("|main:"))
                .map(|l| l.to_string())
                .collect::<Vec<String>>(),
            expected_main_lines,
        );

        let mut thread_lines = out
            .lines()
            .filter(|l| l.contains("|thread-"))
            .map(|l| l.to_string())
            .collect::<Vec<String>>();

        // sorting only on the group prefix keeps internal ordering per thread
        // so we can check that the sequence is preserved within each thread
        thread_lines.sort_by_key(|l| l.split(':').next().unwrap().to_string());

        let expected_thread_lines: Vec<String> = [
            "group-1|thread-1: @fstat /tmp/test.txt",
            "group-1|thread-1: sh -c 'sh 1'",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();

        assert_eq!(thread_lines, expected_thread_lines);

        assert_eq!(
            out.lines().count(),
            expected_main_lines.len() + expected_thread_lines.len()
        );

        Ok(())
    }

    #[tokio::test]
    async fn test_fake_executor_multi_group_multi_threaded() -> Result<()> {
        let plan = Plan {
            groups: vec![
                Group {
                    threads: 0,
                    sequence: vec![cmd("fstat", &["/tmp/test.txt"]), shell("sh 1")],
                },
                Group {
                    threads: 7,
                    sequence: vec![cmd("ebadf", &["openat"]), shell("sh 2")],
                },
                Group {
                    threads: 0,
                    sequence: vec![shell("sh 3")],
                },
            ],
        };

        let (out, _) = dry_run(plan).await?;

        let expected_main_lines = vec![
            "group-1|main: @fstat /tmp/test.txt",
            "group-1|main: sh -c 'sh 1'",
            "group-3|main: sh -c 'sh 3'",
        ]
        .into_iter()
        .map(|s| s.to_string())
        .collect::<Vec<_>>();

        assert_eq!(
            out.lines()
                .filter(|l| l.contains("|main:"))
                .map(|l| l.to_string())
                .collect::<Vec<String>>(),
            expected_main_lines,
        );

        let mut thread_lines = out
            .lines()
            .filter(|l| l.contains("|thread-"))
            .map(|l| l.to_string())
            .collect::<Vec<String>>();

        // sorting only on the group prefix keeps internal ordering per thread
        // so we can check that the sequence is preserved within each thread
        thread_lines.sort_by_key(|l| l.split(':').next().unwrap().to_string());

        let mut expected_thread_lines = Vec::new();
        for i in 1..=7 {
            expected_thread_lines.push(format!("group-2|thread-{}: @ebadf openat", i));
            expected_thread_lines.push(format!("group-2|thread-{}: sh -c 'sh 2'", i));
        }

        assert_eq!(thread_lines, expected_thread_lines);

        assert_eq!(
            out.lines().count(),
            expected_main_lines.len() + expected_thread_lines.len()
        );

        Ok(())
    }

    #[tokio::test]
    async fn test_live_executor_timeout_shell() -> Result<()> {
        let executor = Executor::Live {
            timeout: Duration::from_millis(100),
            watchdog: false,
        };

        let out = Arc::new(Mutex::new(Vec::new()));
        let err = Arc::new(Mutex::new(Vec::new()));
        let logger = DirectLogger {
            out: Arc::clone(&out),
            err: Arc::clone(&err),
            prefix: false,
        };

        let exec = shell("sleep 0.2");
        let res = executor.execute("test-thread", &exec, &logger).await;

        assert!(res.is_err());
        assert!(res.unwrap_err().to_string().contains("Command timed out"));

        let err_txt = String::from_utf8(err.lock().unwrap().clone())?;
        assert!(err_txt.contains("TIMEOUT: Process killed"));

        Ok(())
    }

    #[tokio::test]
    async fn test_live_executor_timeout_routine() -> Result<()> {
        let executor = Executor::Live {
            timeout: Duration::from_millis(100),
            watchdog: false,
        };

        let out = Arc::new(Mutex::new(Vec::new()));
        let err = Arc::new(Mutex::new(Vec::new()));
        let logger = DirectLogger {
            out: Arc::clone(&out),
            err: Arc::clone(&err),
            prefix: false,
        };

        // sleep routine takes millis as argument
        let exec = cmd("sleep", &["200"]);
        let res = executor.execute("test-thread", &exec, &logger).await;

        assert!(res.is_err());
        assert!(res.unwrap_err().to_string().contains("Routine timed out"));

        let err_txt = String::from_utf8(err.lock().unwrap().clone())?;
        assert!(err_txt.contains("TIMEOUT: Routine timed out"));

        Ok(())
    }
}
