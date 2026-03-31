use std::{
    io::Write,
    process::Stdio,
    sync::{Arc, Mutex},
};

use anyhow::Result;

use tokio::{
    io::{AsyncBufReadExt, BufReader},
    process::Command as TokioCommand,
    sync::mpsc,
    task::JoinSet,
    time::{Duration, timeout},
};

use util::format::quote_shell_arg;

use crate::plan::{Exec, Group, Plan};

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
        W: Write + Send + 'static,
        E: Write + Send + 'static,
    {
        if plan.groups.is_empty() {
            return Ok(());
        }

        let (tx, mut rx) = mpsc::channel::<LogMessage>(1024);
        let mut background_tasks = JoinSet::new(); // Motsvarar join_handles

        // 1. Writer-task (Startas i bakgrunden)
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

        // 2. Starta alla trådade grupper (De körs nu massivt parallellt)
        for (i, group) in plan.groups.iter().enumerate() {
            if group.threads >= 1 {
                // Vi skickar in JoinSet så spawn_tasks kan lägga till sina handles där
                self.spawn_tasks(&mut background_tasks, tx.clone(), i + 1, group)
                    .await?;
            }
        }

        // 3. Kör alla sekventiella grupper
        for (i, group) in plan.groups.iter().enumerate() {
            if group.threads == 0 && self.run_inline(tx.clone(), i + 1, group).await.is_err() {
                background_tasks.abort_all();
                return Err(anyhow::anyhow!("Inline group failed"));
            }
        }

        // 4. Vänta på bakgrunds-tasks med Fail-Fast logik
        while let Some(res) = background_tasks.join_next().await {
            match res {
                Ok(Err(e)) => {
                    // EN TASK MISSLYCKADES!
                    // Om vi vill ha fail-fast: Aborta alla andra pågående tasks omedelbart.
                    background_tasks.abort_all();
                    return Err(e); // Avbryt hela run-metoden
                }
                Ok(Ok(_)) => {} // Tasken gick bra
                Err(e) if e.is_panic() => {
                    background_tasks.abort_all();
                    return Err(anyhow::anyhow!("Task panicked"));
                }
                Err(_) => {} // Tasken blev avbruten (av oss)
            }
        }

        // 5. Stäng ner sändaren och vänta på att writern tömt kön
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
                for exec in sequence {
                    let local_out = Arc::new(Mutex::new(Vec::new()));
                    let thread_name = thread_name.clone();

                    // 1. Kör asynkront
                    executor
                        .run_async(&thread_name, &exec, tx_clone.clone())
                        .await?;

                    // 2. Extrahera datan och släpp låset direkt
                    let lines: Vec<String> = {
                        let buf = local_out.lock().unwrap();
                        String::from_utf8_lossy(&buf)
                            .lines()
                            .map(|s| s.to_string())
                            .collect()
                    }; // <--- MutexGuard (buf) går ur scope här och låset släpps!

                    // 3. Nu kan vi await-a utan problem
                    for line in lines {
                        tx_clone
                            .send(LogMessage::Stdout {
                                thread: thread_name.clone(),
                                line: line.to_string(),
                            })
                            .await
                            .ok();
                    }
                }
                Ok(())
            });
        }
        Ok(())
    }

    async fn run_inline(
        &self,
        tx: mpsc::Sender<LogMessage>,
        group_id: usize,
        group: &Group,
    ) -> Result<()> {
        let thread_name = format!("group-{}|main", group_id);
        let thread_out = Arc::new(Mutex::new(Vec::new()));

        for exec in &group.sequence {
            self.executor
                .run_async(&thread_name, exec, tx.clone())
                .await?;

            let lines = {
                let mut buf = thread_out.lock().unwrap();
                let lines: Vec<_> = String::from_utf8_lossy(&buf)
                    .lines()
                    .map(|s| s.to_string())
                    .collect();
                buf.clear();
                lines
            };
            for line in lines {
                tx.send(LogMessage::Stdout {
                    thread: thread_name.clone(),
                    line,
                })
                .await?;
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
    Live,
}

impl Executor {
    /// Runs an execution item (shell script or routine) based on the executor strategy.
    ///
    /// In DryRun mode, this formats the execution spec without running it.
    /// In Live mode, this actually executes the shell command or routine.
    pub async fn run_async(
        &self,
        thread_name: &str,
        exec: &Exec,
        tx: mpsc::Sender<LogMessage>,
    ) -> Result<()> {
        match self {
            Executor::DryRun => {
                let exec_spec = match exec {
                    Exec::Routine(routine) => format!("@{}", routine),
                    Exec::Shell { script } => format!("sh -c {}", quote_shell_arg(script)),
                };

                tx.send(LogMessage::Stdout {
                    thread: thread_name.to_string(),
                    line: exec_spec,
                })
                .await?;
                Ok(())
            }
            Executor::Live => self.run_live_streaming(thread_name, exec, tx).await,
        }
    }

    async fn run_live_streaming(
        &self,
        thread_name: impl AsRef<str>,
        exec: &Exec,
        tx: mpsc::Sender<LogMessage>,
    ) -> Result<()> {
        match exec {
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

                // 60 sekunders timeout för hela körningen
                let run_res = timeout(Duration::from_secs(60), async {
                    loop {
                        tokio::select! {
                            // Här mappar vi om io::Error till anyhow::Error med .map_err(...)
                            res = out_reader.next_line() => {
                                match res.map_err(anyhow::Error::from)? {
                                    Some(line) => {
                                        tx.send(LogMessage::Stdout { thread: thread_name.as_ref().to_string(), line })
                                            .await
                                            .map_err(|e| anyhow::anyhow!("failed to send to channel: {}", e))?;
                                    }
                                    None => break, // Stdout stängd
                                }
                            }
                            res = err_reader.next_line() => {
                                // Gör samma sak här för stderr
                                if let Some(line) = res.map_err(anyhow::Error::from)? {
                                    tx.send(LogMessage::Stderr { thread: thread_name.as_ref().to_string(), line })
                                        .await
                                        .map_err(|e| anyhow::anyhow!("failed to send to channel: {}", e))?;
                                }
                            }
                        }
                    }

                    let status = child.wait().await.map_err(anyhow::Error::from)?;
                    if !status.success() {
                        return Err(anyhow::anyhow!(
                            "Command exited with status: {}",
                            status.code().map_or("signaled".to_string(), |c| c.to_string())
                        ));
                    }

                    Ok(())
                }).await;

                match run_res {
                    Ok(Ok(_status)) => Ok(()),
                    Ok(Err(e)) => Err(e),
                    Err(_) => {
                        child.kill().await?;
                        tx.send(LogMessage::Stderr {
                            thread: thread_name.as_ref().to_string(),
                            line: "TIMEOUT: Process killed after 60s".to_string(),
                        })
                        .await?;
                        Err(anyhow::anyhow!("Command timed out"))
                    }
                }
            }
            Exec::Routine(routine) => {
                routine.run(thread_name.as_ref().to_string(), tx).await?;
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::plan::Group;
    use crate::plan::tests::{cmd, shell};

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
        thread_lines.sort_by_key(|l| l.splitn(2, ':').next().unwrap().to_string());

        let expected_thread_lines: Vec<String> = vec![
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
        thread_lines.sort_by_key(|l| l.splitn(2, ':').next().unwrap().to_string());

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
}
