use std::io::Write;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::thread::{Builder, JoinHandle};

use anyhow::{Result, bail};
use util::format::quote_shell_arg;

use crate::plan::{Exec, Group, Plan};

/// Orchestrates the execution of a plan across synchronous and asynchronous groups.
pub struct ThreadingDispatch {
    pub executor: Executor,
}

impl ThreadingDispatch {
    pub fn run<W: Write + Send + 'static>(&self, plan: &Plan, out: Arc<Mutex<W>>) -> Result<()> {
        if plan.groups.is_empty() {
            return Ok(());
        }
        let group_num_width = plan.groups.len().ilog10() as usize + 1;
        let group_prefix =
            |group_num: usize| format!("group-{:0width$}", group_num, width = group_num_width);

        let mut join_handles = Vec::new();

        // 1) Spawn all threaded groups up front
        for (i, group) in plan.groups.iter().enumerate() {
            let prefix = group_prefix(i + 1);
            if group.threads >= 1 {
                let mut handles = self.spawn_threaded(Arc::clone(&out), prefix, group)?;
                join_handles.append(&mut handles);
            }
        }

        // 2) Run all inline groups sequentially
        for (i, group) in plan.groups.iter().enumerate() {
            let prefix = group_prefix(i + 1);
            if group.threads == 0 {
                self.run_inline(Arc::clone(&out), prefix, group)?;
            }
        }

        // 3) Join all threads
        for jh in join_handles {
            jh.join()
                .map_err(|e| anyhow::anyhow!("Thread panicked: {:?}", e))??;
        }

        Ok(())
    }

    fn spawn_threaded<W: Write + Send + 'static>(
        &self,
        out: Arc<Mutex<W>>,
        group_prefix: String,
        group: &Group,
    ) -> Result<Vec<JoinHandle<Result<()>>>> {
        let mut join_handles = Vec::new();
        let thread_num_width = group.threads.ilog10() as usize + 1;
        let executor = self.executor;

        for t_num in 1..=group.threads {
            let thread_name = format!(
                "{}|thread-{:0width$}",
                group_prefix,
                t_num,
                width = thread_num_width
            );
            let out = Arc::clone(&out);
            let sequence = group.sequence.clone();

            let handle =
                Builder::new()
                    .name(thread_name.clone())
                    .spawn(move || -> Result<()> {
                        for exec in &sequence {
                            executor.run(&thread_name, exec, &out)?;
                        }
                        Ok(())
                    })?;
            join_handles.push(handle);
        }

        Ok(join_handles)
    }

    fn run_inline<W: Write + Send + 'static>(
        &self,
        out: Arc<Mutex<W>>,
        group_prefix: String,
        group: &Group,
    ) -> Result<()> {
        let thread_name = format!("{}|main", group_prefix);

        for exec in &group.sequence {
            self.executor.run(&thread_name, exec, &out)?;
        }
        Ok(())
    }
}

/// An execution strategy for the plan, either performing live operations or simulating them.
#[derive(Debug, Clone, Copy)]
pub enum Executor {
    DryRun,
    Live { prefix_output: bool },
}

impl Executor {
    fn run<W: Write + Send + 'static>(
        &self,
        thread_name: &str,
        exec: &Exec,
        out: &Arc<Mutex<W>>,
    ) -> Result<()> {
        match self {
            Executor::DryRun => {
                let exec_spec = match exec {
                    Exec::Routine(routine) => format!("@{}", routine),
                    Exec::Shell { script } => format!("sh -c {}", quote_shell_arg(script)),
                };
                let mut out_lock = out.lock().unwrap();
                writeln!(out_lock, "{}: {}", thread_name, exec_spec)?;
            }
            Executor::Live { prefix_output } => {
                // Perform the potentially long-running operation WITHOUT holding the lock
                let lines = self.run_live_captured(thread_name, exec, *prefix_output)?;

                // Now lock and write everything at once
                let mut out_lock = out.lock().unwrap();
                for line in lines {
                    writeln!(out_lock, "{}", line)?;
                }
            }
        }

        Ok(())
    }

    fn run_live_captured(
        &self,
        thread_name: &str,
        exec: &Exec,
        prefix_output: bool,
    ) -> Result<Vec<String>> {
        let mut results = Vec::new();
        match exec {
            Exec::Routine(routine) => {
                let mut buf = Vec::new();
                routine.run(&mut buf)?;
                let output = String::from_utf8_lossy(&buf);
                for line in output.lines() {
                    if prefix_output {
                        results.push(format!("{}: {}", thread_name, line));
                    } else {
                        results.push(line.to_string());
                    }
                }
            }
            Exec::Shell { script } => {
                let output = Command::new("/bin/sh").arg("-c").arg(script).output()?;

                let combined = [output.stdout, output.stderr].concat();
                let output_str = String::from_utf8_lossy(&combined);
                for line in output_str.lines() {
                    if prefix_output {
                        results.push(format!("{}: {}", thread_name, line));
                    } else {
                        results.push(line.to_string());
                    }
                }

                if !output.status.success() {
                    let error_msg = format!(
                        "shell command exited with code {:?}",
                        output
                            .status
                            .code()
                            .map_or("[killed]".to_string(), |c| c.to_string())
                    );
                    if prefix_output {
                        results.push(format!("{}: {}", thread_name, error_msg));
                    } else {
                        results.push(error_msg);
                    }
                }
            }
        }
        Ok(results)
    }
}

#[cfg(test)]
mod tests {
    use crate::plan::Group;
    use crate::plan::tests::{cmd, shell};

    use super::*;

    fn dry_run(plan: Plan) -> Result<String> {
        let out = Arc::new(Mutex::new(Vec::new()));

        let dispatch = ThreadingDispatch {
            executor: Executor::DryRun,
        };

        dispatch.run(&plan, Arc::clone(&out))?;

        let res = out.lock().unwrap().clone();
        Ok(String::from_utf8(res)?)
    }

    #[test]
    fn test_fake_executor_simple_group_unthreaded() -> Result<()> {
        let plan = Plan {
            groups: vec![Group {
                threads: 0,
                sequence: vec![cmd("fstat", &["/tmp/test.txt"])],
            }],
        };

        let out = dry_run(plan)?;

        assert_eq!(
            out.lines().collect::<Vec<_>>(),
            vec!["group-1|main: @fstat /tmp/test.txt"]
        );

        Ok(())
    }

    #[test]
    fn test_fake_executor_multi_group_unthreaded() -> Result<()> {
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

        let out = dry_run(plan)?;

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

    #[test]
    fn test_fake_executor_multi_group_single_threaded() -> Result<()> {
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

        let out = dry_run(plan)?;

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

    #[test]
    fn test_fake_executor_multi_group_multi_threaded() -> Result<()> {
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

        let out = dry_run(plan)?;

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
