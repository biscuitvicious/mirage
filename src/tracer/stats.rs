use std::{
    cmp::Reverse,
    collections::HashMap,
    fmt::{self, Debug, Display, Formatter},
    time::{Duration, Instant},
};

use nix::sys::wait::WaitStatus;
use syscalls::Sysno;
use tracing::{info, warn};

use crate::tracee::syscall_info::name;

#[derive(Clone, Debug)]
pub struct ProgramStats {
    pub start_time: Instant,
    pub stop_counts: StopCounts,
    pub syscall_stats: HashMap<Option<Sysno>, SyscallStats>,
    pub wait_time: Duration,
    pub busy_time: Duration,
}

impl Default for ProgramStats {
    fn default() -> Self {
        Self {
            start_time: Instant::now(),
            stop_counts: StopCounts::default(),
            syscall_stats: HashMap::default(),
            wait_time: Duration::default(),
            busy_time: Duration::default(),
        }
    }
}

impl ProgramStats {
    pub fn record<T, E>(
        &mut self,
        sysno: Option<Sysno>,
        result: Result<T, E>,
        since: Instant,
    ) -> Result<T, E> {
        self.syscall_stats
            .entry(sysno)
            .or_default()
            .record(result, since)
    }

    pub fn syscall_top<K, F>(
        &self,
        n: usize,
        by: F,
    ) -> impl Iterator<Item = (&Option<Sysno>, &SyscallStats)>
    where
        F: FnMut(&(&Option<Sysno>, &SyscallStats)) -> K,
        K: Ord,
    {
        let mut toplist: Vec<_> = self.syscall_stats.iter().collect();
        toplist.sort_unstable_by_key(by);
        toplist.into_iter().take(n)
    }

    pub fn total_time(&self) -> Duration {
        self.start_time.elapsed()
    }

    pub fn report_statistics(&self, vfs_stats: (usize, usize)) {
        let total_time = self.total_time();

        info!("[bench] ptrace summary [{}]", self.stop_counts);

        if total_time.as_secs_f64() > 0.1 {
            let total_syscall_time = self
                .syscall_stats
                .values()
                .map(|stats| stats.time)
                .sum::<Duration>();
            info!(
                "[bench] syscall handler [time: {:.2}s | top 3: {}]",
                total_syscall_time.as_secs_f64(),
                self.syscall_top(3, |(_, v)| Reverse(v.time))
                    .map(|(sysno, stats)| format!(
                        "{}: {:.2}s ({}%)",
                        name(sysno),
                        stats.time.as_secs_f64(),
                        ((stats.time.as_secs_f64() / total_syscall_time.as_secs_f64()) * 100.0)
                            .round()
                    ))
                    .collect::<Vec<_>>()
                    .join(" ")
            );

            let total_syscall_errors = self
                .syscall_stats
                .values()
                .map(|stats| stats.errors)
                .sum::<usize>();
            if total_syscall_errors > 0 {
                warn!(
                    "[bench] syscall handler errors [total: {} | top 3: {}]",
                    total_syscall_errors,
                    self.syscall_top(3, |(_, v)| Reverse(v.errors))
                        .filter(|(_, stats)| stats.errors > 0)
                        .map(|(sysno, stats)| format!(
                            "{}: {} ({}%)",
                            name(sysno),
                            stats.errors,
                            ((stats.errors as f64 / total_syscall_errors as f64) * 100.0)
                        ))
                        .collect::<Vec<_>>()
                        .join(" ")
                );
            }
        }

        let (hits, misses) = vfs_stats;
        let total = hits + misses;
        if total > 0 {
            info!(
                "[bench] VFS cache efficiency [hits: {} misses: {} ({}%)]",
                hits,
                misses,
                ((hits as f64 / total as f64) * 100.0).round(),
            );
        }
    }
}

#[derive(Default, Clone, Debug)]
pub struct StopCounts {
    total: u64,
    syscall: u64,
    event: u64,
    signal: u64,
    exit: u64,
    untracked: u64,
}

impl Display for StopCounts {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "stops: {} | syscall: {} event: {} signal: {} exit: {} untracked: {}",
            self.total, self.syscall, self.event, self.signal, self.exit, self.untracked
        )
    }
}

impl StopCounts {
    pub fn record(&mut self, status: &WaitStatus) {
        self.total += 1;
        match status {
            WaitStatus::PtraceSyscall(_) => self.syscall += 1,
            WaitStatus::PtraceEvent(_, _, _) => self.event += 1,
            WaitStatus::Stopped(_, _) => self.signal += 1,
            WaitStatus::Exited(_, _) | WaitStatus::Signaled(_, _, _) => self.exit += 1,
            _ => self.untracked += 1,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct SyscallStats {
    pub time: Duration,
    pub ok: usize,
    pub errors: usize,
}

impl SyscallStats {
    pub fn record<T, E>(&mut self, result: Result<T, E>, since: Instant) -> Result<T, E> {
        self.time += since.elapsed();

        match result {
            Ok(_) => self.ok += 1,
            Err(_) => self.errors += 1,
        }

        result
    }
}
