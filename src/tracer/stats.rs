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
    pub bootstrap_time: Duration,
    pub stop_counts: StopCounts,
    pub syscall_stats: HashMap<Option<Sysno>, UsageStats>,
    pub vfs: VfsStats,
    pub wait_time: Duration,
    pub busy_time: Duration,
}

impl Default for ProgramStats {
    fn default() -> Self {
        Self {
            start_time: Instant::now(),
            bootstrap_time: Duration::default(),
            stop_counts: StopCounts::default(),
            syscall_stats: HashMap::default(),
            vfs: VfsStats::default(),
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
    ) -> impl Iterator<Item = (&Option<Sysno>, &UsageStats)>
    where
        F: FnMut(&(&Option<Sysno>, &UsageStats)) -> K,
        K: Ord,
    {
        let mut toplist: Vec<_> = self.syscall_stats.iter().collect();
        toplist.sort_unstable_by_key(by);
        toplist.into_iter().take(n)
    }

    pub fn total_time(&self) -> Duration {
        self.start_time.elapsed()
    }

    pub fn report_statistics(&self) {
        let total = self.total_time();
        let t = |d: Duration| d.as_secs_f64();

        let overhead_pct = if t(total) > 0.0 {
            (t(self.busy_time) / t(total) * 100.0).round()
        } else {
            0.0
        };

        info!(
            "[bench] tracer [total: {:.2}s | bootstrap: {:.1}ms | wait: {:.2}s ({:.0}%) | busy: {:.2}s ({:.0}%)]",
            t(total),
            t(self.bootstrap_time) * 1000.0,
            t(self.wait_time),
            if t(total) > 0.0 {
                t(self.wait_time) / t(total) * 100.0
            } else {
                0.0
            },
            t(self.busy_time),
            overhead_pct,
        );
        info!("[bench] {}", self.stop_counts);

        if t(total) > 0.1 {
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

        let vfs = &self.vfs;
        if vfs.resolve.count > 0 {
            let total_cache = vfs.cache_hits + vfs.cache_misses;

            info!(
                "[bench] VFS resolve [{} calls {:.2}s | ok: {} err: {}] cache [hits: {} misses: {} ({}%)]",
                vfs.resolve.count,
                vfs.resolve.time.as_secs_f64(),
                vfs.resolve.ok,
                vfs.resolve.errors,
                vfs.cache_hits,
                vfs.cache_misses,
                if total_cache > 0 {
                    ((vfs.cache_hits as f64 / total_cache as f64) * 100.0).round()
                } else {
                    0.0
                },
            );
        }

        if vfs.readdir.count > 0 {
            info!(
                "[bench] VFS readdir [{} calls {:.2}s | ok: {} err: {}]",
                vfs.readdir.count,
                vfs.readdir.time.as_secs_f64(),
                vfs.readdir.ok,
                vfs.readdir.errors,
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
pub struct UsageStats {
    pub time: Duration,
    pub count: usize,
    pub ok: usize,
    pub errors: usize,
}

impl UsageStats {
    pub fn record<T, E>(&mut self, result: Result<T, E>, since: Instant) -> Result<T, E> {
        self.count += 1;
        self.time += since.elapsed();
        match result {
            Ok(_) => self.ok += 1,
            Err(_) => self.errors += 1,
        }
        result
    }

    pub fn record_time(&mut self, since: Instant) {
        self.count += 1;
        self.time += since.elapsed();
    }
}

#[derive(Clone, Debug, Default)]
pub struct VfsStats {
    pub resolve: UsageStats,
    pub readdir: UsageStats,
    pub cache_hits: u64,
    pub cache_misses: u64,
}

impl VfsStats {
    pub fn record_cache_hit(&mut self) {
        self.cache_hits += 1;
    }

    pub fn record_cache_miss(&mut self) {
        self.cache_misses += 1;
    }
}
