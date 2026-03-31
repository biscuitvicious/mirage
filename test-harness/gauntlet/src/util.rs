use std::{
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::{AtomicU32, Ordering},
    time::Instant,
};

use anyhow::{Context, Result, bail};

#[derive(Debug)]
pub struct FixedWidthCounter {
    next: AtomicU32,
    label: &'static str,
    suffix: &'static str,
    width: u8,
}

impl FixedWidthCounter {
    pub const fn new(label: &'static str, suffix: &'static str, width: u8) -> Self {
        Self {
            next: AtomicU32::new(1),
            label,
            suffix,
            width,
        }
    }

    pub fn next(&self) -> String {
        assert!(
            self.width >= 1 && self.width <= 10,
            "Invalid {} counter width: {}: must be 1-10",
            self.label,
            self.width
        );

        let next_cnt = self.next.fetch_add(1, Ordering::SeqCst);
        let max_cnt = 10_u32.pow(self.width as u32);

        // if increasing this max (1 000), also update the format string below
        // (width of counter padding in `identity-{:03}` -- handles 001 - 999)
        assert_ne!(
            max_cnt, next_cnt,
            "Max {}{} reached: {}",
            self.label, self.suffix, next_cnt
        );

        let s = next_cnt.to_string();
        format!(
            "{}-{}{}{}",
            self.label,
            "0".repeat(self.width as usize - s.len()),
            s,
            self.suffix,
        )
    }
}

#[derive(Debug, Clone)]
pub enum TimeMeasurement {
    Begin(Instant),
    End(Instant, Instant),
}

impl TimeMeasurement {
    pub fn begin() -> Self {
        Self::Begin(Instant::now())
    }

    pub fn end(self) -> Self {
        match self {
            Self::Begin(begin) => Self::End(begin, Instant::now()),
            _ => panic!("TimeMeasurement::end called on a non-Begin state"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TarArchive {
    tar_path: PathBuf,
}

impl TarArchive {
    pub fn new(tar_path: impl AsRef<Path>) -> Self {
        Self {
            tar_path: tar_path.as_ref().to_owned(),
        }
    }

    pub fn extract(&self, target_dir: impl AsRef<Path>) -> Result<()> {
        let target_dir = target_dir.as_ref();

        let mut cmd = Command::new("tar");
        cmd.arg("-x");

        let decompress = match self.tar_path.extension() {
            Some(ext) if ext == "gz" => "-z",
            Some(ext) if ext == "bz2" => "-j",
            _ => "",
        };

        if !decompress.is_empty() {
            cmd.arg(decompress);
        }

        cmd.arg("-f").arg(&self.tar_path);
        cmd.arg("-C").arg(target_dir);

        let output = cmd.output().with_context(|| {
            format!(
                "Failed to execute tar for extracting: {} -> {}",
                self.tar_path.display(),
                target_dir.display(),
            )
        })?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            bail!(
                "Failed to execute tar for extracting: {} -> {}:\n{}",
                self.tar_path.display(),
                target_dir.display(),
                stderr
            );
        }

        Ok(())
    }
}
