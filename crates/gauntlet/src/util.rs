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

    pub fn path(&self) -> &Path {
        &self.tar_path
    }

    fn decompress_flag(&self) -> &'static str {
        match self.tar_path.extension().and_then(|e| e.to_str()) {
            Some("gz") => "-z",
            Some("bz2") => "-j",
            Some("xz") => "-J",
            Some("zst") => "--zstd",
            _ => "",
        }
    }

    pub fn extract(&self, target_dir: impl AsRef<Path>) -> Result<()> {
        let target_dir = target_dir.as_ref();

        let mut cmd = Command::new("tar");
        // `-m` avoids restoring old archive mtimes (e.g. a `./` root entry)
        // so `clean_old_temp_dirs()` never reaps a freshly extracted rootfs.
        cmd.arg("-x").arg("-m");

        let decompress = self.decompress_flag();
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_width_counter_sequential() {
        let counter = FixedWidthCounter::new("run", "", 3);
        assert_eq!(counter.next(), "run-001");
        assert_eq!(counter.next(), "run-002");
        assert_eq!(counter.next(), "run-003");
    }

    #[test]
    fn fixed_width_counter_with_suffix() {
        let counter = FixedWidthCounter::new("identity", "-mnt", 3);
        assert_eq!(counter.next(), "identity-001-mnt");
        assert_eq!(counter.next(), "identity-002-mnt");
    }

    #[test]
    fn fixed_width_counter_width_1() {
        let counter = FixedWidthCounter::new("x", "", 1);
        assert_eq!(counter.next(), "x-1");
        assert_eq!(counter.next(), "x-2");
    }

    #[test]
    fn time_measurement_begin_end() {
        let begin = TimeMeasurement::begin();
        let end = begin.end();
        match end {
            TimeMeasurement::End(_, _) => {}
            _ => panic!("Expected End variant"),
        }
    }

    #[test]
    #[should_panic(expected = "end called on a non-Begin state")]
    fn time_measurement_double_end_panics() {
        let begin = TimeMeasurement::begin();
        let end = begin.end();
        end.end();
    }

    #[test]
    fn tar_archive_new() {
        let tar = TarArchive::new("/tmp/test.tar.gz");
        assert_eq!(tar.tar_path, PathBuf::from("/tmp/test.tar.gz"));
    }

    #[test]
    fn tar_archive_new_from_path_buf() {
        let tar = TarArchive::new(PathBuf::from("/data/archive.tar"));
        assert_eq!(tar.tar_path, PathBuf::from("/data/archive.tar"));
    }

    #[test]
    fn tar_archive_equality() {
        let a = TarArchive::new("/tmp/a.tar");
        let b = TarArchive::new("/tmp/a.tar");
        let c = TarArchive::new("/tmp/b.tar");
        assert_eq!(a, b);
        assert_ne!(a, c);
    }

    #[test]
    fn tar_archive_decompress_flags_and_gz_extract() {
        assert_eq!(TarArchive::new("a.tar.gz").decompress_flag(), "-z");
        assert_eq!(TarArchive::new("a.tar.bz2").decompress_flag(), "-j");
        assert_eq!(TarArchive::new("a.tar.xz").decompress_flag(), "-J");
        assert_eq!(TarArchive::new("a.tar.zst").decompress_flag(), "--zstd");
        assert_eq!(TarArchive::new("a.tar").decompress_flag(), "");

        let tmp = tempfile::tempdir().unwrap();
        let src_dir = tmp.path().join("src");
        let out_dir = tmp.path().join("out");
        std::fs::create_dir_all(&src_dir).unwrap();
        std::fs::create_dir_all(&out_dir).unwrap();
        std::fs::write(src_dir.join("hello.txt"), b"mirage").unwrap();

        let archive = tmp.path().join("test.tar.gz");
        let status = Command::new("tar")
            .args(["-czf"])
            .arg(&archive)
            .args(["-C"])
            .arg(&src_dir)
            .arg("hello.txt")
            .status()
            .unwrap();
        assert!(status.success());

        TarArchive::new(&archive).extract(&out_dir).unwrap();
        assert_eq!(
            std::fs::read_to_string(out_dir.join("hello.txt")).unwrap(),
            "mirage"
        );
    }

    #[test]
    fn tar_archive_ordering() {
        let a = TarArchive::new("/tmp/a.tar");
        let b = TarArchive::new("/tmp/b.tar");
        assert!(a < b);
    }
}
