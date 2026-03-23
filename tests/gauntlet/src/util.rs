use std::{
    env,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU32, Ordering},
    time::Instant,
};

pub fn resolve_bin(name: &str) -> PathBuf {
    // Cargo sets CARGO_BIN_EXE_<name> for integration tests. Even though this is now
    // a separate library crate, the environment variables should be available to the
    // test process at runtime.
    let env_key = format!("CARGO_BIN_EXE_{}", name);
    if let Ok(val) = env::var(env_key) {
        return PathBuf::from(val);
    }

    // musl binary is named mirage-test-helper (kebab-case)
    let kebab_name = if name == "mirage_test_helper" {
        "mirage-test-helper"
    } else {
        name
    };

    // Fallback: search relative to the current test executable
    let mut path = env::current_exe().expect("Failed to get current exe path");
    path.pop(); // pop filename (e2e_gauntlet-xxx)

    // Handle different paths:
    // target/debug/deps/e2e_gauntlet-xxx -> target
    // target/debug/e2e_gauntlet -> target
    if path.ends_with("deps") {
        path.pop(); // pop deps -> target/debug
    }

    // Now path is target/debug or target/release
    // Check if binary exists here first (with original name)
    let bin = path.join(name);
    if bin.is_file() {
        return bin;
    }

    // Try kebab-name version (for glibc binaries named mirage-test-helper)
    let kebab_bin = path.join(kebab_name);
    if kebab_bin.is_file() {
        return kebab_bin;
    }

    // Try musl-built binary path (for Alpine compatibility)
    let musl_bin = path
        .join("x86_64-unknown-linux-musl")
        .join("debug")
        .join(kebab_name);
    if musl_bin.is_file() {
        return musl_bin;
    }

    // Try the other build directory
    let other = if path.ends_with("debug") {
        path.with_file_name("release").join(name)
    } else if path.ends_with("release") {
        path.with_file_name("debug").join(name)
    } else {
        // Fallback: try both
        let debug_bin = path.join("debug").join(name);
        let release_bin = path.join("release").join(name);
        if release_bin.is_file() {
            return release_bin;
        }
        return debug_bin;
    };

    if other.is_file() {
        return other;
    }

    // Final fallback: assume it is on the PATH
    PathBuf::from(name)
}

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

pub fn relativize(path: &Path) -> PathBuf {
    const WORKSPACE_PATH: &str = env!("CARGO_WORKSPACE_DIR");

    match path.strip_prefix(WORKSPACE_PATH) {
        Ok(relative_path) => relative_path,
        Err(_) => path,
    }
    .to_owned()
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
