use crate::execute::Logger;
use anyhow::Result;
use nix::errno::Errno;
use std::path::Path;
use unicat::ffi::TryToCString;

pub async fn run(path: &Path, mode: u32, thread_name: &str, logger: &dyn Logger) -> Result<i32> {
    let c_path = path.try_to_cstring()?;

    unsafe {
        let res = libc::mkdir(c_path.as_ptr(), mode as libc::mode_t);

        if res == -1 {
            let errno = Errno::last();
            logger
                .log_stdout(thread_name, format!("mkdir = {}", errno))
                .await?;
            Ok(errno as i32)
        } else {
            logger
                .log_stdout(thread_name, "mkdir = 0".to_string())
                .await?;
            Ok(0)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::execute::DirectLogger;
    use std::sync::{Arc, Mutex};

    #[tokio::test]
    async fn test_mkdir_create_and_eexist() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("lock");

        let out = Arc::new(Mutex::new(Vec::new()));
        let err = Arc::new(Mutex::new(Vec::new()));
        let logger = DirectLogger {
            out: Arc::clone(&out),
            err,
            prefix: false,
        };

        let rc = run(&dir, 0o777, "t1", &logger).await.unwrap();
        assert_eq!(rc, 0);
        assert!(dir.is_dir());

        let rc_dup = run(&dir, 0o777, "t1", &logger).await.unwrap();
        assert_eq!(rc_dup, Errno::EEXIST as i32);

        let stdout = String::from_utf8(out.lock().unwrap().clone()).unwrap();
        assert!(stdout.contains("mkdir = 0"));
        assert!(stdout.contains("mkdir = EEXIST"));
    }
}
