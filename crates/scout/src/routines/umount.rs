use std::path::Path;

use anyhow::Result;
use nix::mount::{MntFlags, umount2};

use crate::execute::Logger;

pub async fn run(target: &Path, flags: i32, thread_name: &str, logger: &dyn Logger) -> Result<i32> {
    let res = umount2(target, MntFlags::from_bits_truncate(flags));

    match res {
        Ok(_) => {
            logger
                .log_stdout(thread_name, "umount successful".to_string())
                .await?;
            Ok(0)
        }
        Err(e) => {
            let errno = e as i32;
            logger
                .log_stderr(thread_name, format!("umount failed: {}", e))
                .await?;
            Ok(errno)
        }
    }
}
