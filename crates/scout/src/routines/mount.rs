use std::path::Path;

use anyhow::Result;
use nix::mount::{MsFlags, mount};

use crate::execute::Logger;

pub async fn run(
    source: &Path,
    target: &Path,
    fstype: &str,
    flags: u64,
    data: &str,
    thread_name: &str,
    logger: &dyn Logger,
) -> Result<i32> {
    let source = if source.as_os_str().is_empty() {
        None
    } else {
        Some(source)
    };

    let fstype = if fstype.is_empty() {
        None
    } else {
        Some(fstype)
    };

    let data = if data.is_empty() { None } else { Some(data) };

    let res = mount(
        source,
        target,
        fstype,
        MsFlags::from_bits_truncate(flags),
        data,
    );

    match res {
        Ok(_) => {
            logger
                .log_stdout(thread_name, "mount successful".to_string())
                .await?;
            Ok(0)
        }
        Err(e) => {
            let errno = e as i32;
            logger
                .log_stderr(thread_name, format!("mount failed: {}", e))
                .await?;
            Ok(errno)
        }
    }
}
