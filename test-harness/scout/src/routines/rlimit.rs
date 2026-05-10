use anyhow::Result;
use libc::{prlimit64, rlimit64};
use std::ptr;

use crate::execute::Logger;

pub async fn run(
    resource: i32,
    new_limit: Option<(u64, u64)>,
    thread_name: &str,
    logger: &dyn Logger,
) -> Result<i32> {
    let mut old_rlim = rlimit64 {
        rlim_cur: 0,
        rlim_max: 0,
    };

    let new_rlim_ptr = if let Some((cur, max)) = new_limit {
        &rlimit64 {
            rlim_cur: cur,
            rlim_max: max,
        } as *const rlimit64
    } else {
        ptr::null()
    };

    let ret = unsafe { prlimit64(0, resource as _, new_rlim_ptr, &mut old_rlim) };

    if ret == 0 {
        logger
            .log_stdout(
                thread_name,
                format!(
                    "rlimit: cur={}, max={}",
                    old_rlim.rlim_cur, old_rlim.rlim_max
                ),
            )
            .await?;
        Ok(0)
    } else {
        let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(1);
        logger
            .log_stderr(thread_name, format!("rlimit failed: {}", errno))
            .await?;
        Ok(errno)
    }
}
