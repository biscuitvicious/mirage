use crate::execute::Logger;
use anyhow::Result;
use nix::errno::Errno;
use std::path::Path;
use unicat::ffi::TryToCString;

pub async fn run(
    path: &Path,
    dirfd: Option<i32>,
    thread_name: &str,
    logger: &dyn Logger,
) -> Result<i32> {
    let c_path = path.try_to_cstring()?;
    let fd = dirfd.unwrap_or(libc::AT_FDCWD);

    unsafe {
        let res = libc::unlinkat(fd, c_path.as_ptr(), 0);

        if res == -1 {
            let errno = Errno::last();
            logger
                .log_stdout(thread_name, format!("unlinkat = {}", errno))
                .await?;
            Ok(errno as i32)
        } else {
            logger
                .log_stdout(thread_name, format!("unlinkat = {}", res))
                .await?;
            Ok(0)
        }
    }
}
