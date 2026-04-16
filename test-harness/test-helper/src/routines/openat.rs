use crate::execute::Logger;
use anyhow::Result;
use nix::errno::Errno;
use std::path::Path;
use util::ffi::IntoCString;

pub async fn run(
    path: &Path,
    dirfd: Option<i32>,
    thread_name: &str,
    logger: &dyn Logger,
) -> Result<i32> {
    let c_path = path.try_into_c_string()?;
    let fd = dirfd.unwrap_or(libc::AT_FDCWD);

    unsafe {
        let res = libc::openat(fd, c_path.as_ptr(), libc::O_RDONLY);

        if res == -1 {
            let errno = Errno::last();
            logger
                .log_stdout(thread_name, format!("openat = {}", errno))
                .await?;
            Ok(errno as i32)
        } else {
            logger
                .log_stdout(thread_name, format!("openat = {}", res))
                .await?;
            libc::close(res);
            Ok(0)
        }
    }
}
