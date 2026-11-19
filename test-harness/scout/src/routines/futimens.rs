use crate::execute::Logger;
use anyhow::Result;
use nix::errno::Errno;
use std::path::Path;
use unicat::ffi::TryToCString;

pub async fn run(
    path: &Path,
    secs_num: i64,
    thread_name: &str,
    logger: &dyn Logger,
) -> Result<i32> {
    let c_path = path.try_to_cstring()?;

    unsafe {
        let fd = libc::open(c_path.as_ptr(), libc::O_RDONLY);
        if fd < 0 {
            let errno = Errno::last();
            logger
                .log_stdout(thread_name, format!("open({}) = {}", path.display(), errno))
                .await?;
            return Ok(errno as i32);
        }

        let times = [
            libc::timespec {
                tv_sec: secs_num as _,
                tv_nsec: 0,
            },
            libc::timespec {
                tv_sec: secs_num as _,
                tv_nsec: 0,
            },
        ];

        let res = libc::futimens(fd, times.as_ptr());

        if res == -1 {
            let errno = Errno::last();
            libc::close(fd);
            logger
                .log_stdout(
                    thread_name,
                    format!("futimens({}) = {}", path.display(), errno),
                )
                .await?;
            return Ok(errno as i32);
        }

        libc::close(fd);

        logger
            .log_stdout(
                thread_name,
                format!("futimens({}) ok: secs={}", path.display(), secs_num),
            )
            .await?;
    }
    Ok(0)
}
