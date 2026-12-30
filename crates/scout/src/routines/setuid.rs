use crate::execute::Logger;
use anyhow::Result;
use nix::errno::Errno;

pub async fn run(thread_name: &str, logger: &dyn Logger) -> Result<i32> {
    unsafe {
        let initial_uid = libc::getuid();
        let initial_gid = libc::getgid();

        // Always drop GID before UID when privileged: once setuid(non-zero)
        // drops root, setgid to an arbitrary value will fail with EPERM.
        if libc::geteuid() == 0 {
            let res_gid = libc::setgid(8888);
            if res_gid == -1 {
                let errno = Errno::last();
                logger
                    .log_stdout(thread_name, format!("setgid(8888) failed: {}", errno))
                    .await?;
                return Ok(errno as i32);
            }

            let res = libc::setuid(9999);
            if res == -1 {
                let errno = Errno::last();
                logger
                    .log_stdout(thread_name, format!("setuid(9999) failed: {}", errno))
                    .await?;
                return Ok(errno as i32);
            }
        } else {
            let res = libc::setuid(9999);
            if res == -1 {
                let errno = Errno::last();
                logger
                    .log_stdout(thread_name, format!("setuid(9999) failed: {}", errno))
                    .await?;
                return Ok(errno as i32);
            }

            let res_gid = libc::setgid(8888);
            if res_gid == -1 {
                let errno = Errno::last();
                logger
                    .log_stdout(thread_name, format!("setgid(8888) failed: {}", errno))
                    .await?;
                return Ok(errno as i32);
            }
        }

        let new_uid = libc::getuid();
        let new_euid = libc::geteuid();
        let new_gid = libc::getgid();
        let new_egid = libc::getegid();

        logger
            .log_stdout(
                thread_name,
                format!(
                    "ok: init_uid={} init_gid={} new_uid={} new_euid={} new_gid={} new_egid={}",
                    initial_uid, initial_gid, new_uid, new_euid, new_gid, new_egid
                ),
            )
            .await?;
    }
    Ok(0)
}
