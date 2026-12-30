use anyhow::Result;

use crate::execute::Logger;

pub async fn run(iterations: u64, thread_name: &str, logger: &dyn Logger) -> Result<i32> {
    let mut total_ops: u64 = 0;

    let devnull = c"/dev/null";

    unsafe {
        let devnull_r = libc::open(devnull.as_ptr(), libc::O_RDONLY);
        if devnull_r < 0 {
            anyhow::bail!("nop_loop: failed to open /dev/null for reading");
        }

        let devnull_w = libc::open(devnull.as_ptr(), libc::O_WRONLY);
        if devnull_w < 0 {
            libc::close(devnull_r);
            anyhow::bail!("nop_loop: failed to open /dev/null for writing");
        }

        let mut buf: [u8; 4096] = [0u8; 4096];

        for _ in 0..iterations {
            libc::read(devnull_r, buf.as_mut_ptr() as *mut libc::c_void, 4096);
            libc::write(devnull_w, buf.as_ptr() as *const libc::c_void, 4096);
            libc::getpid();
            total_ops += 3;
        }

        libc::close(devnull_r);
        libc::close(devnull_w);
        total_ops += 2;
    }

    logger
        .log_stdout(
            thread_name,
            format!("nop_loop: {} syscalls (read/write/getpid/close)", total_ops),
        )
        .await?;

    Ok(0)
}
