use anyhow::Result;
use std::path::Path;

use crate::execute::Logger;
use unicat::ffi::TryToCString;

pub async fn run(
    path: &Path,
    iterations: u64,
    block_size: usize,
    thread_name: &str,
    logger: &dyn Logger,
) -> Result<i32> {
    let c_path = path.try_to_cstring()?;
    let buf = vec![0u8; block_size];

    let mut total_bytes: u64 = 0;
    let mut total_ops: u64 = 0;

    for i in 0..iterations {
        unsafe {
            let fd = libc::open(c_path.as_ptr(), libc::O_RDONLY);
            if fd < 0 {
                anyhow::bail!(
                    "io_loop: open failed at iteration {}: {}",
                    i,
                    std::io::Error::last_os_error()
                );
            }

            loop {
                let n = libc::read(fd, buf.as_ptr() as *mut libc::c_void, block_size);
                if n < 0 {
                    libc::close(fd);
                    anyhow::bail!(
                        "io_loop: read failed at iteration {}: {}",
                        i,
                        std::io::Error::last_os_error()
                    );
                }
                if n == 0 {
                    break;
                }
                total_bytes += n as u64;
                total_ops += 1;
            }

            libc::close(fd);
        }
    }

    logger
        .log_stdout(
            thread_name,
            format!(
                "io_loop: {} ops, {} bytes, {} iterations",
                total_ops, total_bytes, iterations
            ),
        )
        .await?;

    Ok(0)
}
