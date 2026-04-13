use crate::execute::Logger;
use anyhow::Result;

pub async fn run(thread_name: &str, logger: &dyn Logger) -> Result<i32> {
    let pid = unsafe { libc::getpid() };
    logger
        .log_stdout(thread_name, format!("getpid = {}", pid))
        .await?;
    Ok(0)
}
