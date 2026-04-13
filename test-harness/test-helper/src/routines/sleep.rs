use crate::execute::Logger;
use anyhow::Result;
use std::time::Duration;

pub async fn run(millis: u64, _thread_name: &str, _logger: &dyn Logger) -> Result<i32> {
    tokio::time::sleep(Duration::from_millis(millis)).await;
    Ok(0)
}
