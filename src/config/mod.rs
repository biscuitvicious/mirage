use crate::{Data, Serde, config::verbose::Verbose};

pub mod verbose;

#[derive(Data!, Serde!, Debug, Default)]
pub struct Config {
    pub verbose: Verbose,
}
