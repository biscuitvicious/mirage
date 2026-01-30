use crate::{Data, config::verbose::Verbose};

pub mod verbose;

#[derive(Data!, Default)]
pub struct Config {
    pub verbose: Verbose,
}
