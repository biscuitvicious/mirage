use crate::config::verbose::Verbose;

pub mod verbose;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub struct Config {
    pub verbose: Verbose,
}
