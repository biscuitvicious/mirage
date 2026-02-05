use std::fmt::Display;

use crate::{Data, Order, Serde};

#[macro_export]
macro_rules! verbose {
    ($($arg:tt)*) => {
        if $crate::app::global_config().verbose.is_on() {
            println!($($arg)*);
        }
    };
}

#[derive(Data!, Order!, Serde!, Debug, Default)]
pub enum Verbose {
    Quiet,
    #[default]
    Normal,
    On,
    Extra,
}

impl Verbose {
    pub fn is(self, at_least: Verbose) -> bool {
        self >= at_least
    }

    pub fn is_normal(self) -> bool {
        self.is(Verbose::Normal)
    }

    pub fn is_on(self) -> bool {
        self.is(Verbose::On)
    }

    pub fn is_extra(self) -> bool {
        self.is(Verbose::Extra)
    }
}

impl Display for Verbose {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Verbose::Quiet => "Quiet",
            Verbose::Normal => "Normal",
            Verbose::On => "On",
            Verbose::Extra => "Extra",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::Verbose;

    #[test]
    fn test_verbosity() {
        assert!(!Verbose::Quiet.is_normal());
        assert!(!Verbose::Quiet.is_on());
        assert!(!Verbose::Quiet.is_extra());

        assert!(Verbose::Normal.is_normal());
        assert!(!Verbose::Normal.is_on());
        assert!(!Verbose::Normal.is_extra());

        assert!(Verbose::On.is_normal());
        assert!(Verbose::On.is_on());
        assert!(!Verbose::On.is_extra());

        assert!(Verbose::Extra.is_normal());
        assert!(Verbose::Extra.is_on());
        assert!(Verbose::Extra.is_extra());
    }
}
