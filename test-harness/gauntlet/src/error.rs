use std::{cell::RefCell, fmt, io, sync::Weak};

use crate::GauntletTempInner;

thread_local! {
    pub(crate) static CURRENT_TEMP: RefCell<Option<Weak<GauntletTempInner>>> = RefCell::new(None);
}

#[derive(Debug)]
pub struct TestError(pub anyhow::Error);

// Standard result type for gauntlet tests.
pub type Result<T = ()> = std::result::Result<T, TestError>;

impl fmt::Display for TestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

fn mark_current_temp_failed() {
    CURRENT_TEMP.with(|cell| {
        if let Some(weak) = cell.borrow().as_ref() {
            if let Some(inner) = weak.upgrade() {
                inner.keep.store(true, std::sync::atomic::Ordering::Relaxed);
            }
        }
    });
}

impl From<anyhow::Error> for TestError {
    fn from(err: anyhow::Error) -> Self {
        mark_current_temp_failed();
        TestError(err)
    }
}

impl From<io::Error> for TestError {
    fn from(err: io::Error) -> Self {
        mark_current_temp_failed();
        TestError(anyhow::Error::from(err))
    }
}

impl From<nix::Error> for TestError {
    fn from(err: nix::Error) -> Self {
        mark_current_temp_failed();
        TestError(anyhow::Error::from(err))
    }
}

impl From<std::time::SystemTimeError> for TestError {
    fn from(err: std::time::SystemTimeError) -> Self {
        mark_current_temp_failed();
        TestError(anyhow::Error::from(err))
    }
}
