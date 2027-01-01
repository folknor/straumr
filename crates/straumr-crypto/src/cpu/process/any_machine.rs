//! A build for benchmarks says nothing of the machine: it reads no variable for that and
//! has nothing to check.
use super::{Level, String, Variables};

#[derive(Debug, PartialEq, Eq)]
pub(in crate::cpu) struct Machine;

impl Machine {
    #[expect(clippy::unnecessary_wraps, reason = "as that of `machine.rs`")]
    pub(super) fn read(_: &Variables<'_>) -> Result<Self, String> {
        Ok(Self)
    }

    #[expect(
        clippy::unused_self,
        clippy::unnecessary_wraps,
        reason = "as that of `machine.rs`"
    )]
    pub(super) fn check(&self, _: Option<Level>) -> Result<(), String> {
        Ok(())
    }
}
