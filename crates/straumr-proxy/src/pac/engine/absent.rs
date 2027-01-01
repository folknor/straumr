//! An engine that this build does not have. The table of `pac_source` gives it nothing to do.
use super::Setup;
use crate::error::{LookupError as Error, LookupResult as Result};
use crate::pac::Pac;
use crate::target::Target;
use crate::work::{Allowance, Runner};

pub(super) struct Engine;
impl Engine {
    pub(super) fn new(_: &Setup<'_>) -> Self {
        Self
    }
    pub(super) fn retire(&self) {}

    pub(super) async fn evaluate<S>(
        &self,
        _: &S,
        _: &Target,
        _: &Runner,
        _: &mut Allowance,
    ) -> Result<Pac> {
        Err(Error::MissingEngine)
    }
}
