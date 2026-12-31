//! The roots that are installed as files: where they are, how they are read and what came of it.
mod load;
mod plan;
mod report;
#[cfg(test)]
mod tests;

pub use load::RootRequirement;
pub(super) use plan::NOT_INSTALLED;
pub use plan::{RootPlan, RootSetting};
pub use report::{LoadStop, NativeRoots, RootLimit, RootSourceIndex, SkipReason, Skipped};
