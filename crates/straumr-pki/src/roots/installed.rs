//! The roots that are installed as files: where they are, how they are read and what came of it.
mod error;
mod load;
mod plan;
mod report;
#[cfg(test)]
mod tests;

pub use error::{InstalledRootsReason, LoadStop, RootLimit};
pub use load::RootRequirement;
pub use plan::{RootBase, RootPlan, RootSetting};
pub use report::{
    InstalledRootsError, NativeRoots, RootLoadReport, RootSourceIndex, SkipReason, Skipped,
};
