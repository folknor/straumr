//! What an entry of a list matches, whichever list it stands in: of hosts that go without a proxy,
//! of hosts that get a login, or of a PAC script.
mod glob;
mod hosts;
mod prefix;

pub(crate) use glob::glob;
#[cfg(feature = "pac")]
pub(crate) use glob::{Meter, glob_within};
pub(crate) use hosts::HostPattern;
pub(crate) use prefix::Prefix;
