//! SFTP v3 messages and framing.
pub(crate) mod violation;
pub use violation::{DecodeError, RequestTooLong};
pub(crate) use violation::{Mismatch, Violation};
mod codec;
pub(crate) mod operation;
pub(crate) use operation::Op;
pub(crate) use operation::operations;
pub(crate) mod extension;
/// SFTP packet type numbers.
#[allow(missing_docs)]
pub mod kinds;
pub(crate) mod status;
pub use codec::*;
pub(crate) use extension::{Extension, ExtensionRecord, Extensions};
pub(crate) use status::{Status, StatusCode};
