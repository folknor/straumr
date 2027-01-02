#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

// The layers, each of which uses only those before it: `limits`, `text`, `cause`, `model`,
// `telemetry`, `proto`, `session`, `locks`, `local`, `settings`, failure, `transport`,
// `client`, and the drivers with `api`. Up to `transport` a textlint holds them to that, for which
// a path names the module that owns the item, and never the root of the crate.
mod api;
mod cause;
mod client;
mod driver;
mod failure;
mod limits;
mod local;
mod locks;
mod model;
#[cfg(any(test, straumr_sftp_peer))]
pub use failure::PipeFailure;
pub use failure::{Failure, Subsystem};
pub mod proto;
pub mod session;
mod settings;
pub mod telemetry;
mod text;
mod transport;

// Every item has one path. What the sessions of the drivers give and take is here, the messages
// of the protocol are in `proto`, and the session without a driver is in `session`.
pub use cause::IoCause;
pub use client::{
    Capability, Change, ChangePolicy, DirEntry, DownloadCheckpoint, DownloadOptions, DroppedChange,
    DroppedChanges, Durability, Error, ErrorKind, ErrorMetadata, Expired, FileEvidence,
    InternalFault, InterruptedUpload, Leftover, Length, Limit, Mutation, Outcome, Overwrite,
    Placement, Provenance, Publication, RemoteFile, Result, Snapshot, Transferred,
    UploadCheckpoint, UploadMode, UploadOptions, WriteProgress,
};
pub use driver::blocking::Sftp;
#[cfg(feature = "tokio")]
pub use driver::tokio;
pub use local::{LocalFault, LocalOp, LocalPath, LocalPathFault};
pub use model::*;
pub use proto::extension::{Extension, Extensions};
pub use proto::operation::Op;
pub use proto::status::Status;
pub use proto::violation::{Mismatch, Violation};
pub use session::opening::LimitNegotiation;
pub use settings::{
    ChunkSize, InvalidConfig, SessionOptions, SessionTimeout, Setting, SettingFault,
    TransferLimits, TransferWindow,
};
/// For `entropy::EntropySource`, which [`SessionOptions::entropy`] takes.
pub use straumr_base::entropy;
pub use straumr_base::time::{Clock, Sleep};
pub use straumr_base::{OperatorError, WithCauses};
pub use text::ForeignText;

/// Connect a repository fixture directly to SFTP, outside SSH.
#[cfg(straumr_sftp_peer)]
pub mod test_peer;

/// The repository entry must be absent even with every Cargo feature.
/// ```compile_fail,E0432
/// use straumr_sftp::test_peer;
/// ```
#[cfg(doctest)]
struct OrdinaryBuild;
