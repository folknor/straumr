#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod api;
mod change;
mod client;
mod driver;
mod error;
mod limits;
mod local;
mod locks;
mod login;
pub mod model;
mod options;
mod process;
mod reports;
pub use process::{Capture, Collection, PipeStage, ProcessReport, Retention, Stream, Termination};
pub mod session;
pub use options::RejectedOption;
pub use session::{DirHandle, FileHandle};
mod ssh;
/// Which program the driver tried to start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProgramChoice {
    /// Default SSH command.
    DefaultSsh,
    /// Explicit program or custom command.
    Configured,
}
mod text;
#[cfg(feature = "tokio")]
pub use driver::tokio;
pub mod proto;
mod transport;
mod types;

pub use crate::model::{ChangeId, RequestId};
pub use change::{DroppedChange, DroppedChanges, Mutation, Outcome, Placement, WriteProgress};
pub use client::transfer::{
    ChangePolicy, DownloadCheckpoint, DownloadOptions, Durability, InterruptedUpload, Leftover,
    Length, Overwrite, Provenance, Publication, UploadCheckpoint, UploadMode, UploadOptions,
};
pub use client::{FileEvidence, RemoteFile};
pub use driver::blocking::Sftp;
pub use error::{
    Capability, Change, Error, ErrorKind, ErrorMetadata, Expired, Failure, InternalFault,
    InvalidConfig, IoCause, Limit, LocalFault, LocalOp, LocalPathFault, Mismatch, Op, PathFault,
    PipeFailure, PipeOp, RequiredBy, Result, Setting, SettingFault, StopFailure, StopOp, Timeout,
    Violation,
};
pub use local::LocalPath;
#[doc(hidden)]
pub use login::read_login;
pub use login::{LoginEvidence, LoginGap, LoginMarks};
pub use model::{
    AttrPatch, Attrs, ByteCount, Confirmed, EntryLimit, FileType, Forgotten, Limits, ListingBytes,
    Mode, Offset, OpenOptions, Owner, Port, ReadLength, ReplyCount, StatVfs, Submitted, Times,
    UnixSeconds, WriteLength,
};
pub use model::{PathPair, RemoteName, RemotePath, SymlinkTarget};
pub use proto::{Extension, ExtensionRecord, Extensions};
pub use ssh::{
    AnswerSource, Auth, HostKeyPolicy, ISOLATED_ENVIRONMENT, Secret, SshCommand, SshConfig,
    SshConfigFile, User, ValidatedSshConfig,
};
pub use straumr_base::WithCauses;
/// For `entropy::EntropySource`, which [`SessionOptions::entropy`] takes.
pub use straumr_base::entropy;
pub use straumr_base::time::{Clock, Sleep};
pub use straumr_host::ProcessId;
pub use text::ForeignText;
pub use types::{
    ChunkSize, DirEntry, LimitNegotiation, SessionOptions, SessionTimeout, TransferLimits,
    TransferWindow,
};

pub mod telemetry;
