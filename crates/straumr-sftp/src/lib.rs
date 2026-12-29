#![doc = include_str!("../README.md")]
#![deny(unsafe_code)]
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
pub use process::{Capture, PipeStage, Stream, WatchFallback};
pub mod session;
pub use options::RejectedOption;
mod ssh;
mod text;
#[cfg(feature = "tokio")]
pub use driver::tokio;
pub mod proto;
mod transport;
mod types;
#[cfg(windows)]
mod windows_pipe;

pub use change::{DroppedChange, DroppedChanges, Mutation, Outcome, Placement, WriteProgress};
pub use client::transfer::{
    ChangePolicy, DownloadCheckpoint, DownloadOptions, InterruptedUpload, Leftover, Length,
    Publication, UploadCheckpoint, UploadMode, UploadOptions,
};
pub use client::{FileEvidence, RemoteFile};
pub use driver::blocking::Sftp;
pub use error::{
    Capability, Change, Error, Expired, Failure, InternalFault, InvalidConfig, IoCause, Limit,
    LocalFault, LocalOp, Mismatch, Op, PathFault, PipeFailure, PipeOp, RequiredBy, Result, Setting,
    SettingFault, StopFailure, StopOp, Timeout, Violation,
};
pub use local::LocalPath;
pub use login::{LoginEvidence, LoginMarks};
pub use model::{
    AttrPatch, Attrs, FileType, Handle, Limits, Mode, OpenOptions, Owner, StatVfs, Times,
};
pub use model::{PathPair, RemoteName, RemotePath, SymlinkTarget};
pub use proto::{Extension, ExtensionRecord, Extensions};
pub use ssh::{
    AnswerSource, Auth, HostKeyPolicy, ISOLATED_ENVIRONMENT, Secret, SshCommand, SshConfig,
    SshConfigFile, ValidatedSshConfig,
};
pub use straumr_base::WithCauses;
/// For `rng::EntropySource`, which [`SessionOptions::entropy`] takes.
pub use straumr_crypto;
pub use straumr_time::{Clock, Sleep};
pub use text::ForeignText;
pub use types::{
    ChunkSize, DirEntry, LimitNegotiation, SessionOptions, SessionTimeout, TransferLimits,
    TransferWindow,
};
