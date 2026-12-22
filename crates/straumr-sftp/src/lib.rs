#![doc = include_str!("../README.md")]
#![deny(unsafe_code)]
#![warn(missing_docs)]

mod api;
mod client;
mod driver;
mod error;
mod limits;
mod local;
pub mod model;
mod process;
pub mod session;
mod ssh;
#[cfg(feature = "tokio")]
pub use driver::tokio;
pub mod proto;
mod transport;
mod types;
#[cfg(windows)]
mod windows_pipe;

pub use driver::blocking::Sftp;
pub use error::{
    Change, Error, Failure, InvalidConfig, Limit, Op, PipeFailure, PipeOp, RequiredBy, Result,
    Setting, SettingFault, Timeout,
};
pub use model::{Attrs, FileType, Handle, Limits, Mode, OpenOptions, Owner, StatVfs, Times};
pub use model::{PathPair, RemoteName, RemotePath, SymlinkTarget};
pub use proto::{Extension, ExtensionRecord, Extensions};
pub use ssh::{
    Auth, HostKeyPolicy, Secret, SshCommand, SshConfig, SshConfigFile, ValidatedSshConfig,
};
pub use straumr_time::{Clock, Sleep};
pub use types::{
    DirEntry, DownloadCheckpoint, DownloadOptions, InterruptedUpload, Leftover, Length,
    Publication, RemoteFile, SessionOptions, SessionTimeout, UploadCheckpoint, UploadOptions,
};
