#![doc = include_str!("../README.md")]
#![deny(unsafe_code)]
#![warn(missing_docs)]

mod api;
mod blocking;
mod client;
mod error;
mod limits;
mod local_resume;
mod path;
mod process;
pub mod session;
mod ssh;
#[cfg(feature = "tokio")]
pub mod tokio;
mod transport;
mod types;
// The sans-IO Session accepts wire requests and yields wire replies, so
// custom transports need these types alongside the high-level client.
#[cfg(windows)]
mod windows_pipe;
pub mod wire;

pub use blocking::Sftp;
pub use error::{Change, Error, Failure, Limit, Op, PipeFailure, PipeOp, Result, Timeout};
pub use path::{PathPair, RemotePath, SymlinkTarget};
pub use ssh::{
    Auth, HostKeyPolicy, Secret, SshCommand, SshConfig, SshConfigFile, ValidatedSshConfig,
};
pub use types::{
    DirEntry, DownloadCheckpoint, DownloadOptions, InterruptedUpload, Leftover, Length,
    Publication, RemoteFile, RemoteName, SessionOptions, SessionTimeout, UploadCheckpoint,
    UploadOptions,
};
pub use wire::{
    Attrs, Extension, ExtensionRecord, Extensions, FileType, Limits, Mode, OpenOptions, Owner,
    StatVfs, Times,
};
