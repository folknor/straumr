#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod api;
mod blocking;
mod client;
mod error;
mod limits;
pub mod session;
mod ssh;
#[cfg(feature = "tokio")]
pub mod tokio;
mod transport;
mod types;
pub mod wire;

pub use blocking::Sftp;
pub use error::{Error, Failure, PipeFailure, Result};
pub use ssh::{Auth, HostKeyPolicy, Secret, SshCommand, SshConfig, SshConfigFile};
pub use types::{
    DirEntry, DownloadCheckpoint, DownloadOptions, InterruptedUpload, Leftover, Length,
    Publication, RemoteFile, RemoteName, SessionOptions, UploadCheckpoint, UploadOptions,
};
pub use wire::{Attrs, Limits, StatVfs};
