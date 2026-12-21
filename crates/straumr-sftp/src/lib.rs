#![doc = include_str!("../README.md")]
#![deny(unsafe_code)]
#![warn(missing_docs)]

mod api;
// Event counters for the benchmark instruments' evidence arms
// (devtools/bench), compiled only when a bench's rustflags pass the cfg.
#[cfg(straumr_bench_counters)]
pub mod bench_counters;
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
pub use error::{Change, Error, Failure, Limit, Op, PipeFailure, PipeOp, Result, Timeout};
pub use model::{Attrs, FileType, Handle, Limits, Mode, OpenOptions, Owner, StatVfs, Times};
pub use model::{PathPair, RemoteName, RemotePath, SymlinkTarget};
pub use proto::{Extension, ExtensionRecord, Extensions};
pub use ssh::{
    Auth, HostKeyPolicy, Secret, SshCommand, SshConfig, SshConfigFile, ValidatedSshConfig,
};
pub use types::{
    DirEntry, DownloadCheckpoint, DownloadOptions, InterruptedUpload, Leftover, Length,
    Publication, RemoteFile, SessionOptions, SessionTimeout, UploadCheckpoint, UploadOptions,
};
