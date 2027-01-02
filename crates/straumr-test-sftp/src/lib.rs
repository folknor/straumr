//! Filesystem assertions shared by repository peers and manual OpenSSH runs.
#![forbid(unsafe_code)]
use std::path::PathBuf;
#[cfg(not(straumr_sftp_peer))]
use straumr_test_support as _;
#[cfg(unix)]
pub mod asynchronous;
#[cfg(unix)]
pub mod blocking;
#[cfg(straumr_sftp_peer)]
pub mod encrypted;
#[cfg(unix)]
pub mod modes;
impl Default for Scratch {
    fn default() -> Self {
        Self::new()
    }
}
/// A temporary directory that goes away with this value.
pub struct Scratch(straumr_test_base::Scratch);

impl Scratch {
    pub fn new() -> Self {
        Self(straumr_test_base::Scratch::new("sftp"))
    }
    pub fn path(&self, name: &str) -> PathBuf {
        self.0.path().join(name)
    }
    /// The same as a remote path.
    #[cfg(unix)]
    pub fn remote(&self, name: &str) -> straumr_sftp::RemotePath {
        remote(self.path(name).to_str().unwrap())
    }
}

pub fn pattern(length: usize) -> Vec<u8> {
    (0..length as u64)
        .map(|i| (i.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 56) as u8)
        .collect()
}

pub fn local(path: impl AsRef<std::path::Path>) -> straumr_sftp::LocalPath {
    straumr_sftp::LocalPath::resolve(path).unwrap()
}

pub fn remote(path: &str) -> straumr_sftp::RemotePath {
    straumr_sftp::RemotePath::new(path).unwrap()
}
