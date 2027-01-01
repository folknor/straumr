//! What the tests of sessions share: the messages of a server, servers that a test plays, a
//! scratch directory and the real `sftp-server`.

mod peer;
#[cfg(unix)]
mod process;
#[cfg(unix)]
mod shell;
#[cfg(unix)]
pub use shell::{TAKE, process, shell};

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use straumr_sftp::SessionOptions;
use straumr_sftp::proto::kinds as kind;
pub use straumr_test_support::HandClock;

pub use peer::*;
#[cfg(unix)]
pub use process::*;

/// A field list being built.
#[derive(Debug, Default, Clone)]
pub struct Fields(pub Vec<u8>);

impl Fields {
    pub fn u32(mut self, value: u32) -> Self {
        self.0.extend(value.to_be_bytes());
        self
    }
    pub fn u64(mut self, value: u64) -> Self {
        self.0.extend(value.to_be_bytes());
        self
    }
    pub fn bytes(self, value: &[u8]) -> Self {
        let mut fields = self.u32(u32::try_from(value.len()).expect("a fixture field fits a u32"));
        fields.0.extend(value);
        fields
    }
    pub fn message(self, kind: u8) -> Vec<u8> {
        let mut out = (u32::try_from(self.0.len()).expect("a fixture message fits a u32") + 1)
            .to_be_bytes()
            .to_vec();
        out.push(kind);
        out.extend(self.0);
        out
    }
}

pub fn fields() -> Fields {
    Fields::default()
}

pub fn version(extensions: &[straumr_sftp::Extension]) -> Vec<u8> {
    let mut body = fields().u32(kind::PROTOCOL_VERSION);
    for ext in extensions {
        body = body.bytes(ext.name.as_bytes()).bytes(ext.version);
    }
    body.message(kind::VERSION)
}

pub fn status(id: u32, code: straumr_sftp::StatusCode) -> Vec<u8> {
    fields()
        .u32(id)
        .u32(code.as_raw())
        .bytes(b"text")
        .bytes(b"en")
        .message(kind::STATUS)
}

pub fn handle(id: u32, handle: &[u8]) -> Vec<u8> {
    fields().u32(id).bytes(handle).message(kind::HANDLE)
}

pub fn data(id: u32, data: &[u8]) -> Vec<u8> {
    fields().u32(id).bytes(data).message(kind::DATA)
}

pub fn names(id: u32, names: &[&[u8]]) -> Vec<u8> {
    let mut body = fields()
        .u32(id)
        .u32(u32::try_from(names.len()).expect("a fixture count fits a u32"));
    for name in names {
        body = body.bytes(name).bytes(b"-rw-r--r-- long").u32(0);
    }
    body.message(kind::NAME)
}

/// ATTRS with a size and a modification time.
pub fn attrs(id: u32, size: u64, mtime: u32) -> Vec<u8> {
    fields()
        .u32(id)
        .u32(1 | 8)
        .u64(size)
        .u32(0)
        .u32(mtime)
        .message(kind::ATTRS)
}

pub fn split(body: &[u8]) -> (&[u8], &[u8]) {
    let length = u32::from_be_bytes(body[..4].try_into().unwrap()) as usize;
    (&body[4..4 + length], &body[4 + length..])
}

/// Protocol time on a hand clock or a runtime. Hang guards use test patience.
pub fn quick() -> SessionOptions {
    let phase = straumr_sftp::SessionTimeout::new(Duration::from_secs(5)).unwrap();
    SessionOptions {
        connect_timeout: phase,
        idle_timeout: phase,
        ..SessionOptions::default()
    }
}

/// `quick`, on this clock.
pub fn on(clock: &Arc<HandClock>) -> SessionOptions {
    SessionOptions {
        clock: Some(clock.handle()),
        ..quick()
    }
}

/// A temporary directory that goes away with this value.
pub struct Scratch(straumr_test_support::Scratch);

impl Scratch {
    pub fn new() -> Self {
        Self(straumr_test_support::Scratch::new("sftp"))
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

/// A message of no bytes, which ends every session.
pub const BROKEN: [u8; 4] = [0; 4];

/// Whether [`BROKEN`] is what ended the session.
pub fn broken<T>(result: straumr_sftp::Result<T>) -> bool {
    result.is_err_and(|error| {
        matches!(
            error,
            straumr_sftp::Error::Protocol {
                violation: straumr_sftp::Violation::MessageLength(n),
                ..
            } if n.get() == 0
        )
    })
}
