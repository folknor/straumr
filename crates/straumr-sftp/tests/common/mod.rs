//! A scripted server, a scratch directory and the real `sftp-server`.
#![allow(dead_code, reason = "each test file uses its own part")]

use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use straumr_sftp::{Result, SessionOptions, Sftp};

pub const OPEN: u8 = 3;
pub const CLOSE: u8 = 4;
pub const READ: u8 = 5;
pub const WRITE: u8 = 6;
pub const FSTAT: u8 = 8;
pub const FSETSTAT: u8 = 10;
pub const OPENDIR: u8 = 11;
pub const READDIR: u8 = 12;
pub const REMOVE: u8 = 13;
pub const REALPATH: u8 = 16;
pub const STAT: u8 = 17;
pub const EXTENDED: u8 = 200;

/// A field list being built.
#[derive(Default, Clone)]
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
        let mut fields = self.u32(value.len() as u32);
        fields.0.extend(value);
        fields
    }
    pub fn message(self, kind: u8) -> Vec<u8> {
        let mut out = (self.0.len() as u32 + 1).to_be_bytes().to_vec();
        out.push(kind);
        out.extend(self.0);
        out
    }
}

pub fn fields() -> Fields {
    Fields::default()
}

pub fn version(extensions: &[(&str, &str)]) -> Vec<u8> {
    let mut body = fields().u32(3);
    for (name, data) in extensions {
        body = body.bytes(name.as_bytes()).bytes(data.as_bytes());
    }
    body.message(2)
}

pub fn status(id: u32, code: u32) -> Vec<u8> {
    fields()
        .u32(id)
        .u32(code)
        .bytes(b"text")
        .bytes(b"en")
        .message(101)
}

pub fn handle(id: u32, handle: &[u8]) -> Vec<u8> {
    fields().u32(id).bytes(handle).message(102)
}

pub fn data(id: u32, data: &[u8]) -> Vec<u8> {
    fields().u32(id).bytes(data).message(103)
}

pub fn names(id: u32, names: &[&[u8]]) -> Vec<u8> {
    let mut body = fields().u32(id).u32(names.len() as u32);
    for name in names {
        body = body.bytes(name).bytes(b"-rw-r--r-- long").u32(0);
    }
    body.message(104)
}

/// ATTRS with a size and a modification time.
pub fn attrs(id: u32, size: u64, mtime: u32) -> Vec<u8> {
    fields()
        .u32(id)
        .u32(1 | 8)
        .u64(size)
        .u32(0)
        .u32(mtime)
        .message(105)
}

/// A request as the server sees it.
#[derive(Debug, Clone)]
pub struct Seen {
    pub kind: u8,
    pub id: u32,
    pub body: Vec<u8>,
}

impl Seen {
    /// The length-prefixed field at the start of `body`, and the rest.
    pub fn field(&self) -> (&[u8], &[u8]) {
        split(&self.body)
    }
    /// Offset and length of a READ, or offset and data length of a WRITE.
    pub fn range(&self) -> (u64, u32) {
        let rest = self.field().1;
        (
            u64::from_be_bytes(rest[..8].try_into().unwrap()),
            u32::from_be_bytes(rest[8..12].try_into().unwrap()),
        )
    }
    pub fn written(&self) -> &[u8] {
        split(&self.field().1[8..]).0
    }
}

pub fn split(body: &[u8]) -> (&[u8], &[u8]) {
    let length = u32::from_be_bytes(body[..4].try_into().unwrap()) as usize;
    (&body[4..4 + length], &body[4 + length..])
}

pub fn read_message(from: &mut impl Read) -> io::Result<(u8, Vec<u8>)> {
    let mut length = [0; 4];
    from.read_exact(&mut length)?;
    let mut body = vec![0; u32::from_be_bytes(length) as usize];
    from.read_exact(&mut body)?;
    let kind = body.remove(0);
    Ok((kind, body))
}

pub fn read_request(from: &mut impl Read) -> io::Result<Seen> {
    let (kind, mut body) = read_message(from)?;
    let id = u32::from_be_bytes(body[..4].try_into().unwrap());
    body.drain(..4);
    Ok(Seen { kind, id, body })
}

pub fn quick() -> SessionOptions {
    SessionOptions {
        connect_timeout: Duration::from_secs(5),
        idle_timeout: Duration::from_secs(5),
        ..SessionOptions::default()
    }
}

/// Connect to a server that runs `script` after reading the opening message.
pub fn scripted(
    options: SessionOptions,
    script: impl FnOnce(&mut io::PipeReader, &mut io::PipeWriter) -> io::Result<()> + Send + 'static,
) -> Result<Sftp> {
    let (mut server_read, client_write) = io::pipe().unwrap();
    let (client_read, mut server_write) = io::pipe().unwrap();
    std::thread::spawn(move || {
        let (kind, body) = read_message(&mut server_read)?;
        assert_eq!((kind, body), (1, vec![0, 0, 0, 3]));
        script(&mut server_read, &mut server_write)
    });
    Sftp::from_io(client_read, client_write, None, options)
}

/// Connect to a server that answers each request with what `answer` returns,
/// until that is `None`.
pub fn answering(
    options: SessionOptions,
    extensions: &'static [(&'static str, &'static str)],
    mut answer: impl FnMut(&Seen) -> Option<Vec<u8>> + Send + 'static,
) -> Sftp {
    scripted(options, move |read, write| {
        write.write_all(&version(extensions))?;
        loop {
            let request = read_request(read)?;
            match answer(&request) {
                Some(reply) => write.write_all(&reply)?,
                None => return Ok(()),
            }
        }
    })
    .unwrap()
}

/// A directory under `target/` that goes away with this value.
pub struct Scratch(PathBuf);

impl Scratch {
    pub fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let name = format!(
            "sftp-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }
    pub fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
    /// The same as a remote path.
    pub fn remote(&self, name: &str) -> String {
        self.path(name).to_str().unwrap().to_owned()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The installed OpenSSH server side. These tests need it.
pub fn sftp_server() -> Command {
    let path = [
        "/usr/lib/openssh/sftp-server",
        "/usr/lib/ssh/sftp-server",
        "/usr/libexec/openssh/sftp-server",
        "/usr/libexec/sftp-server",
    ]
    .into_iter()
    .find(|path| Path::new(path).exists())
    .expect("these tests need OpenSSH's sftp-server");
    Command::new(path)
}

pub fn pattern(length: usize) -> Vec<u8> {
    (0..length as u64)
        .map(|i| (i.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 56) as u8)
        .collect()
}
