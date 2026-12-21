//! The messages of SFTP version 3 (draft-ietf-secsh-filexfer-02) and of the
//! OpenSSH extensions, as bytes.
//!
//! The request and reply layouts come from plainwire-sftp-proto by Dan Habot;
//! see `NOTICE`. Validation here is strict: a message must be exactly as long
//! as its fields, because bytes left over mean the two sides disagree.

use std::time::{Duration, SystemTime};

pub use crate::error::Capability;
use crate::error::{Error, Result, sanitize_line};

/// The protocol version this crate speaks.
pub const VERSION: u32 = 3;

use crate::{Limit, Op, PathPair, RemotePath, SymlinkTarget};

#[doc(hidden)]
pub mod kind {
    pub const INIT: u8 = 1;
    pub const VERSION: u8 = 2;
    pub const OPEN: u8 = 3;
    pub const CLOSE: u8 = 4;
    pub const READ: u8 = 5;
    pub const WRITE: u8 = 6;
    pub const LSTAT: u8 = 7;
    pub const FSTAT: u8 = 8;
    pub const SETSTAT: u8 = 9;
    pub const FSETSTAT: u8 = 10;
    pub const OPENDIR: u8 = 11;
    pub const READDIR: u8 = 12;
    pub const REMOVE: u8 = 13;
    pub const MKDIR: u8 = 14;
    pub const RMDIR: u8 = 15;
    pub const REALPATH: u8 = 16;
    pub const STAT: u8 = 17;
    pub const RENAME: u8 = 18;
    pub const READLINK: u8 = 19;
    pub const SYMLINK: u8 = 20;
    pub const STATUS: u8 = 101;
    pub const HANDLE: u8 = 102;
    pub const DATA: u8 = 103;
    pub const NAME: u8 = 104;
    pub const ATTRS: u8 = 105;
    pub const EXTENDED: u8 = 200;
    pub const EXTENDED_REPLY: u8 = 201;
}

/// Access and creation flags for [`Request::Open`]. Every option starts
/// with read or write access. Creation and append enable writing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub struct OpenOptions(u32);

impl OpenOptions {
    const TRUNCATE: u32 = 0x10;
    const EXCLUSIVE: u32 = 0x20;

    /// Read an existing file.
    pub const fn read() -> Self {
        Self(0x01)
    }

    /// Write an existing file without truncation.
    pub const fn write() -> Self {
        Self(0x02)
    }

    /// Read and write an existing file.
    pub const fn read_write() -> Self {
        Self(Self::read().0 | Self::write().0)
    }

    /// Write at the end regardless of offset.
    pub const fn append(self) -> Self {
        Self(self.0 | Self::write().0 | 0x04)
    }

    /// Create the file if missing.
    pub const fn create(self) -> Self {
        Self(self.0 | Self::write().0 | 0x08)
    }

    /// Create the file or empty it if it exists.
    pub const fn truncate(self) -> Self {
        if self.0 & Self::EXCLUSIVE != 0 {
            self
        } else {
            Self(self.create().0 | Self::TRUNCATE)
        }
    }

    /// Create a new file exclusively. This takes precedence over truncation
    /// regardless of builder order.
    pub const fn create_new(self) -> Self {
        Self((self.create().0 & !Self::TRUNCATE) | Self::EXCLUSIVE)
    }
}

/// The largest message accepted, excluding its four-byte length prefix.
pub const MAX_PACKET: usize = 256 * 1024;

/// The longest handle the protocol allows.
pub const MAX_HANDLE: usize = 256;

// Recycle a few large DATA buffers to avoid an allocation per read reply.
const SPARE_DATA: usize = 4;

/// An opaque, bounded server handle obtained from a decoded [`Reply::Handle`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Handle(Vec<u8>);

impl Handle {
    /// The server's exact handle bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// The outcome code in an SFTP status reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum StatusCode {
    /// Success.
    Ok,
    /// The end of a file or of a listing.
    Eof,
    /// The path does not exist.
    NoSuchFile,
    /// Access was denied.
    PermissionDenied,
    /// Any failure without a code of its own.
    Failure,
    /// The server could not parse the request.
    BadMessage,
    /// A client-side code; a server should not send it.
    NoConnection,
    /// A client-side code; a server should not send it.
    ConnectionLost,
    /// The server does not implement the request.
    OpUnsupported,
    /// An unrecognized code, preserved as sent.
    Other(u32),
}

impl StatusCode {
    /// Decode a status code from its wire number.
    pub const fn from_raw(code: u32) -> Self {
        match code {
            0 => Self::Ok,
            1 => Self::Eof,
            2 => Self::NoSuchFile,
            3 => Self::PermissionDenied,
            4 => Self::Failure,
            5 => Self::BadMessage,
            6 => Self::NoConnection,
            7 => Self::ConnectionLost,
            8 => Self::OpUnsupported,
            other => Self::Other(other),
        }
    }

    /// Return the wire number for this status code.
    pub const fn as_raw(self) -> u32 {
        match self {
            Self::Ok => 0,
            Self::Eof => 1,
            Self::NoSuchFile => 2,
            Self::PermissionDenied => 3,
            Self::Failure => 4,
            Self::BadMessage => 5,
            Self::NoConnection => 6,
            Self::ConnectionLost => 7,
            Self::OpUnsupported => 8,
            Self::Other(other) => other,
        }
    }

    /// Whether the server reported a missing path.
    pub const fn means_absent(self) -> bool {
        matches!(self, Self::NoSuchFile)
    }

    /// Whether the server explicitly reported an unsupported request.
    pub const fn means_unsupported(self) -> bool {
        matches!(self, Self::OpUnsupported)
    }
}

/// An SFTP extension and the advertisement version this crate supports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Extension {
    /// Name sent on the wire.
    pub name: &'static str,
    /// Version expected in the server's advertisement.
    pub version: &'static [u8],
}

impl Extension {
    /// Rename that replaces the target.
    pub const POSIX_RENAME: Self = Self {
        name: "posix-rename@openssh.com",
        version: b"1",
    };
    /// Flush an open file to storage.
    pub const FSYNC: Self = Self {
        name: "fsync@openssh.com",
        version: b"1",
    };
    /// Space and inode counts of a file system.
    pub const STATVFS: Self = Self {
        name: "statvfs@openssh.com",
        version: b"2",
    };
    /// Create a hard link.
    pub const HARDLINK: Self = Self {
        name: "hardlink@openssh.com",
        version: b"1",
    };
    /// The server's size limits.
    pub const LIMITS: Self = Self {
        name: "limits@openssh.com",
        version: b"1",
    };
}

/// SFTP extension records in wire order. Repeated names are preserved.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Extensions(Vec<ExtensionRecord>);

/// An extension name and its opaque wire data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtensionRecord {
    /// The wire name.
    pub name: Vec<u8>,
    /// The wire data.
    pub data: Vec<u8>,
}

impl Extensions {
    /// An empty set of extension records.
    pub const fn new() -> Self {
        Self(Vec::new())
    }

    /// Append a record in wire order.
    pub fn push(&mut self, record: ExtensionRecord) {
        self.0.push(record);
    }

    /// Data in the first record with this name.
    pub fn get(&self, name: &[u8]) -> Option<&[u8]> {
        self.iter()
            .find(|record| record.name == name)
            .map(|record| record.data.as_slice())
    }

    /// Whether any record advertises this exact extension version.
    pub fn supports(&self, extension: Extension) -> bool {
        self.iter().any(|record| {
            record.name == extension.name.as_bytes() && record.data == extension.version
        })
    }

    /// Iterate over records in wire order.
    pub fn iter(&self) -> impl ExactSizeIterator<Item = &ExtensionRecord> {
        self.0.iter()
    }

    fn read_record(&mut self, r: &mut Reader<'_>) -> Result<()> {
        self.push(ExtensionRecord {
            name: r.bytes()?.to_vec(),
            data: r.bytes()?.to_vec(),
        });
        Ok(())
    }
}

/// Numeric ownership of a remote file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Owner {
    /// User ID.
    pub uid: u32,
    /// Group ID.
    pub gid: u32,
}

/// SFTP v3 timestamps in seconds since the Unix epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Times {
    /// Last access time.
    pub accessed: u32,
    /// Last modification time.
    pub modified: u32,
}

impl Times {
    /// Last access time as a system time, if representable.
    pub fn accessed_at(self) -> Option<SystemTime> {
        SystemTime::UNIX_EPOCH.checked_add(Duration::from_secs(u64::from(self.accessed)))
    }

    /// Last modification time as a system time, if representable.
    pub fn modified_at(self) -> Option<SystemTime> {
        SystemTime::UNIX_EPOCH.checked_add(Duration::from_secs(u64::from(self.modified)))
    }
}

const ATTR_SIZE: u32 = 0x0000_0001;
const ATTR_UIDGID: u32 = 0x0000_0002;
const ATTR_PERMISSIONS: u32 = 0x0000_0004;
const ATTR_ACMODTIME: u32 = 0x0000_0008;
const ATTR_EXTENDED: u32 = 0x8000_0000;
const ATTR_KNOWN: u32 = ATTR_SIZE | ATTR_UIDGID | ATTR_PERMISSIONS | ATTR_ACMODTIME | ATTR_EXTENDED;

const S_IFMT: u32 = 0o170_000;
const S_IFLNK: u32 = 0o120_000;
const S_IFREG: u32 = 0o100_000;
const S_IFDIR: u32 = 0o040_000;

/// Permission and special bits, independent of file type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mode(u32);

impl Mode {
    /// Retain only the low twelve bits of a Unix mode.
    pub const fn new(bits: u32) -> Self {
        Self(bits & 0o7777)
    }

    /// Permission bits as sent on the wire.
    pub const fn bits(self) -> u32 {
        self.0
    }
}

/// File type reported in a server's mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileType {
    /// Regular file.
    Regular,
    /// Directory.
    Directory,
    /// Symbolic link.
    Symlink,
    /// Other type bits, including zero.
    Other(u32),
}

impl FileType {
    fn from_mode(mode: u32) -> Self {
        match mode & S_IFMT {
            S_IFREG => Self::Regular,
            S_IFDIR => Self::Directory,
            S_IFLNK => Self::Symlink,
            other => Self::Other(other),
        }
    }
}

/// A file's attributes. The server may leave out any of them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Attrs {
    /// Size in bytes.
    pub size: Option<u64>,
    /// Numeric owner and group.
    pub owner: Option<Owner>,
    /// Permission and special bits.
    pub permissions: Option<Mode>,
    /// File type returned by the server. Ignored when encoding requests.
    pub file_type: Option<FileType>,
    /// Access and modification time in seconds since the Unix epoch.
    pub times: Option<Times>,
    /// Attributes named by extensions.
    pub extended: Extensions,
}

impl Attrs {
    /// Attributes holding only these permission bits.
    pub fn with_permissions(mode: Mode) -> Self {
        Self {
            permissions: Some(mode),
            ..Self::default()
        }
    }

    /// Attributes holding only this size.
    pub fn with_size(size: u64) -> Self {
        Self {
            size: Some(size),
            ..Self::default()
        }
    }

    /// Modification time in seconds since the Unix epoch.
    pub fn mtime(&self) -> Option<u32> {
        self.times.map(|times| times.modified)
    }

    /// Whether this is a directory. False if the server did not say.
    pub fn is_dir(&self) -> bool {
        self.file_type == Some(FileType::Directory)
    }

    /// Whether this is a regular file. False if the server did not say.
    pub fn is_file(&self) -> bool {
        self.file_type == Some(FileType::Regular)
    }

    /// Whether this is a symbolic link. False if the server did not say.
    pub fn is_symlink(&self) -> bool {
        self.file_type == Some(FileType::Symlink)
    }

    fn encode(&self, out: &mut RequestBody<'_>) -> Result<()> {
        let mut flags = 0;
        for (present, flag) in [
            (self.size.is_some(), ATTR_SIZE),
            (self.owner.is_some(), ATTR_UIDGID),
            (self.permissions.is_some(), ATTR_PERMISSIONS),
            (self.times.is_some(), ATTR_ACMODTIME),
            (!self.extended.0.is_empty(), ATTR_EXTENDED),
        ] {
            if present {
                flags |= flag;
            }
        }
        out.u32(flags)?;
        if let Some(size) = self.size {
            out.u64(size)?;
        }
        if let Some(Owner { uid, gid }) = self.owner {
            out.u32(uid)?;
            out.u32(gid)?;
        }
        if let Some(mode) = self.permissions {
            out.u32(mode.bits())?;
        }
        if let Some(Times { accessed, modified }) = self.times {
            out.u32(accessed)?;
            out.u32(modified)?;
        }
        if !self.extended.0.is_empty() {
            out.length(self.extended.0.len())?;
            for record in self.extended.iter() {
                out.bytes(&record.name)?;
                out.bytes(&record.data)?;
            }
        }
        Ok(())
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let flags = r.u32()?;
        if flags & !ATTR_KNOWN != 0 {
            return Err(protocol(format!("unknown attribute flags {flags:#x}")));
        }
        let mut attrs = Self::default();
        if flags & ATTR_SIZE != 0 {
            attrs.size = Some(r.u64()?);
        }
        if flags & ATTR_UIDGID != 0 {
            attrs.owner = Some(Owner {
                uid: r.u32()?,
                gid: r.u32()?,
            });
        }
        if flags & ATTR_PERMISSIONS != 0 {
            let mode = r.u32()?;
            attrs.permissions = Some(Mode::new(mode));
            attrs.file_type = Some(FileType::from_mode(mode));
        }
        if flags & ATTR_ACMODTIME != 0 {
            attrs.times = Some(Times {
                accessed: r.u32()?,
                modified: r.u32()?,
            });
        }
        if flags & ATTR_EXTENDED != 0 {
            // Each pair takes at least eight bytes, so a false count runs out
            // of message before it costs anything.
            for _ in 0..r.u32()? {
                attrs.extended.read_record(r)?;
            }
        }
        Ok(attrs)
    }
}

/// A request from the client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(missing_docs, reason = "the fields are those of the protocol")]
#[non_exhaustive]
pub enum Request<'a> {
    Open {
        path: &'a RemotePath,
        options: OpenOptions,
        attrs: &'a Attrs,
    },
    Close {
        handle: &'a Handle,
    },
    Read {
        handle: &'a Handle,
        offset: u64,
        len: u32,
    },
    Write {
        handle: &'a Handle,
        offset: u64,
        data: &'a [u8],
    },
    Lstat {
        path: &'a RemotePath,
    },
    Fstat {
        handle: &'a Handle,
    },
    SetStat {
        path: &'a RemotePath,
        attrs: &'a Attrs,
    },
    FsetStat {
        handle: &'a Handle,
        attrs: &'a Attrs,
    },
    OpenDir {
        path: &'a RemotePath,
    },
    ReadDir {
        handle: &'a Handle,
    },
    Remove {
        path: &'a RemotePath,
    },
    Mkdir {
        path: &'a RemotePath,
        attrs: &'a Attrs,
    },
    Rmdir {
        path: &'a RemotePath,
    },
    RealPath {
        path: &'a RemotePath,
    },
    Stat {
        path: &'a RemotePath,
    },
    Rename(PathPair<'a>),
    ReadLink {
        path: &'a RemotePath,
    },
    /// Sent in the order OpenSSH expects, which is the reverse of the draft.
    Symlink {
        target: &'a SymlinkTarget,
        link: &'a RemotePath,
    },
    /// [`Extension::POSIX_RENAME`].
    PosixRename(PathPair<'a>),
    /// [`Extension::FSYNC`].
    Fsync {
        handle: &'a Handle,
    },
    /// [`Extension::STATVFS`].
    StatVfs {
        path: &'a RemotePath,
    },
    /// [`Extension::HARDLINK`].
    HardLink(PathPair<'a>),
    /// [`Extension::LIMITS`].
    Limits,
}

impl Request<'_> {
    /// The operation reported when the server refuses this request.
    pub fn operation(&self) -> Op {
        match self {
            Self::Open { .. } => Op::Open,
            Self::Close { .. } => Op::Close,
            Self::Read { .. } => Op::Read,
            Self::Write { .. } => Op::Write,
            Self::Lstat { .. } => Op::Lstat,
            Self::Fstat { .. } => Op::Fstat,
            Self::SetStat { .. } => Op::SetStat,
            Self::FsetStat { .. } => Op::FsetStat,
            Self::OpenDir { .. } => Op::OpenDir,
            Self::ReadDir { .. } => Op::ReadDir,
            Self::Remove { .. } => Op::Remove,
            Self::Mkdir { .. } => Op::Mkdir,
            Self::Rmdir { .. } => Op::Rmdir,
            Self::RealPath { .. } => Op::RealPath,
            Self::Stat { .. } => Op::Stat,
            Self::Rename(_) => Op::Rename,
            Self::ReadLink { .. } => Op::ReadLink,
            Self::Symlink { .. } => Op::Symlink,
            Self::PosixRename(_) => Op::PosixRename,
            Self::Fsync { .. } => Op::Fsync,
            Self::StatVfs { .. } => Op::StatVfs,
            Self::HardLink(_) => Op::HardLink,
            Self::Limits => Op::Limits,
        }
    }

    /// The extension the server must advertise before this request is queued.
    pub fn extension(&self) -> Option<Extension> {
        match self {
            Self::PosixRename(_) => Some(Extension::POSIX_RENAME),
            Self::HardLink(_) => Some(Extension::HARDLINK),
            Self::Fsync { .. } => Some(Extension::FSYNC),
            Self::StatVfs { .. } => Some(Extension::STATVFS),
            Self::Limits => Some(Extension::LIMITS),
            _ => None,
        }
    }

    /// Append this request, tagged with `id` and with its length prefix.
    ///
    /// On an error `out` is as it was before.
    pub fn encode(&self, id: u32, out: &mut Vec<u8>) -> Result<()> {
        let start = out.len();
        put_u32(out, 0);
        let mut body = RequestBody {
            out,
            remaining: MAX_PACKET,
        };
        if let Err(error) = self.encode_body(id, &mut body) {
            out.truncate(start);
            return Err(error);
        }
        let length = out.len() - start - 4;
        // RequestBody enforces MAX_PACKET, which fits in the length prefix.
        let length = u32::try_from(length).unwrap_or(u32::MAX);
        out[start..start + 4].copy_from_slice(&length.to_be_bytes());
        Ok(())
    }

    fn encode_body(&self, id: u32, out: &mut RequestBody<'_>) -> Result<()> {
        use Request as R;
        if let Some(extension) = self.extension() {
            out.head(kind::EXTENDED, id)?;
            out.bytes(extension.name.as_bytes())?;
        }
        match *self {
            R::Open {
                path,
                options,
                attrs,
            } => {
                out.head(kind::OPEN, id)?;
                out.bytes(path.as_bytes())?;
                out.u32(options.0)?;
                attrs.encode(out)
            }
            R::Read {
                handle,
                offset,
                len,
            } => {
                out.head(kind::READ, id)?;
                out.bytes(handle.as_bytes())?;
                out.u64(offset)?;
                out.u32(len)?;
                Ok(())
            }
            R::Write {
                handle,
                offset,
                data,
            } => {
                out.head(kind::WRITE, id)?;
                out.bytes(handle.as_bytes())?;
                out.u64(offset)?;
                out.bytes(data)
            }
            R::SetStat { path, attrs } => {
                out.head(kind::SETSTAT, id)?;
                out.bytes(path.as_bytes())?;
                attrs.encode(out)
            }
            R::FsetStat { handle, attrs } => {
                out.head(kind::FSETSTAT, id)?;
                out.bytes(handle.as_bytes())?;
                attrs.encode(out)
            }
            R::Mkdir { path, attrs } => {
                out.head(kind::MKDIR, id)?;
                out.bytes(path.as_bytes())?;
                attrs.encode(out)
            }
            R::Close { handle } => {
                out.head(kind::CLOSE, id)?;
                out.bytes(handle.as_bytes())
            }
            R::Lstat { path } => {
                out.head(kind::LSTAT, id)?;
                out.bytes(path.as_bytes())
            }
            R::Fstat { handle } => {
                out.head(kind::FSTAT, id)?;
                out.bytes(handle.as_bytes())
            }
            R::OpenDir { path } => {
                out.head(kind::OPENDIR, id)?;
                out.bytes(path.as_bytes())
            }
            R::ReadDir { handle } => {
                out.head(kind::READDIR, id)?;
                out.bytes(handle.as_bytes())
            }
            R::Remove { path } => {
                out.head(kind::REMOVE, id)?;
                out.bytes(path.as_bytes())
            }
            R::Rmdir { path } => {
                out.head(kind::RMDIR, id)?;
                out.bytes(path.as_bytes())
            }
            R::RealPath { path } => {
                out.head(kind::REALPATH, id)?;
                out.bytes(path.as_bytes())
            }
            R::Stat { path } => {
                out.head(kind::STAT, id)?;
                out.bytes(path.as_bytes())
            }
            R::ReadLink { path } => {
                out.head(kind::READLINK, id)?;
                out.bytes(path.as_bytes())
            }
            R::Rename(PathPair { from, to }) => {
                out.head(kind::RENAME, id)?;
                out.bytes(from.as_bytes())?;
                out.bytes(to.as_bytes())
            }
            R::Symlink { target, link } => {
                out.head(kind::SYMLINK, id)?;
                out.bytes(target.as_bytes())?;
                out.bytes(link.as_bytes())
            }
            R::PosixRename(PathPair { from, to }) => {
                out.bytes(from.as_bytes())?;
                out.bytes(to.as_bytes())
            }
            R::HardLink(PathPair { from, to }) => {
                out.bytes(from.as_bytes())?;
                out.bytes(to.as_bytes())
            }
            R::Fsync { handle } => out.bytes(handle.as_bytes()),
            R::StatVfs { path } => out.bytes(path.as_bytes()),
            R::Limits => Ok(()),
        }
    }
}

/// The message a client opens the connection with.
pub fn init() -> Vec<u8> {
    let mut out = vec![0, 0, 0, 5, kind::INIT];
    put_u32(&mut out, VERSION);
    out
}

/// The outcome the server gives for a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    /// The server's outcome code.
    pub code: StatusCode,
    /// The server's text, as sent.
    pub message: Vec<u8>,
}

/// One entry in a [`Reply::Name`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Name {
    /// The name as the server sent it, unchecked.
    pub filename: Vec<u8>,
    /// The entry's attributes.
    pub attrs: Attrs,
}

/// A reply from the server.
#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(missing_docs, reason = "the variants are those of the protocol")]
#[non_exhaustive]
pub enum Reply {
    Status(Status),
    Handle(Handle),
    Data(Vec<u8>),
    Name(Vec<Name>),
    Attrs(Attrs),
    /// The payload of an extended reply.
    Extended(Vec<u8>),
}

/// A message from the server.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Message {
    /// The answer to [`init`].
    Version {
        /// The version the server chose.
        version: u32,
        /// The extensions it offers, as name and data.
        extensions: Extensions,
    },
    /// The answer to the request with this id.
    Reply {
        /// The id of the request.
        id: u32,
        /// What the server said.
        reply: Reply,
    },
}

impl Message {
    /// Parse one message, given without its length prefix.
    pub fn decode(packet: &[u8]) -> Result<Self> {
        Self::decode_reusing(packet, &mut Vec::new())
    }

    /// [`decode`](Self::decode), with the bytes of a `DATA` reply copied
    /// into a buffer taken from `spare` if it holds one.
    fn decode_reusing(packet: &[u8], spare: &mut Vec<Vec<u8>>) -> Result<Self> {
        let mut r = Reader(packet);
        let kind = r.u8()?;
        if kind == kind::VERSION {
            let version = r.u32()?;
            let mut extensions = Extensions::new();
            while !r.0.is_empty() {
                extensions.read_record(&mut r)?;
            }
            return Ok(Message::Version {
                version,
                extensions,
            });
        }
        if !(kind::STATUS..=kind::ATTRS).contains(&kind) && kind != kind::EXTENDED_REPLY {
            return Err(protocol(format!("unexpected message type {kind}")));
        }
        let id = r.u32()?;
        let reply = match kind {
            kind::STATUS => {
                let code = StatusCode::from_raw(r.u32()?);
                // Old servers leave out the language, or the text as well.
                let mut message = Vec::new();
                if !r.0.is_empty() {
                    message = r.bytes()?.to_vec();
                }
                if !r.0.is_empty() {
                    r.bytes()?;
                }
                Reply::Status(Status { code, message })
            }
            kind::HANDLE => {
                let handle = r.bytes()?;
                if handle.len() > MAX_HANDLE {
                    return Err(protocol("a handle is too long"));
                }
                Reply::Handle(Handle(handle.to_vec()))
            }
            kind::DATA => {
                let bytes = r.bytes()?;
                let mut data = spare.pop().unwrap_or_default();
                data.clear();
                data.extend_from_slice(bytes);
                Reply::Data(data)
            }
            kind::NAME => {
                let count = r.u32()?;
                let mut names = Vec::new();
                for _ in 0..count {
                    let filename = r.bytes()?.to_vec();
                    // The second string is an `ls -l` line, for display only.
                    r.bytes()?;
                    let attrs = Attrs::decode(&mut r)?;
                    names.push(Name { filename, attrs });
                }
                Reply::Name(names)
            }
            kind::ATTRS => Reply::Attrs(Attrs::decode(&mut r)?),
            _ => Reply::Extended(std::mem::take(&mut r.0).to_vec()),
        };
        r.finish()?;
        Ok(Message::Reply { id, reply })
    }
}

/// The server's limits. Zero on the wire means "not stated".
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Limits {
    /// The longest message it accepts.
    pub packet: Option<u64>,
    /// The longest read it answers in full.
    pub read: Option<u64>,
    /// The longest write it accepts.
    pub write: Option<u64>,
    /// How many handles may be open at once.
    pub handles: Option<u64>,
}

impl Limits {
    /// Parse the payload of the reply to [`Request::Limits`].
    pub fn decode(payload: &[u8]) -> Result<Self> {
        let mut r = Reader(payload);
        let mut next = || r.u64().map(|value| (value != 0).then_some(value));
        let limits = Self {
            packet: next()?,
            read: next()?,
            write: next()?,
            handles: next()?,
        };
        r.finish()?;
        Ok(limits)
    }
}

/// The state of a remote file system.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[expect(missing_docs, reason = "the fields are those of statvfs(3)")]
pub struct StatVfs {
    pub block_size: u64,
    /// The unit of the three block counts.
    pub fragment_size: u64,
    pub blocks: u64,
    pub blocks_free: u64,
    /// Free blocks that an unprivileged user may take.
    pub blocks_available: u64,
    pub files: u64,
    pub files_free: u64,
    pub files_available: u64,
    pub filesystem_id: u64,
    pub flags: u64,
    pub max_name_length: u64,
}

impl StatVfs {
    /// Bytes an unprivileged user may still write.
    pub fn available_bytes(&self) -> u64 {
        self.blocks_available.saturating_mul(self.fragment_size)
    }

    /// Parse the payload of the reply to [`Request::StatVfs`].
    pub fn decode(payload: &[u8]) -> Result<Self> {
        let mut r = Reader(payload);
        let vfs = Self {
            block_size: r.u64()?,
            fragment_size: r.u64()?,
            blocks: r.u64()?,
            blocks_free: r.u64()?,
            blocks_available: r.u64()?,
            files: r.u64()?,
            files_free: r.u64()?,
            files_available: r.u64()?,
            filesystem_id: r.u64()?,
            flags: r.u64()?,
            max_name_length: r.u64()?,
        };
        r.finish()?;
        Ok(vfs)
    }
}

/// Cuts the byte stream from a server into messages, however it arrives.
#[derive(Debug, Default)]
pub struct Decoder {
    buffer: Vec<u8>,
    start: usize,
    /// Spent `DATA` buffers, filled again by the next replies.
    spare: Vec<Vec<u8>>,
}

impl Decoder {
    /// Take back the buffer of a [`Reply::Data`] once its bytes are used, to
    /// decode a later reply into instead of allocating one.
    pub fn recycle(&mut self, data: Vec<u8>) {
        if self.spare.len() < SPARE_DATA && data.capacity() <= MAX_PACKET {
            self.spare.push(data);
        }
    }

    /// Add bytes received.
    pub fn feed(&mut self, bytes: &[u8]) {
        if self.start > 0 {
            self.buffer.drain(..self.start);
            self.start = 0;
        }
        self.buffer.extend_from_slice(bytes);
    }

    /// The next complete message, or `None` until more bytes are fed.
    ///
    /// A bad length is reported as soon as the prefix is in.
    pub fn next_message(&mut self) -> Result<Option<Message>> {
        let pending = &self.buffer[self.start..];
        let Some((prefix, rest)) = pending.split_first_chunk::<4>() else {
            return Ok(None);
        };
        let length = u32::from_be_bytes(*prefix) as usize;
        if length == 0 || length > MAX_PACKET {
            // A login script that prints text ends up here: its first four
            // characters are read as a length.
            if prefix
                .iter()
                .all(|b| b.is_ascii_graphic() || b.is_ascii_whitespace())
            {
                let text = &pending[..pending.len().min(120)];
                return Err(protocol(format!(
                    "the server sent text instead of SFTP: {}",
                    sanitize_line(text)
                )));
            }
            return Err(protocol(format!("bad message length {length}")));
        }
        let Some(packet) = rest.get(..length) else {
            return Ok(None);
        };
        let message = Message::decode_reusing(packet, &mut self.spare)?;
        self.start += 4 + length;
        Ok(Some(message))
    }
}

pub(crate) fn protocol(text: impl Into<String>) -> Error {
    Error::Protocol(text.into())
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let (head, tail) = self
            .0
            .split_first_chunk::<N>()
            .ok_or_else(|| protocol("a message ends early"))?;
        self.0 = tail;
        Ok(*head)
    }

    fn u8(&mut self) -> Result<u8> {
        self.array::<1>().map(|[byte]| byte)
    }

    fn u32(&mut self) -> Result<u32> {
        self.array().map(u32::from_be_bytes)
    }

    fn u64(&mut self) -> Result<u64> {
        self.array().map(u64::from_be_bytes)
    }

    fn bytes(&mut self) -> Result<&'a [u8]> {
        let length = self.u32()? as usize;
        let (head, tail) = self
            .0
            .split_at_checked(length)
            .ok_or_else(|| protocol("a message ends early"))?;
        self.0 = tail;
        Ok(head)
    }

    fn finish(&self) -> Result<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(protocol("a message has bytes left over"))
        }
    }
}

fn put_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_be_bytes());
}

struct RequestBody<'a> {
    out: &'a mut Vec<u8>,
    remaining: usize,
}

impl RequestBody<'_> {
    fn reserve_bytes(&mut self, len: usize) -> Result<()> {
        self.remaining = self
            .remaining
            .checked_sub(len)
            .ok_or(Error::LimitExceeded(Limit::RequestTooLong))?;
        Ok(())
    }

    fn head(&mut self, kind: u8, id: u32) -> Result<()> {
        self.reserve_bytes(5)?;
        self.out.push(kind);
        put_u32(self.out, id);
        Ok(())
    }

    fn u32(&mut self, value: u32) -> Result<()> {
        self.reserve_bytes(4)?;
        put_u32(self.out, value);
        Ok(())
    }

    fn u64(&mut self, value: u64) -> Result<()> {
        self.reserve_bytes(8)?;
        self.out.extend_from_slice(&value.to_be_bytes());
        Ok(())
    }

    fn length(&mut self, len: usize) -> Result<()> {
        self.u32(u32::try_from(len).map_err(|_| Error::LimitExceeded(Limit::RequestTooLong))?)
    }

    fn bytes(&mut self, bytes: &[u8]) -> Result<()> {
        self.reserve_bytes(bytes.len())?;
        self.length(bytes.len())?;
        self.out.extend_from_slice(bytes);
        Ok(())
    }
}
