//! SFTP paths, handles and file metadata.
use crate::proto::ExtensionRecord;
use std::time::{Duration, SystemTime};
mod path;
pub use path::{PathPair, RemoteName, RemotePath, SymlinkTarget};
/// Access and creation flags for opening a file. Every option starts
/// with read or write access. Creation and append enable writing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub struct OpenOptions {
    access: Access,
    append: bool,
    creation: Disposition,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Access {
    Read,
    Write,
    Both,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Disposition {
    Existing,
    Create,
    Truncate,
    Exclusive,
}

impl OpenOptions {
    pub(crate) const fn flags(self) -> u32 {
        let access = match self.access {
            Access::Read => 1,
            Access::Write => 2,
            Access::Both => 3,
        };
        let creation = match self.creation {
            Disposition::Existing => 0,
            Disposition::Create => 8,
            Disposition::Truncate => 8 | 16,
            Disposition::Exclusive => 8 | 32,
        };
        access | creation | if self.append { 4 } else { 0 }
    }

    pub(crate) const fn writes(self) -> bool {
        !matches!(self.access, Access::Read)
    }
    pub(crate) const fn appends(self) -> bool {
        self.append
    }
    pub(crate) const fn changes(self) -> bool {
        !matches!(self.creation, Disposition::Existing)
    }

    /// Read an existing file.
    pub const fn read() -> Self {
        Self {
            access: Access::Read,
            append: false,
            creation: Disposition::Existing,
        }
    }

    /// Write an existing file without truncation.
    pub const fn write() -> Self {
        Self {
            access: Access::Write,
            ..Self::read()
        }
    }

    /// Read and write an existing file.
    pub const fn read_write() -> Self {
        Self {
            access: Access::Both,
            ..Self::read()
        }
    }

    const fn writable(mut self) -> Self {
        if !self.writes() {
            self.access = Access::Both;
        }
        self
    }

    /// Write at the end regardless of offset.
    pub const fn append(self) -> Self {
        Self {
            append: true,
            ..self.writable()
        }
    }

    /// Create the file if missing.
    pub const fn create(mut self) -> Self {
        if !self.changes() {
            self.creation = Disposition::Create;
        }
        self.writable()
    }

    /// Create the file or empty it if it exists.
    pub const fn truncate(mut self) -> Self {
        if !matches!(self.creation, Disposition::Exclusive) {
            self.creation = Disposition::Truncate;
        }
        self.writable()
    }

    /// Create a new file exclusively. This takes precedence over truncation
    /// regardless of builder order.
    pub const fn create_new(self) -> Self {
        Self {
            creation: Disposition::Exclusive,
            ..self.writable()
        }
    }
}

/// An opaque, bounded server handle obtained from a decoded handle reply.
#[derive(Clone, PartialEq, Eq)]
pub struct Handle(Vec<u8>, Option<(crate::session::SessionId, HandleKind)>);

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum HandleKind {
    File,
    Directory,
}

impl std::fmt::Debug for Handle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Handle")
            .field("bytes", &crate::proto::Hidden(self.0.len()))
            .finish()
    }
}

impl Handle {
    pub(crate) fn raw(bytes: Vec<u8>) -> Self {
        Self(bytes, None)
    }
    pub(crate) fn bind(mut self, session: crate::session::SessionId, kind: HandleKind) -> Self {
        self.1 = Some((session, kind));
        self
    }
    pub(crate) fn check(
        &self,
        session: crate::session::SessionId,
        kind: Option<HandleKind>,
    ) -> crate::Result<()> {
        let Some((owner, actual)) = self.1 else {
            return Err(crate::Error::ForeignHandle);
        };
        if owner != session {
            return Err(crate::Error::ForeignHandle);
        }
        if kind.is_some_and(|expected| expected != actual) {
            return Err(crate::Error::HandleKind);
        }
        Ok(())
    }

    /// The server's exact handle bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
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
    pub(crate) fn from_mode(mode: u32) -> Self {
        match mode & S_IFMT {
            S_IFREG => Self::Regular,
            S_IFDIR => Self::Directory,
            S_IFLNK => Self::Symlink,
            other => Self::Other(other),
        }
    }
}

/// Attributes that may be set when creating or updating a file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AttrPatch {
    /// Size in bytes.
    pub size: Option<u64>,
    /// Numeric owner and group.
    pub owner: Option<Owner>,
    /// Permission and special bits.
    pub permissions: Option<Mode>,
    /// Access and modification time in seconds since the Unix epoch.
    pub times: Option<Times>,
    /// Attributes named by extensions.
    pub extended: Vec<ExtensionRecord>,
}

impl AttrPatch {
    pub(crate) fn extended_bytes(&self) -> usize {
        self.extended
            .iter()
            .map(|record| size_of_val(record) + record.name.len() + record.data.len())
            .sum()
    }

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
}
impl From<Attrs> for AttrPatch {
    fn from(attrs: Attrs) -> Self {
        let Attrs {
            size,
            owner,
            permissions,
            times,
            extended,
            file_type: _,
        } = attrs;
        Self {
            size,
            owner,
            permissions,
            times,
            extended,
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
    /// File type, absent when the server supplied no type bits.
    pub file_type: Option<FileType>,
    /// Access and modification time in seconds since the Unix epoch.
    pub times: Option<Times>,
    /// Attributes named by extensions.
    pub extended: Vec<ExtensionRecord>,
}

impl Attrs {
    pub(crate) fn extended_bytes(&self) -> usize {
        self.extended
            .iter()
            .map(|record| size_of_val(record) + record.name.len() + record.data.len())
            .sum()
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
}
