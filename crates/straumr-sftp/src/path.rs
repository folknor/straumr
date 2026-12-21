//! Byte paths in the remote namespace, independent of the local platform.

use std::{fmt, sync::Arc};

use crate::{Error, RemoteName, Result, error::sanitize_line};

/// A nonempty remote path without NULs. No text conversion or normalization
/// takes place. Display escapes controls and replaces invalid UTF-8.
#[derive(Clone)]
pub struct RemotePath {
    // Share storage so keeping all missing ancestors costs linear space.
    bytes: Arc<[u8]>,
    end: usize,
}

impl PartialEq for RemotePath {
    fn eq(&self, other: &Self) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}
impl Eq for RemotePath {}

impl RemotePath {
    /// Validate a path before starting an operation.
    pub fn new(bytes: impl AsRef<[u8]>) -> Result<Self> {
        let bytes = bytes.as_ref();
        if bytes.is_empty() {
            return Err(Error::InvalidPath("it is empty"));
        }
        if bytes.contains(&0) {
            return Err(Error::InvalidPath("it holds a NUL byte"));
        }
        Ok(Self::from_valid(bytes.into()))
    }

    fn from_valid(bytes: Arc<[u8]>) -> Self {
        Self {
            end: bytes.len(),
            bytes,
        }
    }

    /// Exact bytes for the remote server.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.end]
    }

    pub(crate) fn is_root(&self) -> bool {
        self.as_bytes().iter().all(|&b| b == b'/')
    }

    /// Remove the last component, ignoring trailing separators. Root has
    /// no parent. Leading separators are preserved and dots stay literal.
    pub fn parent(&self) -> Option<Self> {
        let bytes = self.as_bytes();
        let last = bytes.iter().rposition(|&b| b != b'/')?;
        let separator = bytes[..last].iter().rposition(|&b| b == b'/')?;
        let end = bytes[..separator]
            .iter()
            .rposition(|&b| b != b'/')
            .map_or(separator + 1, |at| at + 1);
        Some(Self {
            bytes: Arc::clone(&self.bytes),
            end,
        })
    }

    /// This path and its successive parents, deepest first.
    pub fn ancestors(&self) -> impl Iterator<Item = Self> {
        std::iter::successors(Some(self.clone()), Self::parent)
    }

    /// The final component, absent for trailing slashes, `.` and `..`.
    pub fn file_name(&self) -> Option<&[u8]> {
        match self.as_bytes().rsplit(|&b| b == b'/').next()? {
            b"" | b"." | b".." => None,
            name => Some(name),
        }
    }

    /// Append one safe remote name.
    pub fn join(&self, name: &RemoteName) -> Self {
        let mut bytes = self.as_bytes().to_vec();
        if !bytes.ends_with(b"/") {
            bytes.push(b'/');
        }
        bytes.extend_from_slice(name.as_bytes());
        Self::from_valid(bytes.into())
    }

    pub(crate) fn temporary(&self, entropy: impl FnOnce(&mut [u8]) -> Result<()>) -> Result<Self> {
        let file = self
            .file_name()
            .ok_or(Error::InvalidPath("it does not name a file"))?;
        let mut random = [0; 16];
        entropy(&mut random)?;
        let tag = format!(".straumr-{:032x}.part", u128::from_be_bytes(random));
        let mut bytes = self.as_bytes()[..self.end - file.len()].to_vec();
        bytes.extend_from_slice(tag.as_bytes());
        Ok(Self::from_valid(bytes.into()))
    }
}

impl fmt::Display for RemotePath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&sanitize_line(self.as_bytes()))
    }
}

impl fmt::Debug for RemotePath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", String::from_utf8_lossy(self.as_bytes()))
    }
}

/// The named operands of a rename or hard link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PathPair<'a> {
    /// Existing path.
    pub from: &'a RemotePath,
    /// Destination path.
    pub to: &'a RemotePath,
}

/// The opaque contents of a symbolic link, possibly relative or dangling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SymlinkTarget(RemotePath);

impl SymlinkTarget {
    pub(crate) fn from_path(path: RemotePath) -> Self {
        Self(path)
    }

    /// Validate without resolving the target.
    pub fn new(bytes: impl AsRef<[u8]>) -> Result<Self> {
        RemotePath::new(bytes).map(Self)
    }

    /// The target exactly as stored.
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
}
