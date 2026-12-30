//! Byte paths in the remote namespace, independent of the local platform.

use std::{fmt, sync::Arc};

use crate::text::{Line, WholeLine};
use crate::{Error, ForeignText, Result};

/// A nonempty remote path without NULs. No text conversion or normalization
/// takes place. Display escapes controls and replaces invalid UTF-8.
#[derive(Clone)]
pub struct RemotePath {
    // Share storage so keeping all missing ancestors costs linear space.
    bytes: Arc<[u8]>,
    end: usize,
    origin: Origin,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Origin {
    Local,
    Peer,
}

impl PartialEq for RemotePath {
    fn eq(&self, other: &Self) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}
impl Eq for RemotePath {}

impl RemotePath {
    // A short prefix can keep the whole original path alive.
    pub(crate) fn storage(&self) -> usize {
        self.bytes.len()
    }

    /// Validate a path before starting an operation.
    pub fn new(bytes: impl AsRef<[u8]>) -> Result<Self> {
        let bytes = bytes.as_ref();
        if bytes.is_empty() {
            return Err(Error::InvalidPath(crate::PathFault::Empty));
        }
        if bytes.contains(&0) {
            return Err(Error::InvalidPath(crate::PathFault::Nul));
        }
        Ok(Self::from_valid(bytes.into(), Origin::Local))
    }

    pub(crate) fn from_server(bytes: impl AsRef<[u8]>) -> Result<Self> {
        let mut path = Self::new(bytes)?;
        path.origin = Origin::Peer;
        Ok(path)
    }

    fn from_valid(bytes: Arc<[u8]>, origin: Origin) -> Self {
        Self {
            origin,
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
            origin: self.origin,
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
        Self::from_valid(bytes.into(), self.origin)
    }

    pub(crate) fn temporary(&self, entropy: impl FnOnce(&mut [u8]) -> Result<()>) -> Result<Self> {
        let file = self
            .file_name()
            .ok_or(Error::InvalidPath(crate::PathFault::MissingFileName))?;
        let mut random = [0; 16];
        entropy(&mut random)?;
        let width = random.len() * 2;
        let tag = format!(".straumr-{:0width$x}.part", u128::from_be_bytes(random));
        // Entropy that a caller supplies can hit the name itself, and that file
        // is not to be touched before it is replaced.
        if tag.as_bytes() == file {
            return Err(Error::TemporaryNameCollision);
        }
        let mut bytes = self.as_bytes()[..self.end - file.len()].to_vec();
        bytes.extend_from_slice(tag.as_bytes());
        Ok(Self::from_valid(bytes.into(), self.origin))
    }
}

impl fmt::Display for RemotePath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.origin == Origin::Peer {
            Line(self.as_bytes()).fmt(f)
        } else {
            WholeLine(self.as_bytes()).fmt(f)
        }
    }
}

impl fmt::Debug for RemotePath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&Line(self.as_bytes()), f)
    }
}

#[test]
fn returned_path_keeps_bytes_and_bounds_display() {
    let mut bytes = "dir/\u{202e}".as_bytes().to_vec();
    bytes.extend(vec![b'x'; 16384]);
    bytes.extend([255, b'/', b'a']);
    let path = RemotePath::from_server(&bytes).unwrap();
    assert_eq!(path.as_bytes(), bytes);
    assert_eq!(path, RemotePath::new(&bytes).unwrap());
    for text in [
        path.to_string(),
        format!("{path:#?}"),
        path.parent().unwrap().to_string(),
    ] {
        assert!(text.contains("bytes omitted") && !text.contains('\u{202e}'));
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

impl fmt::Display for SymlinkTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

/// A single remote path component: never empty, never `.` or `..`, and
/// without a slash or a NUL byte.
///
/// That makes it safe to append to a remote directory. It may still hold any
/// other byte, so use [`RemoteName::as_local`] before making a local file.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RemoteName(Vec<u8>);

impl RemoteName {
    /// Build a name for [`RemotePath::join`]. Returns [`Error::InvalidPath`]
    /// for an empty name, `.`, `..`, or a name containing slash or NUL.
    /// Backslash and colon are ordinary remote bytes. Use [`Self::as_local`]
    /// before using the name locally.
    pub fn new(name: impl AsRef<[u8]>) -> Result<Self> {
        let name = name.as_ref();
        Self::validate(name).map_err(Error::InvalidPath)?;
        Ok(Self(name.to_vec()))
    }

    pub(crate) fn from_server(path: &RemotePath, name: Vec<u8>) -> Result<Self> {
        if let Err(reason) = Self::validate(&name) {
            return Err(Error::UnsafeName(
                path.clone(),
                ForeignText::new(name),
                reason,
            ));
        }
        Ok(Self(name))
    }

    fn validate(name: &[u8]) -> std::result::Result<(), crate::PathFault> {
        use crate::PathFault;
        if name.is_empty() {
            return Err(PathFault::Empty);
        }
        if name.contains(&0) {
            return Err(PathFault::Nul);
        }
        if matches!(name, b"." | b"..") || name.contains(&b'/') {
            return Err(PathFault::InvalidComponent);
        }
        Ok(())
    }

    /// The bytes of the name.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The name as text, if it is UTF-8.
    pub fn to_str(&self) -> Option<&str> {
        std::str::from_utf8(&self.0).ok()
    }

    /// The name, if it can be one local file name on Unix and on Windows: text
    /// without separators, drive or stream syntax, control characters or
    /// device names. A local file of that name may still exist, and may be a
    /// link that leads elsewhere.
    pub fn as_local(&self) -> Option<&str> {
        let name = self.to_str()?;
        let forbidden = |c: char| c.is_control() || r#"<>:"/\|?*"#.contains(c);
        if name.contains(forbidden) || name.ends_with(['.', ' ']) {
            return None;
        }
        let stem = name.split('.').next().unwrap_or(name).trim_end();
        let stem = stem.to_uppercase();
        let numbered = ["COM", "LPT"].iter().any(|device| {
            stem.strip_prefix(device).is_some_and(|rest| {
                matches!(
                    rest,
                    "0" | "1"
                        | "2"
                        | "3"
                        | "4"
                        | "5"
                        | "6"
                        | "7"
                        | "8"
                        | "9"
                        | "\u{b9}"
                        | "\u{b2}"
                        | "\u{b3}"
                )
            })
        });
        let device = matches!(
            stem.as_str(),
            "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
        );
        (!numbered && !device).then_some(name)
    }
}

impl AsRef<[u8]> for RemoteName {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Display for RemoteName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        Line(&self.0).fmt(f)
    }
}

impl fmt::Debug for RemoteName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&Line(&self.0), f)
    }
}

#[test]
fn different_wire_names_can_alias_in_a_case_folding_directory() {
    let target = RemotePath::new(format!("/.STRAUMR-{}.PART", "0".repeat(32))).unwrap();
    let temporary = target
        .temporary(|bytes| {
            bytes.fill(0);
            Ok(())
        })
        .unwrap();
    assert_ne!(target, temporary);
    assert!(target.as_bytes().eq_ignore_ascii_case(temporary.as_bytes()));
}
