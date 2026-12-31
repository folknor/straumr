//! What a local path means, for the files of transfers and of the SSH settings alike.
//!
//! [`bind`] is the only place that makes a [`LocalPath`], and every use of a local file asks
//! for one, so there is no second reading of a name.

use std::path::{Path, PathBuf};

use crate::{Error, LocalPathFault};

type Bound<T> = std::result::Result<T, LocalPathFault>;

/// A checked absolute path of a local file, which stays the same after a change of the working
/// directory. Use the same value for retries, for both drivers and for
/// `tokio::local_file_at_rest`.
///
/// The file has exactly the last name that was given. A path that says a directory, as `file/`,
/// `file/.` and `..` do, is refused, and so is a name that the system would change. On Windows
/// that is one with a dot or a space at its end, or of a device. Drive-relative paths such as
/// `D:file` are refused there too, and so are namespaces other than those of drives and shares,
/// `\\?\Volume{..}\` among them. Everything before the last name is read as the system reads it.
///
/// Making one looks at no file, and checks neither confinement nor ownership. Use a trusted
/// directory. Named transfers follow links and may truncate existing regular files.
///
/// The steps of transfers to one path are kept in order. Links, other spellings and
/// other letters where case makes no difference can be apart from each other in this. A blocking
/// call waits for a previous step without a session timer.
#[derive(Clone, PartialEq, Eq)]
pub struct LocalPath(PathBuf);

impl AsRef<Path> for LocalPath {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

impl LocalPath {
    /// Resolve a name relative to an absolute base without consulting the current directory.
    /// An absolute name overrides the base.
    pub fn under(base: impl AsRef<Path>, name: impl AsRef<Path>) -> crate::Result<Self> {
        Anchor::new(base.as_ref())
            .and_then(|base| bind(name.as_ref(), || Ok(&base)))
            .map_err(Error::InvalidLocalPath)
    }

    /// Resolve the name now. Only a relative one asks for the current directory.
    pub fn resolve(name: impl AsRef<Path>) -> crate::Result<Self> {
        let mut here = None;
        let slot = &mut here;
        bind(name.as_ref(), move || Ok(slot.insert(Anchor::current()?)))
            .map_err(Error::InvalidLocalPath)
    }
}

/// An absolute directory that relative names count from. Whether it exists is not asked.
pub(crate) struct Anchor(PathBuf);

impl Anchor {
    pub(crate) fn new(path: &Path) -> Bound<Self> {
        if !path.is_absolute() {
            return Err(LocalPathFault::RelativeBase);
        }
        no_nul(path)?;
        Ok(Self(path.to_owned()))
    }

    // A reusable SSH template can have been prepared in an entirely different directory than
    // the one in which a transfer names its file, so each asks for itself.
    #[expect(
        clippy::disallowed_methods,
        reason = "the one read of the working directory, for a relative name without a base"
    )]
    pub(crate) fn current() -> Bound<Self> {
        let path =
            std::env::current_dir().map_err(|error| LocalPathFault::Unresolved(error.into()))?;
        Self::new(&path)
    }
}

fn no_nul(path: &Path) -> Bound<()> {
    if path.as_os_str().as_encoded_bytes().contains(&0) {
        return Err(LocalPathFault::Nul);
    }
    Ok(())
}

/// The path of the file `name`, which counts from `anchor` if it is relative. Only then is the
/// anchor asked for: the working directory can be gone while absolute paths are of use.
#[expect(
    clippy::disallowed_methods,
    reason = "the one call of `absolute`, with a path that is absolute already"
)]
pub(crate) fn bind<'a>(
    name: &Path,
    anchor: impl FnOnce() -> Bound<&'a Anchor>,
) -> Bound<LocalPath> {
    if name.as_os_str().is_empty() {
        return Err(LocalPathFault::Empty);
    }
    no_nul(name)?;
    #[cfg(windows)]
    windows::check_name(name)?;
    // Taken from the text. `Path::file_name` reads `file` in `file/.` and in `file/`.
    let last = name
        .as_os_str()
        .as_encoded_bytes()
        .rsplit(|&byte| std::path::is_separator(char::from(byte)))
        .next()
        .unwrap_or_default();
    if matches!(last, b"" | b"." | b"..") {
        return Err(LocalPathFault::NamesDirectory);
    }
    let joined = if name.is_absolute() {
        name.to_owned()
    } else {
        anchor()?.0.join(name)
    };
    let path = std::path::absolute(joined).map_err(|e| LocalPathFault::Unresolved(e.into()))?;
    #[cfg(windows)]
    windows::check_namespace(&path)?;
    let file = path.file_name().ok_or(LocalPathFault::NamesDirectory)?;
    // Windows drops dots and spaces at the end, which would make it the path of another file.
    if file.as_encoded_bytes() != last {
        return Err(LocalPathFault::Reinterpreted);
    }
    Ok(LocalPath(path))
}

#[cfg(windows)]
mod windows {
    use std::path::{Component, Path, Prefix, is_separator};

    use super::{Bound, LocalPathFault};

    /// Before the name is joined to a directory, which would hide both of these.
    pub(super) fn check_name(name: &Path) -> Bound<()> {
        if let Some(Component::Prefix(_)) = name.components().next() {
            return if name.has_root() {
                Ok(())
            } else {
                Err(LocalPathFault::DriveRelative)
            };
        }
        // A server without a share. Joined, it would be a file on the drive of the directory.
        let mut start = name.as_os_str().as_encoded_bytes().iter();
        let mut separator = || start.next().is_some_and(|&b| is_separator(char::from(b)));
        if separator() && separator() {
            return Err(LocalPathFault::Reinterpreted);
        }
        Ok(())
    }

    /// Whatever the system made of the name, only drives and shares have files.
    pub(super) fn check_namespace(path: &Path) -> Bound<()> {
        let Some(Component::Prefix(prefix)) = path.components().next() else {
            return Err(LocalPathFault::Reinterpreted);
        };
        let supported = match prefix.kind() {
            Prefix::Disk(_) | Prefix::VerbatimDisk(_) => true,
            Prefix::UNC(server, share) => {
                !server.is_empty() && !share.is_empty() && server != "?" && server != "."
            }
            Prefix::VerbatimUNC(server, share) => !server.is_empty() && !share.is_empty(),
            Prefix::Verbatim(_) | Prefix::DeviceNS(_) => false,
        };
        if !supported {
            return Err(LocalPathFault::Reinterpreted);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fault(result: crate::Result<LocalPath>) -> LocalPathFault {
        match result {
            Err(Error::InvalidLocalPath(fault)) => fault,
            Err(error) => panic!("{error}"),
            Ok(path) => panic!("{}", path.as_ref().display()),
        }
    }

    #[test]
    fn a_name_has_one_meaning_under_every_base() {
        let dir = straumr_test_support::Scratch::new("sftp-names");
        let (a, b) = (dir.path().join("a"), dir.path().join("b"));
        let name = Path::new("deep/file");
        let first = LocalPath::under(&a, name).unwrap();
        let second = LocalPath::under(&b, name).unwrap();
        assert_eq!(first.as_ref(), a.join(name));
        assert_eq!(second.as_ref(), b.join(name));
        // An absolute name stays what it is, whoever resolves it.
        let own = first.as_ref().as_os_str();
        for again in [LocalPath::under(&b, &first), LocalPath::resolve(&first)] {
            assert_eq!(again.unwrap().as_ref().as_os_str(), own);
        }
        let here = LocalPath::resolve("file").unwrap();
        assert!(here.as_ref().is_absolute());
        assert_eq!(here.as_ref().file_name().unwrap(), "file");
    }

    #[test]
    fn what_cannot_name_a_file_is_refused() {
        let dir = straumr_test_support::Scratch::new("sftp-names");
        let base = dir.path();
        // Refused even where the file is there: `file/.` must not be opened as `file`.
        std::fs::write(base.join("file"), b"x").unwrap();
        for name in ["file/", "file/.", "file/..", ".", "..", "./", "/", "a/b/"] {
            for result in [LocalPath::under(base, name), LocalPath::resolve(name)] {
                assert!(
                    matches!(fault(result), LocalPathFault::NamesDirectory),
                    "{name}"
                );
            }
        }
        for result in [LocalPath::under(base, ""), LocalPath::resolve("")] {
            assert!(matches!(fault(result), LocalPathFault::Empty));
        }
        for result in [LocalPath::under(base, "a\0b"), LocalPath::resolve("a\0b")] {
            assert!(matches!(fault(result), LocalPathFault::Nul));
        }
        let bad = base.join("a\0b");
        assert!(matches!(
            fault(LocalPath::under(bad, "x")),
            LocalPathFault::Nul
        ));
        // Also for a name that has no need of the base.
        assert!(matches!(
            fault(LocalPath::under("relative", base.join("file"))),
            LocalPathFault::RelativeBase
        ));
    }

    #[test]
    fn only_a_relative_name_asks_for_the_directory() {
        let gone = || {
            Err(LocalPathFault::Unresolved(
                std::io::ErrorKind::NotFound.into(),
            ))
        };
        let own = std::env::current_exe().unwrap();
        assert!(bind(&own, gone).is_ok());
        assert!(matches!(
            bind(Path::new(""), gone),
            Err(LocalPathFault::Empty)
        ));
        assert!(matches!(
            bind(Path::new("file"), gone),
            Err(LocalPathFault::Unresolved(_))
        ));
    }

    // Compared as text: two paths can be equal with different spellings.
    #[cfg(unix)]
    #[test]
    fn the_spelling_keeps_what_the_system_can_tell_apart() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        for (name, bound) in [
            ("link/../key", "/work/link/../key"),
            ("a//b/./key", "/work/a/b/key"),
            ("//x/y", "//x/y"),
            ("///x/y", "/x/y"),
            ("key. ", "/work/key. "),
            ("...", "/work/..."),
            ("NUL", "/work/NUL"),
            ("D:key", "/work/D:key"),
            (r"a\", r"/work/a\"),
        ] {
            let path = LocalPath::under("/work", name).unwrap();
            assert_eq!(path.as_ref().as_os_str(), bound);
        }
        let raw = OsStr::from_bytes(b"\xff");
        let path = LocalPath::under("/work", raw).unwrap();
        assert_eq!(path.as_ref().as_os_str().as_bytes(), b"/work/\xff");
    }

    #[cfg(windows)]
    #[test]
    fn a_windows_name_never_becomes_another_file() {
        for (name, bound) in [
            (r"\key", r"C:\key"),
            ("a/key", r"C:\work\a\key"),
            (r"\\server\share\key", r"\\server\share\key"),
            (r"\\?\C:\work\key", r"\\?\C:\work\key"),
            (r"\\?\UNC\server\share\key", r"\\?\UNC\server\share\key"),
            ("key:stream", r"C:\work\key:stream"),
        ] {
            let path = LocalPath::under(r"C:\work", name).unwrap();
            assert_eq!(path.as_ref().as_os_str(), bound);
        }
        for name in [
            r"\\server",
            "//server",
            r"\/server",
            r"\\.\pipe\x",
            r"\\?\GLOBALROOT\Device\x",
            "//?/GLOBALROOT/Device/x",
            "key.",
            "key ",
            "...",
        ] {
            let result = LocalPath::under(r"C:\work", name);
            assert!(
                matches!(fault(result), LocalPathFault::Reinterpreted),
                "{name}"
            );
        }
        for name in ["D:key", "D:", "D:."] {
            for result in [LocalPath::under(r"C:\work", name), LocalPath::resolve(name)] {
                assert!(
                    matches!(fault(result), LocalPathFault::DriveRelative),
                    "{name}"
                );
            }
        }
        // Nothing is dropped from a name in a verbatim directory, so it is that file.
        let path = LocalPath::under(r"\\?\C:\work", "key.").unwrap();
        assert_eq!(path.as_ref().as_os_str(), r"\\?\C:\work\key.");
    }
}
