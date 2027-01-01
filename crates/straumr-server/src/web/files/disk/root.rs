use std::{fmt, io};

/// Configuration failures carry no path. Operating system failures retain their cause.
pub enum RootError {
    RelativeRoot,
    RelativeBase,
    RootedChild,
    PrefixedChild,
    NotDirectory(Option<io::Error>),
    Io(io::Error),
}
impl RootError {
    pub fn kind(&self) -> io::ErrorKind {
        match self {
            Self::Io(e) => e.kind(),
            Self::NotDirectory(_) => io::ErrorKind::NotADirectory,
            _ => io::ErrorKind::InvalidInput,
        }
    }
}
impl From<io::Error> for RootError {
    fn from(e: io::Error) -> Self {
        if e.kind() == io::ErrorKind::NotADirectory {
            Self::NotDirectory(Some(e))
        } else {
            Self::Io(e)
        }
    }
}
impl From<RootError> for io::Error {
    fn from(e: RootError) -> Self {
        match e {
            RootError::Io(source) | RootError::NotDirectory(Some(source)) => source,
            other => Self::new(other.kind(), other),
        }
    }
}
impl fmt::Display for RootError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::RelativeRoot => "document root must be absolute",
            Self::RelativeBase => "document base must be absolute",
            Self::RootedChild => "document child must be relative",
            Self::PrefixedChild => "document child has a path prefix",
            Self::NotDirectory(_) => "document root is not a directory",
            Self::Io(_) => "could not open the document root",
        })
    }
}
impl fmt::Debug for RootError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}
impl std::error::Error for RootError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) | Self::NotDirectory(Some(e)) => Some(e),
            _ => None,
        }
    }
}
impl straumr_base::QuotesNobody for RootError {}
#[test]
fn configuration_errors_are_distinct() {
    use super::{Directory, Path};
    let base = std::env::current_dir().unwrap();
    let child = Path::new("child");
    assert!(matches!(
        Directory::open(child),
        Err(RootError::RelativeRoot)
    ));
    assert!(matches!(
        Directory::open_at(child, child),
        Err(RootError::RelativeBase)
    ));
    assert!(matches!(
        Directory::open_at(&base, &base),
        Err(RootError::RootedChild)
    ));
    #[cfg(windows)]
    assert!(matches!(
        Directory::open_at(&base, Path::new("C:child")),
        Err(RootError::PrefixedChild)
    ));
}
