//! The cause of an error, as the system or a foreign reader or writer gave it.

use std::sync::Arc;
use std::{fmt, io};

use straumr_base::Shown;

/// An I/O error that is the cause of another. It is the original one, and can be
/// shared.
///
/// `Debug` shows only the kind of one that was made around some other error, unless
/// that is known to quote nobody. The payload is there for who asks
/// with `get_ref()`.
#[derive(Clone)]
pub struct IoCause(straumr_base::Shared<io::Error>);

impl From<io::Error> for IoCause {
    fn from(error: io::Error) -> Self {
        Self(error.into())
    }
}

impl From<Arc<io::Error>> for IoCause {
    fn from(error: Arc<io::Error>) -> Self {
        Self(straumr_base::Shared::new(error))
    }
}

impl From<io::ErrorKind> for IoCause {
    fn from(kind: io::ErrorKind) -> Self {
        io::Error::from(kind).into()
    }
}

impl std::ops::Deref for IoCause {
    type Target = io::Error;

    fn deref(&self) -> &io::Error {
        &self.0
    }
}

impl fmt::Debug for IoCause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        Shown::new(&*self.0).fmt(f)
    }
}
