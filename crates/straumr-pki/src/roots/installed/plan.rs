//! Where installed roots are looked for. Nothing here opens a file.
use super::InstalledRootsError;
use alloc::vec::Vec;
use std::{
    ffi::{OsStr, OsString},
    io::ErrorKind,
    path::{Path, PathBuf},
};

pub(super) const HAS_KNOWN_LOCATIONS: bool = cfg!(unix);
/// What there is to say where no source exists.
pub(super) const NOT_INSTALLED: &str = if HAS_KNOWN_LOCATIONS {
    "no root certificate bundle or directory installed"
} else {
    "no known root file locations on this platform"
};
pub(super) const ENV_FILE: &str = "SSL_CERT_FILE";
pub(super) const ENV_DIR: &str = "SSL_CERT_DIR";

/// The known locations, which are those of Unix. Windows must not look
/// there: `/etc/ssl` is then a directory of the current drive, and where
/// nobody has made it, any user may and could put a root of their own in it.
const FILES: &[&str] = if HAS_KNOWN_LOCATIONS { UNIX_FILES } else { &[] };
const DIRS: &[&str] = if HAS_KNOWN_LOCATIONS { UNIX_DIRS } else { &[] };

/// Bundle files, the first readable one wins. Most come from Go's
/// `crypto/x509` and `openssl-probe`.
const UNIX_FILES: &[&str] = &[
    // Debian, Ubuntu, Gentoo, Arch (a link), Void
    "/etc/ssl/certs/ca-certificates.crt",
    // Fedora, RHEL 6
    "/etc/pki/tls/certs/ca-bundle.crt",
    // openSUSE
    "/etc/ssl/ca-bundle.pem",
    // OpenELEC
    "/etc/pki/tls/cacert.pem",
    // CentOS, RHEL 7 and later
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    // Arch
    "/etc/ca-certificates/extracted/tls-ca-bundle.pem",
    // Alpine, OpenBSD, macOS
    "/etc/ssl/cert.pem",
    // FreeBSD
    "/usr/local/etc/ssl/cert.pem",
    // DragonFly
    "/usr/local/share/certs/ca-root-nss.crt",
    // NetBSD
    "/etc/openssl/certs/ca-certificates.crt",
];

/// Hashed directories, all of them are read.
const UNIX_DIRS: &[&str] = &[
    "/etc/ssl/certs",
    "/etc/pki/tls/certs",
    "/usr/local/share/certs",
    "/etc/openssl/certs",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Selection<T> {
    Usual(Vec<PathBuf>),
    Environment(T),
    Supplied(T),
    Disabled,
}

/// A snapshot of the installed root locations. Inspect the search order
/// without opening a file. Loading the plan again reads the files again.
#[derive(Clone)]
pub struct RootPlan {
    files: Selection<PathBuf>,
    dirs: Selection<Vec<PathBuf>>,
}

impl core::fmt::Debug for RootPlan {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RootPlan")
            .field("files", &self.files().len())
            .field("directories", &self.directories().len())
            .finish()
    }
}

impl RootPlan {
    /// Bundle candidates in order. The first readable bundle ends the search.
    pub fn files(&self) -> &[PathBuf] {
        match &self.files {
            Selection::Usual(files) => files,
            Selection::Environment(file) | Selection::Supplied(file) => core::slice::from_ref(file),
            Selection::Disabled => &[],
        }
    }

    /// Hashed directories, in search order.
    pub fn directories(&self) -> &[PathBuf] {
        match &self.dirs {
            Selection::Usual(dirs) | Selection::Environment(dirs) | Selection::Supplied(dirs) => {
                dirs
            }
            Selection::Disabled => &[],
        }
    }

    /// The setting requiring a particular bundle, if any.
    pub fn file_setting(&self) -> Option<RootSetting> {
        match self.files {
            Selection::Usual(_) | Selection::Disabled => None,
            Selection::Environment(_) => Some(RootSetting::EnvFile),
            Selection::Supplied(_) => Some(RootSetting::File),
        }
    }

    /// The setting requiring particular directories, if any.
    pub fn directory_setting(&self) -> Option<RootSetting> {
        match self.dirs {
            Selection::Usual(_) | Selection::Disabled => None,
            Selection::Environment(_) => Some(RootSetting::EnvDirs),
            Selection::Supplied(_) => Some(RootSetting::Dirs),
        }
    }

    /// Do not search for a bundle, even on Unix.
    pub fn without_bundle(mut self) -> Self {
        self.files = Selection::Disabled;
        self
    }

    /// Do not search hashed directories.
    pub fn without_directories(mut self) -> Self {
        self.dirs = Selection::Disabled;
        self
    }

    /// Use an explicit absolute base instead of asking for the current directory.
    pub fn relative_to(base: &Path) -> Result<RootBase<'_>, InstalledRootsError> {
        if !base.is_absolute() {
            return Err(InstalledRootsError::resolution(
                ErrorKind::InvalidInput.into(),
            ));
        }
        Ok(RootBase(Some(base)))
    }

    #[cfg(test)]
    pub(super) fn fixture(files: Selection<PathBuf>, dirs: Selection<Vec<PathBuf>>) -> Self {
        let plan = Self { files, dirs };
        assert!(
            plan.files()
                .iter()
                .chain(plan.directories())
                .all(|p| p.is_absolute())
        );
        plan
    }
}

/// The absolute directory supplied to [RootPlan::relative_to].
pub struct RootBase<'a>(Option<&'a Path>);

/// The directories in a value of `SSL_CERT_DIR`. An empty entry, as before a
/// variable that was not set, names none.
pub(super) fn listed_dirs(value: &OsStr) -> Vec<PathBuf> {
    std::env::split_paths(value)
        .filter(|dir| !dir.as_os_str().is_empty())
        .collect()
}

impl RootPlan {
    /// Read the two environment variables once, falling back independently:
    /// `SSL_CERT_FILE` for the bundle, and `SSL_CERT_DIR` for the hashed directories
    /// (separated as in `PATH`: by `:`, on Windows by `;`). An empty entry of the latter
    /// names no directory.
    ///
    /// Unlike OpenSSL, this heeds the two variables in a program with raised
    /// privileges (setuid) as well, where whoever starts it says with them whom
    /// it trusts. Such a program names its sources itself, with
    /// [`with_overrides`](Self::with_overrides).
    /// Relative paths use the current directory at this call. Failure to
    /// determine it fails capture. Absolute paths need no working directory.
    pub fn from_env() -> Result<Self, InstalledRootsError> {
        RootBase(None).from_env()
    }

    /// Choose explicit locations without consulting the environment.
    /// Each omitted override selects the platform defaults independently.
    /// An empty slice of directories disables their loading. Relative paths
    /// use the current directory now, as in [Self::from_env].
    pub fn with_overrides(
        file: Option<&Path>,
        dirs: Option<&[PathBuf]>,
    ) -> Result<Self, InstalledRootsError> {
        RootBase(None).with_overrides(file, dirs)
    }
}

impl RootBase<'_> {
    /// [RootPlan::from_env] with the specified base.
    pub fn from_env(&self) -> Result<RootPlan, InstalledRootsError> {
        self.resolve(|name| std::env::var_os(name))
    }

    pub(super) fn resolve(
        &self,
        lookup: impl Fn(&str) -> Option<OsString>,
    ) -> Result<RootPlan, InstalledRootsError> {
        let var = |name| lookup(name).filter(|v| !v.is_empty());
        let file = var(ENV_FILE).map(PathBuf::from);
        let dirs = var(ENV_DIR).map(|dirs| listed_dirs(&dirs));
        self.capture(file, dirs, true)
    }

    /// [RootPlan::with_overrides] with the specified base.
    pub fn with_overrides(
        &self,
        file: Option<&Path>,
        dirs: Option<&[PathBuf]>,
    ) -> Result<RootPlan, InstalledRootsError> {
        self.capture(file.map(Path::to_path_buf), dirs.map(<[_]>::to_vec), false)
    }

    fn capture(
        &self,
        mut file: Option<PathBuf>,
        mut dirs: Option<Vec<PathBuf>>,
        environment: bool,
    ) -> Result<RootPlan, InstalledRootsError> {
        let mut base = self.0.map(Path::to_path_buf);
        for path in file.iter_mut().chain(dirs.iter_mut().flatten()) {
            if path.is_absolute() {
                continue;
            }
            let directory = match &base {
                Some(dir) => dir,
                None => {
                    base.insert(std::env::current_dir().map_err(InstalledRootsError::resolution)?)
                }
            };
            *path = directory.join(&*path);
            // A drive-relative Windows path can replace the base and stay relative.
            if !path.is_absolute() {
                return Err(InstalledRootsError::resolution(
                    ErrorKind::InvalidInput.into(),
                ));
            }
        }
        Ok(RootPlan {
            files: Selection::choose(file, environment, FILES),
            dirs: Selection::choose(dirs, environment, DIRS),
        })
    }
}

impl<T> Selection<T> {
    fn choose(value: Option<T>, environment: bool, usual: &[&str]) -> Self {
        match value {
            None => Self::Usual(usual.iter().map(PathBuf::from).collect()),
            Some(value) if environment => Self::Environment(value),
            Some(value) => Self::Supplied(value),
        }
    }
}

/// Which setting named a source of roots.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RootSetting {
    /// The environment variable `SSL_CERT_FILE`.
    EnvFile,
    /// The environment variable `SSL_CERT_DIR`.
    EnvDirs,
    /// The file handed to [`RootPlan::with_overrides`].
    File,
    /// The directories handed to it.
    Dirs,
}
