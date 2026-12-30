use super::Certificates;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RootLimit {
    Entries,
    Bytes,
    Certificates,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RootRequirement {
    /// One usable certificate anywhere in the selection suffices.
    Aggregate,
    /// Also require one from each explicitly named file and directory.
    EachNamed,
}

#[derive(Clone, Copy)]
struct Budget {
    entries: usize,
    bytes: u64,
    certificates: usize,
}

impl Default for Budget {
    fn default() -> Self {
        use crate::x509::limits::*;
        Self {
            entries: ROOT_LOAD_ENTRIES,
            bytes: ROOT_LOAD_BYTES,
            certificates: ROOT_LOAD_CERTIFICATES,
        }
    }
}

impl NativeRoots {
    #[cfg(all(test, feature = "system-trust", not(any(windows, target_os = "macos"))))]
    pub(crate) fn record_unreadable_files(&mut self, path: &Path, count: usize) {
        for _ in 0..count {
            self.skip(path, None, SkipReason::NotAFile);
        }
    }
    fn skip(&mut self, path: &Path, index: Option<crate::PemIndex>, reason: SkipReason) {
        match reason {
            SkipReason::Io(_)
            | SkipReason::NotAFile
            | SkipReason::NoHashedFiles
            | SkipReason::TooLarge { .. } => self.summary.unreadable += 1,
            SkipReason::Refused(_) => self.summary.refused += 1,
            _ => self.summary.malformed += 1,
        }
        if self.skipped.len() < crate::x509::limits::ROOT_LOAD_DETAILS {
            self.skipped.push(Skipped {
                path: path.to_path_buf(),
                index,
                reason,
            });
        }
    }
}

use super::{LoadStop, NativeRoots, RootCertStore, RootSetting, RootsError, SkipReason, Skipped};
use crate::x509::limits::{HASHED_ROOT_BYTES, ROOT_BUNDLE_BYTES};
use alloc::{borrow::Cow, sync::Arc, vec::Vec};
use std::{
    ffi::{OsStr, OsString},
    io::ErrorKind,
    path::{Path, PathBuf},
};

pub(super) const HAS_KNOWN_LOCATIONS: bool = cfg!(unix);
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
enum Selection<T> {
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

    /// Freeze relative locations against a single absolute directory.
    pub fn relative_to(mut self, base: &Path) -> std::io::Result<Self> {
        if !base.is_absolute() {
            return Err(ErrorKind::InvalidInput.into());
        }
        let resolve = |path: &mut PathBuf| -> std::io::Result<()> {
            if !path.is_absolute() {
                *path = base.join(&*path);
                if !path.is_absolute() {
                    return Err(ErrorKind::InvalidInput.into());
                }
            }
            Ok(())
        };
        if let Selection::Environment(path) | Selection::Supplied(path) = &mut self.files {
            resolve(path)?;
        }
        if let Selection::Environment(dirs) | Selection::Supplied(dirs) = &mut self.dirs {
            for dir in dirs {
                resolve(dir)?;
            }
        }
        Ok(self)
    }

    /// Load this selection into a store. Resolve relative paths with
    /// [Self::relative_to] first to keep them fixed across reloads.
    pub fn load_with(
        &self,
        store: &mut RootCertStore,
        requirement: RootRequirement,
    ) -> NativeRoots {
        transaction::run(store, self, requirement, Budget::default())
    }

    /// Require a usable certificate anywhere in the selection.
    pub fn load(&self, store: &mut RootCertStore) -> NativeRoots {
        load(store, self)
    }
}

/// The directories in a value of `SSL_CERT_DIR`. An empty entry, as before a
/// variable that was not set, names none.
fn listed_dirs(value: &OsStr) -> Vec<PathBuf> {
    std::env::split_paths(value)
        .filter(|dir| !dir.as_os_str().is_empty())
        .collect()
}

impl RootPlan {
    /// Read the two environment variables once, falling back independently.
    pub fn from_env() -> Self {
        Self::resolve(|name| std::env::var_os(name))
    }

    fn resolve(lookup: impl Fn(&str) -> Option<OsString>) -> Self {
        let var = |name| lookup(name).filter(|v| !v.is_empty());
        let file = var(ENV_FILE).map(PathBuf::from);
        let dirs = var(ENV_DIR).map(|dirs| listed_dirs(&dirs));
        Self {
            files: file.map_or_else(
                || Selection::Usual(FILES.iter().map(PathBuf::from).collect()),
                Selection::Environment,
            ),
            dirs: dirs.map_or_else(
                || Selection::Usual(DIRS.iter().map(PathBuf::from).collect()),
                Selection::Environment,
            ),
        }
    }

    /// Choose explicit locations without consulting the environment.
    /// Each omitted override selects the platform defaults independently.
    pub fn with_overrides(file: Option<&Path>, dirs: Option<&[PathBuf]>) -> Self {
        Self {
            files: file.map_or_else(
                || Selection::Usual(FILES.iter().map(PathBuf::from).collect()),
                |file| Selection::Supplied(file.to_path_buf()),
            ),
            dirs: dirs.map_or_else(
                || Selection::Usual(DIRS.iter().map(PathBuf::from).collect()),
                |dirs| Selection::Supplied(dirs.to_vec()),
            ),
        }
    }
}

/// [`load`], where a system without any place to look has nothing to add
/// and nothing missing. That is decided by the sources, not by what was
/// read: places that turn out empty are a broken installation.
#[cfg(any(feature = "native-roots", test))]
pub(super) fn add_if_expected(
    store: &mut RootCertStore,
    sources: &RootPlan,
) -> Result<(), RootsError> {
    if sources.files().is_empty() && sources.directories().is_empty() {
        return Ok(());
    }
    load(store, sources).outcome().map(|_| ())
}

mod file;
mod transaction;
#[cfg(test)]
use file::{add_file, read_root_file};
#[cfg(all(test, unix))]
use file::{open_root, read_with};
pub(super) use transaction::load;

/// `c_rehash` names: eight hex digits, a dot, a decimal counter. An `r`
/// after the dot names a CRL, which is no root.
fn hashed(name: &str) -> bool {
    let Some((hash, n)) = name.split_once('.') else {
        return false;
    };
    hash.len() == 8
        && hash.bytes().all(|b| b.is_ascii_hexdigit())
        && !n.is_empty()
        && n.bytes().all(|b| b.is_ascii_digit())
}

#[cfg(test)]
mod tests;
