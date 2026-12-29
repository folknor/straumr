use super::Certificates;
use super::{NativeRoots, RootCertStore, RootSetting, RootsError, SkipReason, Skipped};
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

pub(super) struct Sources {
    pub files: Vec<PathBuf>,
    /// Read only the first that can be read.
    pub first_file_only: bool,
    pub dirs: Vec<PathBuf>,
    pub explicit_dirs: bool,
    /// Named by the environment and not by the caller.
    pub env: bool,
}

/// The directories in a value of `SSL_CERT_DIR`. An empty entry, as before a
/// variable that was not set, names none.
fn listed_dirs(value: &OsStr) -> Vec<PathBuf> {
    std::env::split_paths(value)
        .filter(|dir| !dir.as_os_str().is_empty())
        .collect()
}

impl Sources {
    pub fn from_env() -> Self {
        Self::resolve(|name| std::env::var_os(name))
    }

    fn resolve(lookup: impl Fn(&str) -> Option<OsString>) -> Self {
        let var = |name| lookup(name).filter(|v| !v.is_empty());
        let file = var(ENV_FILE).map(PathBuf::from);
        let dirs = var(ENV_DIR).map(|dirs| listed_dirs(&dirs));
        Self {
            env: true,
            ..Self::with_overrides(file.as_deref(), dirs.as_deref())
        }
    }

    pub(super) fn with_overrides(file: Option<&Path>, dirs: Option<&[PathBuf]>) -> Self {
        Self {
            files: file.map_or_else(
                || FILES.iter().map(PathBuf::from).collect(),
                |file| alloc::vec![file.to_path_buf()],
            ),
            first_file_only: file.is_none(),
            dirs: dirs.map_or_else(|| DIRS.iter().map(PathBuf::from).collect(), <[_]>::to_vec),
            explicit_dirs: dirs.is_some(),
            env: false,
        }
    }
}

/// [`load`], where a system without any place to look has nothing to add
/// and nothing missing. That is decided by the sources, not by what was
/// read: places that turn out empty are a broken installation.
#[cfg(any(feature = "native-roots", test))]
pub(super) fn add_if_expected(
    store: &mut RootCertStore,
    sources: &Sources,
) -> Result<(), RootsError> {
    if sources.files.is_empty() && sources.dirs.is_empty() {
        return Ok(());
    }
    load(store, sources).outcome().map(|_| ())
}

pub(super) fn load(store: &mut RootCertStore, sources: &Sources) -> NativeRoots {
    let out = load_sources(store, sources);
    if !out.skipped.is_empty() {
        straumr_diagnostics::report!(straumr_diagnostics::Event::TlsInstalledRootsSkipped {
            count: out.skipped.len()
        });
    }
    out
}

fn load_sources(store: &mut RootCertStore, sources: &Sources) -> NativeRoots {
    let mut out = NativeRoots::default();
    let mut staged = store.clone();
    let skip = |out: &mut NativeRoots, path: &Path, reason: SkipReason| {
        out.skipped.push(Skipped {
            path: path.to_path_buf(),
            index: None,
            reason,
        });
    };
    let fail = |mut out: NativeRoots, setting, path: &Path, reason: SkipReason| {
        let source = match &reason {
            SkipReason::Io(e) => Arc::clone(e),
            other => Arc::new(std::io::Error::new(ErrorKind::InvalidData, other.clone())),
        };
        skip(&mut out, path, reason);
        out.source_error = Some(RootsError::Unreadable { setting, source });
        out.rolled_back = core::mem::take(&mut out.accepted);
        out.loaded = 0;
        out
    };
    let (file_setting, dirs_setting) = if sources.env {
        (RootSetting::EnvFile, RootSetting::EnvDirs)
    } else {
        (RootSetting::File, RootSetting::Dirs)
    };
    for path in &sources.files {
        match read_root_file(path, ROOT_BUNDLE_BYTES) {
            Ok(bytes) => {
                out.sources.push(path.clone());
                add_file(&mut staged, &mut out, path, &bytes);
                if sources.first_file_only {
                    break;
                }
            }
            Err(reason) if !sources.first_file_only => {
                return fail(out, file_setting, path, reason);
            }
            Err(SkipReason::Io(e)) if e.kind() == ErrorKind::NotFound => {}
            Err(reason) => skip(&mut out, path, reason),
        }
    }
    for dir in &sources.dirs {
        // A listing that breaks off is no listing. The number of entries has
        // no cap: whoever can fill a directory of roots can add a root to it,
        // which is worse, and dropping some of many would hide roots.
        let listed: std::io::Result<Vec<PathBuf>> = std::fs::read_dir(dir).and_then(|entries| {
            entries
                .filter_map(|entry| match entry {
                    Ok(entry) => entry
                        .file_name()
                        .to_str()
                        .is_some_and(hashed)
                        .then(|| Ok(entry.path())),
                    Err(error) => Some(Err(error)),
                })
                .collect()
        });
        let mut names = match listed {
            Ok(names) => names,
            Err(e) if sources.explicit_dirs => {
                return fail(out, dirs_setting, dir, SkipReason::Io(Arc::new(e)));
            }
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) => {
                skip(&mut out, dir, SkipReason::Io(Arc::new(e)));
                continue;
            }
        };
        out.sources.push(dir.clone());
        if sources.explicit_dirs && names.is_empty() {
            skip(&mut out, dir, SkipReason::NoHashedFiles);
        }
        names.sort();
        for path in names {
            match read_root_file(&path, HASHED_ROOT_BYTES) {
                Ok(bytes) => add_file(&mut staged, &mut out, &path, &bytes),
                Err(reason) => skip(&mut out, &path, reason),
            }
        }
    }
    *store = staged;
    out
}

/// Bound reads even if a file grows after the metadata check.
fn read_root_file(path: &Path, limit: u64) -> Result<Vec<u8>, SkipReason> {
    read_with(path, limit, open_root)
}

fn open_root(path: &Path) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Hash directories normally use symlinks. Follow them, but never
        // wait for a FIFO writer if the target changes before open.
        options.custom_flags(rustix::fs::OFlags::NONBLOCK.bits().cast_signed());
    }
    options.open(path)
}

fn read_with(
    path: &Path,
    limit: u64,
    open: impl FnOnce(&Path) -> std::io::Result<std::fs::File>,
) -> Result<Vec<u8>, SkipReason> {
    use std::io::Read;
    let io = |e| SkipReason::Io(Arc::new(e));
    if !std::fs::metadata(path).map_err(io)?.is_file() {
        return Err(SkipReason::NotAFile);
    }
    let file = open(path).map_err(io)?;
    let metadata = file.metadata().map_err(io)?;
    if !metadata.is_file() {
        return Err(SkipReason::NotAFile);
    }
    if metadata.len() > limit {
        return Err(SkipReason::TooLarge {
            limit,
            observed: metadata.len(),
        });
    }
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes).map_err(io)?;
    if bytes.len() as u64 > limit {
        return Err(SkipReason::TooLarge {
            limit,
            observed: bytes.len() as u64,
        });
    }
    Ok(bytes)
}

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

/// Whether to take a file for one DER certificate and never look for PEM in it.
///
/// The tag of a SEQUENCE is also the digit 0, with which the text before a PEM block can
/// begin. But no certificate goes without the tags of an INTEGER, an OBJECT IDENTIFIER and
/// a BIT STRING, which are control characters, and text has none but blanks and line
/// ends. So a DER file stays one if it is damaged or refused: PEM that is somewhere within
/// it must not become a root. A text that begins with a 0 and has a stray control
/// character is refused as a whole for that.
fn is_der(bytes: &[u8]) -> bool {
    let binary = |b: &u8| b.is_ascii_control() && !b.is_ascii_whitespace();
    bytes.first() == Some(&0x30) && bytes.iter().any(binary)
}

/// Every PEM certificate in a file, or the file as one DER certificate.
fn add_file(store: &mut RootCertStore, out: &mut NativeRoots, path: &Path, bytes: &[u8]) {
    let mut skip = |index, reason| {
        out.skipped.push(Skipped {
            path: path.to_path_buf(),
            index,
            reason,
        });
    };
    // The store knows by its bytes a root that it has. One that it refuses is
    // reported at every occurrence.
    let mut add = |der: &[u8]| -> Result<(), crate::tls::StoreError> {
        let before = store.len();
        store.admit(der, super::imposed_names)?;
        out.accepted += 1;
        out.loaded += store.len() - before;
        Ok(())
    };
    // OpenSSL takes a DER file in a hashed directory too.
    if is_der(bytes) {
        if let Err(e) = add(bytes) {
            skip(None, SkipReason::Refused(e));
        }
        return;
    }
    // The text between the certificates can be in any encoding. A character that
    // is replaced here inside a block makes that block malformed.
    let decoded = alloc::string::String::from_utf8_lossy(bytes);
    let mut blocks = Certificates::new(&decoded);
    for (index, decoded) in blocks.by_ref() {
        let result = decoded
            .map_err(SkipReason::Pem)
            .and_then(|der| add(&der).map_err(SkipReason::Refused));
        if let Err(reason) = result {
            skip(Some(index), reason);
        }
    }
    if blocks.no_certificate().is_some() {
        // Nothing is replaced in what is text to begin with.
        let reason = match decoded {
            Cow::Borrowed(_) => SkipReason::NoCertificate,
            Cow::Owned(_) => SkipReason::UnknownFormat,
        };
        skip(None, reason);
    }
}

#[cfg(test)]
mod tests;
