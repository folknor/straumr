//! Read into a staged store and publish only a completed load.
use super::file::{add_file, read_root_file};
use super::*;
pub(in crate::roots) fn load(store: &mut RootCertStore, sources: &RootPlan) -> NativeRoots {
    let relative = sources
        .files()
        .iter()
        .chain(sources.directories())
        .find(|path| !path.is_absolute());
    let out = if let Some(path) = relative {
        match std::env::current_dir().and_then(|base| sources.clone().relative_to(&base)) {
            Ok(resolved) => load_sources(store, &resolved),
            Err(error) => {
                let mut report = NativeRoots::default();
                report.skipped.push(Skipped {
                    path: path.clone(),
                    index: None,
                    reason: SkipReason::Io(Arc::new(error)),
                });
                report
            }
        }
    } else {
        load_sources(store, sources)
    };
    if !out.skipped.is_empty() {
        straumr_diagnostics::report!(straumr_diagnostics::Event::TlsInstalledRootsSkipped {
            count: out.skipped.len()
        });
    }
    out
}

fn load_sources(store: &mut RootCertStore, sources: &RootPlan) -> NativeRoots {
    let mut out = NativeRoots::default();
    let mut staged = store.clone();
    let skip = |out: &mut NativeRoots, path: &Path, reason: SkipReason| {
        out.skipped.push(Skipped {
            path: path.to_path_buf(),
            index: None,
            reason,
        });
    };
    let fail = |mut out: NativeRoots, setting, ordinal, path: &Path, reason: SkipReason| {
        let source = match &reason {
            SkipReason::Io(e) => Arc::clone(e),
            other => Arc::new(std::io::Error::new(ErrorKind::InvalidData, other.clone())),
        };
        skip(&mut out, path, reason);
        out.source_error = Some((setting, ordinal, source));
        out.rolled_back = core::mem::take(&mut out.accepted);
        out.loaded = 0;
        out
    };
    for path in sources.files() {
        match read_root_file(path, ROOT_BUNDLE_BYTES) {
            Ok(bytes) => {
                out.sources.push(path.clone());
                add_file(&mut staged, &mut out, path, &bytes);
                break;
            }
            Err(reason) => {
                if let Some(setting) = sources.file_setting() {
                    return fail(out, setting, 0, path, reason);
                }
                if !matches!(&reason, SkipReason::Io(e) if e.kind() == ErrorKind::NotFound) {
                    skip(&mut out, path, reason);
                }
            }
        }
    }
    for (ordinal, dir) in sources.directories().iter().enumerate() {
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
            Err(e) => {
                if let Some(setting) = sources.directory_setting() {
                    return fail(out, setting, ordinal, dir, SkipReason::Io(Arc::new(e)));
                }
                if e.kind() == ErrorKind::NotFound {
                    continue;
                }
                skip(&mut out, dir, SkipReason::Io(Arc::new(e)));
                continue;
            }
        };
        out.sources.push(dir.clone());
        if sources.directory_setting().is_some() && names.is_empty() {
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
