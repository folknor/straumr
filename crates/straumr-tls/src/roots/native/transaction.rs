//! Read into a staged store and publish only a completed load.
use super::*;

pub(in crate::roots) fn load(store: &mut RootCertStore, sources: &RootPlan) -> NativeRoots {
    sources.load_with(store, RootRequirement::Aggregate)
}

pub(super) fn run(
    store: &mut RootCertStore,
    sources: &RootPlan,
    requirement: RootRequirement,
    mut left: Budget,
) -> NativeRoots {
    let mut out = NativeRoots::default();
    let mut staged = store.clone();
    let result = (|| {
        let count = sources
            .files()
            .len()
            .saturating_add(sources.directories().len());
        left.entries = left
            .entries
            .checked_sub(count)
            .ok_or(LoadStop::Limit(RootLimit::Entries))?;
        let resolved;
        let sources = if sources
            .files()
            .iter()
            .chain(sources.directories())
            .any(|path| !path.is_absolute())
        {
            resolved = std::env::current_dir()
                .and_then(|base| sources.clone().relative_to(&base))
                .map_err(|e| LoadStop::Resolve(Arc::new(e)))?;
            &resolved
        } else {
            sources
        };
        load_sources(&mut staged, &mut out, sources, requirement, &mut left)
    })();
    out.summary.directories = out.accepted - out.summary.bundle;
    match result {
        Ok(()) => *store = staged,
        Err(reason) => {
            out.stopped = Some(reason);
        }
    }
    if out.skipped_count() != 0 || out.stopped.is_some() {
        straumr_diagnostics::report!(straumr_diagnostics::Event::TlsInstalledRootsSkipped {
            count: out.skipped_count(),
            load: out.summary()
        });
    }
    out
}

fn failed(
    out: &mut NativeRoots,
    setting: RootSetting,
    ordinal: crate::RootSourceIndex,
    path: &Path,
    reason: SkipReason,
) -> LoadStop {
    let source = match &reason {
        SkipReason::Io(e) => Arc::clone(e),
        other => Arc::new(std::io::Error::new(ErrorKind::InvalidData, other.clone())),
    };
    out.skip(path, None, reason);
    LoadStop::Unreadable {
        setting,
        ordinal,
        source,
    }
}

fn load_sources(
    store: &mut RootCertStore,
    out: &mut NativeRoots,
    sources: &RootPlan,
    requirement: RootRequirement,
    left: &mut Budget,
) -> Result<(), LoadStop> {
    let strict = requirement == RootRequirement::EachNamed;
    for path in sources.files() {
        match file::read(path, ROOT_BUNDLE_BYTES, left, file::open_root) {
            Ok(bytes) => {
                out.sources.push(path.clone());
                let decoded = file::decode(store, out, path, &bytes, left);
                out.summary.bundle = out.accepted;
                decoded?;
                if strict
                    && let Some(setting) = sources.file_setting()
                    && out.accepted == 0
                {
                    return Err(LoadStop::Required {
                        setting,
                        ordinal: crate::RootSourceIndex(0),
                    });
                }
                break;
            }
            Err(file::ReadFailure::Limit(limit)) => return Err(LoadStop::Limit(limit)),
            Err(file::ReadFailure::Entry(reason)) => {
                if let Some(setting) = sources.file_setting() {
                    return Err(failed(
                        out,
                        setting,
                        crate::RootSourceIndex(0),
                        path,
                        reason,
                    ));
                }
                if !matches!(&reason,SkipReason::Io(e) if e.kind()==ErrorKind::NotFound) {
                    out.skip(path, None, reason);
                }
            }
        }
    }
    for (ordinal, dir) in sources.directories().iter().enumerate() {
        let ordinal = crate::RootSourceIndex(ordinal);
        let before = out.accepted;
        let mut names = Vec::new();
        let listed = std::fs::read_dir(dir).and_then(|entries| {
            for entry in entries {
                let Some(remaining) = left.entries.checked_sub(1) else {
                    return Ok(false);
                };
                left.entries = remaining;
                let entry = entry?;
                if entry.file_name().to_str().is_some_and(hashed) {
                    names.push(entry.path());
                }
            }
            Ok(true)
        });
        match listed {
            Ok(false) => return Err(LoadStop::Limit(RootLimit::Entries)),
            Ok(true) => {}
            Err(e) => {
                if let Some(setting) = sources.directory_setting() {
                    return Err(failed(
                        out,
                        setting,
                        ordinal,
                        dir,
                        SkipReason::Io(Arc::new(e)),
                    ));
                }
                if e.kind() != ErrorKind::NotFound {
                    out.skip(dir, None, SkipReason::Io(Arc::new(e)));
                }
                continue;
            }
        }
        out.sources.push(dir.clone());
        if sources.directory_setting().is_some() && names.is_empty() {
            out.skip(dir, None, SkipReason::NoHashedFiles);
        }
        names.sort();
        for path in names {
            match file::read(&path, HASHED_ROOT_BYTES, left, file::open_root) {
                Ok(bytes) => file::decode(store, out, &path, &bytes, left)?,
                Err(file::ReadFailure::Limit(limit)) => return Err(LoadStop::Limit(limit)),
                Err(file::ReadFailure::Entry(reason)) => out.skip(&path, None, reason),
            }
        }
        if strict
            && let Some(setting) = sources.directory_setting()
            && out.accepted == before
        {
            return Err(LoadStop::Required { setting, ordinal });
        }
    }
    Ok(())
}
