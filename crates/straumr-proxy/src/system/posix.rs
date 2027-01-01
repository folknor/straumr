//! The settings that GNOME, MATE and others share, and those of KDE and
//! NetworkManager.
use super::{Origin, PacSource, SystemSettings};
use crate::error::LookupResult as Result;
use crate::helpers::query::Query;
use straumr_base::wipe::Zeroizing;

mod desktop;
mod gnome;
mod kde;
mod network_manager;
use desktop::Desktop;
#[cfg(all(unix, not(target_os = "macos")))]
use desktop::DesktopEnvironment;
#[cfg(test)]
use desktop::kde_variables;
use gnome::*;
use kde::*;
use network_manager::*;

#[cfg(all(unix, not(target_os = "macos")))]
static KDE_READS: straumr_base::Capacity =
    straumr_base::Capacity::new(crate::tuning::files::READERS);

/// Every `kioslaverc` in these directories. They are read on a thread that may be
/// left behind, since nothing interrupts the read of a file whose server is gone.
#[cfg(all(unix, not(target_os = "macos")))]
fn read_kde(
    dirs: &[(crate::error::DesktopRoot, std::path::PathBuf)],
    end: &straumr_base::time::Cutoff,
) -> Result<Option<KdeValues>> {
    use crate::error::FileFailure as Failure;
    use crate::work::aside::{aside, bounded::read_within};
    if dirs.is_empty() {
        return Ok(None);
    }
    if end.expired() {
        return Err(crate::error::LookupError::KdeSettings {
            root: None,
            cause: Failure::Deadline,
        });
    }
    let (dirs, until) = (dirs.to_vec(), end.clone());
    aside(end, &KDE_READS, move |_slot| {
        let mut left = crate::tuning::files::BYTES;
        let mut text = |dir: &std::path::PathBuf| {
            // The file before can have taken any time.
            if until.expired() {
                return Err(Failure::Deadline);
            }
            let file = match std::fs::File::open(dir.join("kioslaverc")) {
                Ok(file) => file,
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                    ) =>
                {
                    return Ok(None);
                }
                Err(error) => return Err(Failure::Open(error.into())),
            };
            let bytes = read_within(file, left, &until)?;
            left -= bytes.len();
            let text = std::str::from_utf8(&bytes).map_err(|_| Failure::InvalidUtf8)?;
            Ok(Some(Zeroizing::new(text.to_owned())))
        };
        merge_kde(dirs.iter().filter_map(|(root, dir)| {
            text(dir)
                .map_err(|cause| crate::error::LookupError::KdeSettings {
                    root: Some(*root),
                    cause,
                })
                .transpose()
        }))
    })
    .unwrap_or_else(|why| {
        Err(crate::error::LookupError::KdeSettings {
            root: None,
            cause: why.into(),
        })
    })
}

/// The settings of the desktop that the environment named when this was made. Helpers get
/// what was captured for them then.
#[cfg(all(unix, not(target_os = "macos")))]
pub(crate) struct DesktopReader {
    environment: DesktopEnvironment,
    helpers: crate::helpers::HelperEnvironment,
}
#[cfg(all(unix, not(target_os = "macos")))]
impl DesktopReader {
    pub(crate) const SUPPORTED: bool = true;

    /// The helpers can have an environment of their own, which is not that of the desktop.
    pub(crate) fn new(
        environment: crate::environment::EnvironmentSnapshot,
        helpers: crate::helpers::HelperEnvironment,
    ) -> Self {
        Self {
            environment: DesktopEnvironment::from_snapshot(environment),
            helpers,
        }
    }
    /// Of the process as it is now.
    pub(super) fn standalone() -> Self {
        let environment = crate::environment::EnvironmentSnapshot::process();
        let helpers = crate::helpers::HelperEnvironment::session(&environment);
        Self::new(environment, helpers)
    }
    pub(crate) fn issues(&self) -> &[crate::error::DesktopIssue] {
        &self.environment.issues
    }
    pub(crate) fn read(&self, end: &straumr_base::time::Cutoff) -> Result<Option<SystemSettings>> {
        read_with(end, &self.environment, |query, end| {
            crate::helpers::process::execute(query, &self.helpers, end)
        })
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
fn read_with(
    end: &straumr_base::time::Cutoff,
    env: &DesktopEnvironment,
    execute: impl Fn(
        Query<'_>,
        &straumr_base::time::Cutoff,
    ) -> std::result::Result<
        Option<Zeroizing<String>>,
        crate::error::SettingsProgramFailure,
    >,
) -> Result<Option<SystemSettings>> {
    let run = |query: Query<'_>| {
        execute(query, end).map_err(|cause| crate::error::LookupError::SettingsProgram {
            program: query.program(),
            cause,
        })
    };
    let gnome = || {
        let output = run(Query::Gnome)?;
        Ok(output.and_then(|out| gsettings(&parse_gsettings(&out))))
    };
    let kioslaverc = || {
        let values = read_kde(&env.config_dirs, end)?;
        Ok(values.and_then(|values| kde(&values, &env.variables)))
    };
    let network = || active_proxy(run);
    choose(env.desktop, &gnome, &kioslaverc, &network)
}

type Reader<'a> = &'a dyn Fn() -> Result<Option<SystemSettings>>;
/// The settings of the running desktop. Those of another desktop are often
/// left over and never consulted. KDE has its own, and every other desktop,
/// MATE included, is taken to use GNOME's. With no desktop named, the first one
/// that configures a proxy wins.
///
/// A proxy for FTP alone wins only if nothing else is configured anywhere.
/// Otherwise it would keep the proxies and scripts of the sources after it from
/// every other target.
fn choose(
    desktop: Desktop,
    gnome: Reader<'_>,
    kde: Reader<'_>,
    network: Reader<'_>,
) -> Result<Option<SystemSettings>> {
    let readers: &[Reader<'_>] = match desktop {
        Desktop::Kde => &[kde, network],
        Desktop::Unnamed => &[gnome, kde, network],
        Desktop::GSettings => &[gnome, network],
    };
    let (mut ftp, mut first) = (None, None);
    for read in readers {
        match read()? {
            Some(s) if s.covers_more_than_ftp() => return Ok(Some(s)),
            Some(s) if s.rules().is_ok_and(|r| !r.proxies.is_empty()) => ftp = ftp.or(Some(s)),
            s => first = first.or(s),
        }
    }
    Ok(ftp.or(first))
}

#[cfg(test)]
mod tests;
