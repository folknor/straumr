//! The settings that GNOME, MATE and others share, and those of KDE and
//! NetworkManager.
use super::{Origin, PacSource, SystemSettings};
use crate::RouteSlot;
use crate::{Bypass, Dialect, LookupResult as Result};
use std::collections::BTreeMap;
use straumr_crypto::Zeroizing;
#[cfg(all(unix, not(target_os = "macos")))]
use straumr_diagnostics::{Event, report};

mod gnome;
mod kde;
mod network_manager;
use gnome::*;
use kde::*;
use network_manager::*;

#[cfg(all(unix, not(target_os = "macos")))]
use crate::input::DesktopEnvironment;
#[cfg(test)]
use crate::input::kde_variables;
use crate::input::{Desktop, KdeEnvironment};
#[cfg(all(unix, not(target_os = "macos")))]
static KDE_READS: async_lock::Semaphore = async_lock::Semaphore::new(crate::tuning::files::READERS);

/// Every `kioslaverc` in these directories. They are read on a thread that may be
/// left behind, since nothing interrupts the read of a file whose server is gone.
#[cfg(all(unix, not(target_os = "macos")))]
fn read_kde(
    dirs: &[(crate::DesktopRoot, std::path::PathBuf)],
    end: &straumr_time::Cutoff,
) -> Result<Option<KdeValues>> {
    use crate::{
        FileFailure as Failure,
        work::aside::{aside, bounded::read_within},
    };
    if dirs.is_empty() {
        return Ok(None);
    }
    if end.expired() {
        return Err(crate::LookupError::KdeSettings {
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
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(error) => return Err(Failure::Open(error)),
            };
            let bytes = read_within(file, left, &until)?;
            left -= bytes.len();
            let text = std::str::from_utf8(&bytes).map_err(|_| Failure::InvalidUtf8)?;
            Ok(Some(Zeroizing::new(text.to_owned())))
        };
        merge_kde(dirs.iter().filter_map(|(root, dir)| {
            text(dir)
                .map_err(|cause| crate::LookupError::KdeSettings {
                    root: Some(*root),
                    cause,
                })
                .transpose()
        }))
    })
    .unwrap_or_else(|why| {
        Err(crate::LookupError::KdeSettings {
            root: None,
            cause: why.into(),
        })
    })
}

#[cfg(all(unix, not(target_os = "macos")))]
pub(crate) fn read(
    end: &straumr_time::Cutoff,
    env: &DesktopEnvironment,
    helpers: &super::HelperEnvironment,
) -> Result<Option<SystemSettings>> {
    read_with(end, env, |helper, program, args, end| {
        super::process::execute(helper, helpers, program, args, end)
    })
}

#[cfg(all(unix, not(target_os = "macos")))]
fn read_with(
    end: &straumr_time::Cutoff,
    env: &DesktopEnvironment,
    execute: impl Fn(
        straumr_diagnostics::HelperInvocation,
        crate::SettingsHelper,
        &[&str],
        &straumr_time::Cutoff,
    ) -> super::process::Output,
) -> Result<Option<SystemSettings>> {
    let last = std::cell::Cell::new(None);
    let run = |program: crate::SettingsHelper, args: &[&str]| {
        let query = program.query();
        let helper = straumr_diagnostics::HelperInvocation::new(query);
        let done = execute(helper, program, args, end);
        last.set(
            done.as_ref()
                .ok()
                .and_then(|out| out.as_ref())
                .map(|(_, _, pid)| (helper, *pid)),
        );
        super::process::classify(helper, done)
            .map_err(|cause| crate::LookupError::SettingsProgram { program, cause })
    };
    let gnome = || {
        let args = ["list-recursively", SCHEMA];
        let output = run(crate::SettingsHelper::Gsettings, &args)?;
        Ok(output.and_then(|out| gsettings(&parse_gsettings(&out))))
    };
    let kioslaverc = || {
        let values = read_kde(&env.config_dirs, end)?;
        Ok(values.and_then(|values| kde(&values, &env.variables)))
    };
    let network = || {
        let result = active_proxy(|args| run(crate::SettingsHelper::Nmcli, args));
        if let Err(crate::LookupError::SettingsProgram {
            cause: crate::SettingsProgramFailure::Exit(Some(code)),
            ..
        }) = &result
            && let Some((helper, pid)) = last.get()
            && helper.query.exit(Some(*code)) == straumr_diagnostics::ProxyHelperExit::Vanished
        {
            report!(Event::ProxyHelperFailed {
                helper,
                pid,
                code: *code
            });
        }
        result
    };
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
