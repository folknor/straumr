//! Requests about files, over one session.
//!
//! `sftp-ops` makes `--count` calls of `--op`, one after another, each of which
//! asks the server once: `stat`, `chmod` (a change, which the session keeps an
//! account of) or `rename` (another change, which moves a file back and forth).
//!
//! `sftp-list` lists a directory of `--entries` files `--lists` times.
//!
//! `sftp-release` opens `--held` files for writing, `--batches` times, and lets
//! go of them: with `close_file` one by one, or by dropping them all, which
//! leaves the closes to the next call. That is a `stat` either way, inside the
//! window, so that every batch is closed by its end. After the window one more
//! session, whose server refuses to close, shows what `close` says of a dropped
//! file: `refused_close` is `lost` if it returns success, or `reported`.

use std::collections::BTreeSet;
use std::path::PathBuf;
use straumr_bench::figure::field;

use straumr_sftp::proto::{StatusCode, kinds};
use straumr_sftp::{
    AttrPatch, DroppedChanges, Error, Mode, Mutation, OpenOptions, PathPair, RemotePath,
};

use super::open::{Driver, Opener, Transport, put_live, runtime, say};
use super::server::{Plan, Server, entry_name};
use crate::common::{Args, Failure, Markers, Outcome, Phases, Report};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Work {
    Stat { count: u64 },
    Chmod { count: u64 },
    Rename { count: u64 },
    List { lists: u64, entries: u64 },
    Close { batches: u64, held: usize },
    Drop { batches: u64, held: usize },
}

/// The modes that `chmod` sets in turn.
const MODES: [u32; 2] = [0o600, 0o640];

/// Where the server's files are. The in-process one has any.
struct Place {
    dir: PathBuf,
    /// The files that are opened. `stat` and `chmod` use the first.
    files: Vec<RemotePath>,
    /// The other name of the first.
    other: RemotePath,
    remote_dir: RemotePath,
}

fn remote(path: &std::path::Path) -> Result<RemotePath, Failure> {
    RemotePath::new(path.as_os_str().as_encoded_bytes()).map_err(say)
}

impl Place {
    fn new(work: Work, opener: &Opener, root: &std::path::Path) -> Result<Self, Failure> {
        let dir = root.join("remote");
        let count = match work {
            Work::Close { held, .. } | Work::Drop { held, .. } => held as u64,
            Work::List { entries, .. } => entries,
            _ => 1,
        };
        let names: Vec<_> = (0..count).map(|n| dir.join(entry_name(n))).collect();
        if !opener.is_io() {
            std::fs::create_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
            for name in &names {
                crate::common::write_new(name, b"x").map_err(say)?;
            }
        }
        let used = if matches!(work, Work::List { .. }) {
            0
        } else {
            names.len()
        };
        Ok(Self {
            files: names[..used]
                .iter()
                .map(|name| remote(name))
                .collect::<Result<_, _>>()?,
            other: remote(&dir.join("other"))?,
            remote_dir: remote(&dir)?,
            dir,
        })
    }

    /// Looks at the disk whether the last call was carried out.
    fn finish(&self, work: Work) -> Outcome {
        let file = self.dir.join(entry_name(0));
        let right = match work {
            #[cfg(unix)]
            Work::Chmod { count } => {
                use std::os::unix::fs::PermissionsExt as _;
                let mode = file.metadata().map_err(say)?.permissions().mode() & 0o7777;
                mode == MODES[usize::from((count - 1) % 2 == 1)]
            }
            Work::Rename { count } => {
                let there = [file.exists(), self.dir.join("other").exists()];
                there == [count % 2 == 0, count % 2 == 1]
            }
            _ => true,
        };
        if !right {
            return Err("the last change is not on the disk".to_owned());
        }
        Ok(())
    }
}

/// What became of the closes of dropped files, as the session told it.
#[derive(Default)]
struct Told {
    done: u64,
    other: u64,
    forgotten: u64,
}

impl Told {
    fn add(&mut self, dropped: &DroppedChanges) {
        self.forgotten += dropped.forgotten.get();
        for change in &dropped.changes {
            let close = matches!(change.change(), Mutation::CloseFile { .. });
            if close && change.outcome() == &straumr_sftp::Outcome::Done {
                self.done += 1;
            } else {
                self.other += 1;
            }
        }
    }
}

/// Whether the listing has each name once and no other.
fn check_names(listing: &[straumr_sftp::DirEntry], entries: u64) -> Outcome {
    let found: BTreeSet<_> = listing.iter().map(|entry| entry.name.as_bytes()).collect();
    let wanted: Vec<_> = (0..entries).map(entry_name).collect();
    if found.len() != listing.len()
        || !found
            .iter()
            .copied()
            .eq(wanted.iter().map(String::as_bytes))
    {
        return Err("the listing does not have the names of the directory".to_owned());
    }
    Ok(())
}

/// Runs `sftp-ops`.
pub fn ops(args: &mut Args, report: &mut Report, markers: &Markers) -> Outcome {
    let phases = Phases::start(markers);
    let opener = Opener::take(args, report)?;
    let op = args.string("op")?;
    let count = args.u64("count")?;
    report.describe(field::OP, op.as_str());
    report.measure(field::COUNT, count);
    let work = match op.as_str() {
        "stat" => Work::Stat { count },
        "chmod" => Work::Chmod { count },
        _ => Work::Rename { count },
    };
    let kind = match work {
        Work::Stat { .. } => kinds::STAT,
        Work::Chmod { .. } => kinds::SETSTAT,
        _ => kinds::EXTENDED,
    };
    // The renames are requests of an extension, and so is one for the limits.
    let wanted = count + u64::from(kind == kinds::EXTENDED);
    go(args, opener, work, &[(kind, wanted)], report, phases)
}

/// Runs `sftp-list`.
pub fn list(args: &mut Args, report: &mut Report, markers: &Markers) -> Outcome {
    let phases = Phases::start(markers);
    let mut opener = Opener::take(args, report)?;
    let entries = args.u64("entries")?;
    let lists = args.u64("lists")?;
    report.measure(field::ENTRIES, entries);
    report.measure(field::LISTS, lists);
    opener.plan.entries = entries;
    let wanted = [(kinds::OPENDIR, lists), (kinds::CLOSE, lists)];
    go(
        args,
        opener,
        Work::List { lists, entries },
        &wanted,
        report,
        phases,
    )
}

/// Runs `sftp-release`.
pub fn release(args: &mut Args, report: &mut Report, markers: &Markers) -> Outcome {
    let phases = Phases::start(markers);
    let opener = Opener::take(args, report)?;
    let how = args.string("how")?;
    let held = args.u64("held")?;
    let batches = args.u64("batches")?;
    let files = held * batches;
    report.describe(field::HOW, how.as_str());
    report.measure(field::HELD, held);
    report.measure(field::BATCHES, batches);
    report.measure(field::DERIVED_FILES, files);
    let held = usize::try_from(held).map_err(say)?;
    let work = if how == "close" {
        Work::Close { batches, held }
    } else {
        Work::Drop { batches, held }
    };
    let wanted = [
        (kinds::OPEN, files),
        (kinds::CLOSE, files),
        (kinds::STAT, batches),
    ];
    go(args, opener, work, &wanted, report, phases)
}

/// Runs `work`, and checks that the in-process server was asked `wanted` times
/// for each of those kinds.
fn go(
    args: &mut Args,
    mut opener: Opener,
    work: Work,
    wanted: &[(u8, u64)],
    report: &mut Report,
    mut phases: Phases<'_>,
) -> Outcome {
    let root = args.scratch()?;
    args.finish()?;
    opener.start_clock()?;
    let iteration = (!opener.is_io())
        .then(|| crate::common::Iteration::create(root))
        .transpose()?;
    let base = iteration
        .as_ref()
        .map_or(std::path::Path::new("/memory"), |dir| dir.0.as_path());
    let place = Place::new(work, &opener, base)?;
    opener.plan.targets = place.files.clone().into();
    let runtime = (opener.driver == Driver::Tokio).then(runtime).transpose()?;
    let server = match &runtime {
        None => {
            let (sftp, server) = opener.blocking()?;
            blocking::run(sftp, &opener, work, &place, report, &mut phases)?;
            server
        }
        Some(runtime) => runtime.block_on(async {
            let (sftp, server) = opener.tokio().await?;
            tokio::run(sftp, &opener, work, &place, report, &mut phases).await?;
            Ok::<_, Failure>(server)
        })?,
    };
    if let Some(server) = server {
        let served = server.join()?;
        served.put(report);
        report.measure(field::SERVER_LISTING_PAGES, served.count(kinds::READDIR));
        // Only the closes of those can be missed.
        let releases = matches!(work, Work::Close { .. } | Work::Drop { .. });
        if releases && served.write_opens != served.count(kinds::OPEN) {
            return Err("files were not open for writing".to_owned());
        }
        for &(kind, wanted) in wanted {
            let count = served.count(kind);
            if count != wanted {
                return Err(format!(
                    "the server counted {count} requests of kind {kind}, not {wanted}"
                ));
            }
        }
    } else {
        place.finish(work)?;
    }
    opener.put_clock(report);
    if matches!(work, Work::Close { .. } | Work::Drop { .. }) {
        opener.transport = Transport::Io;
        opener.plan = Plan::new(std::time::Duration::ZERO);
        opener.plan.targets = [place.files[0].clone()].into();
        opener.plan.refuse_close = true;
        let result = match &runtime {
            None => {
                let (sftp, server) = opener.blocking()?;
                (blocking::refused(sftp, &place.files[0])?, server)
            }
            Some(runtime) => runtime.block_on(async {
                let (sftp, server) = opener.tokio().await?;
                Ok::<_, Failure>((tokio::refused(sftp, &place.files[0]).await?, server))
            })?,
        };
        report.describe(
            field::REFUSED_CLOSE,
            refused_close(result, &place.files[0])?,
        );
    }
    phases.finish(report);
    Ok(())
}

/// What a session made of a dropped file whose close the server refused.
fn refused_close(
    (result, server): (Result<(), Error>, Option<Server>),
    file: &RemotePath,
) -> Result<&'static str, Failure> {
    let served = server.ok_or("no server")?.join()?;
    if served.refused_closes != 1 {
        return Err("the dropped file was not closed, or that was not refused".to_owned());
    }
    let refused = |outcome: &straumr_sftp::Outcome| {
        matches!(
            outcome,
            straumr_sftp::Outcome::Refused {
                code: StatusCode::Failure,
                ..
            }
        )
    };
    match result {
        Ok(()) => Ok("lost"),
        Err(Error::Unsettled {
            dropped,
            source: None,
        }) if dropped.forgotten.get() == 0
            && dropped.uploads.is_empty()
            && matches!(
                &dropped.changes[..],
                [change] if refused(change.outcome())
                    && matches!(change.change(), Mutation::CloseFile { path } if path == file)
            ) =>
        {
            Ok("reported")
        }
        Err(e) => Err(format!("the refused close came out as: {e}")),
    }
}

/// The same loops for both drivers. `$async` and `$wait` are `async` and
/// `.await`, or nothing.
macro_rules! loops {
    ($sftp:ty, [$($async:tt)?], [$($wait:tt)*]) => {
        use super::*;

        pub(super) $($async)? fn run(
            mut sftp: $sftp,
            opener: &Opener,
            work: Work,
            place: &Place,
            report: &mut Report,
            phases: &mut Phases<'_>,
        ) -> Outcome {
            let none = AttrPatch::default();
            let mut told = Told::default();
            let mut listing = Vec::new();
            phases.open_window();
            match work {
                Work::Stat { count } => {
                    for _ in 0..count {
                        sftp.stat(&place.files[0]) $($wait)* .map_err(say)?;
                    }
                }
                Work::Chmod { count } => {
                    for n in 0..count {
                        let mode = Mode::new(MODES[usize::from(n % 2 == 1)]);
                        sftp.set_permissions(&place.files[0], mode) $($wait)* .map_err(say)?;
                    }
                }
                Work::Rename { count } => {
                    let mut paths = PathPair { from: &place.files[0], to: &place.other };
                    for _ in 0..count {
                        sftp.posix_rename(paths) $($wait)* .map_err(say)?;
                        paths = PathPair { from: paths.to, to: paths.from };
                    }
                }
                Work::List { lists, entries } => {
                    for n in 0..lists {
                        listing = sftp.read_dir(&place.remote_dir) $($wait)* .map_err(say)?;
                        if listing.len() as u64 != entries {
                            return Err(format!("listing {n} has {} entries", listing.len()));
                        }
                    }
                }
                Work::Close { batches, held } | Work::Drop { batches, held } => {
                    let mut files = Vec::with_capacity(held);
                    for _ in 0..batches {
                        for path in &place.files {
                            let file = sftp.open(path, OpenOptions::write(), &none) $($wait)*;
                            files.push(file.map_err(say)?);
                        }
                        if matches!(work, Work::Close { .. }) {
                            for file in files.drain(..) {
                                sftp.close_file(file) $($wait)* .map_err(say)?;
                            }
                        } else {
                            files.clear();
                        }
                        sftp.stat(&place.files[0]) $($wait)* .map_err(say)?;
                        told.add(&sftp.take_dropped_changes());
                    }
                }
            }
            phases.close_window();
            put_live(opener, report)?;
            if let Work::List { entries, .. } = work {
                check_names(&listing, entries)?;
            }
            if matches!(work, Work::Close { .. } | Work::Drop { .. }) {
                report.measure(field::LISTED_CLOSES, told.done);
                report.measure(field::LISTED_OTHER, told.other);
                report.measure(field::LISTED_FORGOTTEN, told.forgotten);
            }
            sftp.close() $($wait)* .map_err(say)
        }

        /// Drops a file that was opened for writing, and closes the session.
        pub(super) $($async)? fn refused(
            mut sftp: $sftp,
            path: &RemotePath,
        ) -> Result<Result<(), Error>, Failure> {
            let file = sftp.open(path, OpenOptions::write(), &AttrPatch::default()) $($wait)*;
            drop(file.map_err(say)?);
            Ok(sftp.close() $($wait)*)
        }
    };
}

mod blocking {
    loops!(straumr_sftp::Sftp, [], []);
}

mod tokio {
    loops!(straumr_sftp::tokio::Sftp, [async], [.await]);
}

#[test]
fn peer_operation_ranges_bound_the_work_products() {
    for (name, max) in [
        ("entries", 1_000_000),
        ("held", 512),
        ("count", u64::from(u32::MAX)),
        ("batches", u64::from(u32::MAX)),
    ] {
        for value in [0, 1, max, max + 1, u64::MAX] {
            let (bench, extra) = match name {
                "entries" => ("sftp-list", "--lists 1"),
                "held" => ("sftp-release", "--how close --batches 1"),
                "batches" => ("sftp-release", "--how close --held 1"),
                _ => ("sftp-ops", "--op stat"),
            };
            let input = format!(
                "--driver blocking --transport io --clock own --rtt-ms 0 --scratch work {extra} --{name} {value}"
            );
            let args =
                Args::parse(&input.split_whitespace().map(Into::into).collect::<Vec<_>>()).unwrap();
            assert_eq!(
                crate::plan::validate(bench, &args, &mut Report::default()).is_ok(),
                (1..=max).contains(&value)
            );
        }
    }
}
