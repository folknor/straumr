//! What every instrument shares: its command line, its result block, its
//! phases and markers, and the thread count the idle workloads check.
//!
//! The result block is `key=value` lines on stderr, one key once, which the
//! bench script parses into `record`. Diagnostics never take that shape:
//! they carry prose and a `note:` or `error:` prefix.
//!
//! Allocations. In the `allocations` build recipe (`brokkr bench NAME --build
//! allocations`) a [`Phases`] also counts what the process allocates in its
//! window and reports `window_allocations`, `window_reallocations`,
//! `window_allocated_bytes`, `window_peak_bytes` and `window_retained_bytes`
//! ([`Allocated`] says what each is), and in `window_sizes` how many blocks of each size
//! those were (see [`alloc::Sizes`]). An instrument has nothing to do for it
//! but open and close its window, and no other build counts anything. All
//! threads count, so a peer that runs in the same process does too, and so does
//! what the instrument itself allocates between the two calls.

use crate::alloc::{self, Allocated};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::Write as _;
use std::path::PathBuf;
use std::time::{Duration, Instant};

/// Why an instrument failed: its message, printed as `error: ...`.
pub type Failure = String;

/// An instrument's result.
pub type Outcome = Result<(), Failure>;

/// The arguments after the subcommand: `--NAME VALUE` pairs, each name once.
/// Every name a subcommand reads must be taken, and [`Args::finish`] refuses
/// any left over, so a misspelt flag never runs a default workload.
pub struct Args {
    values: BTreeMap<String, String>,
}

impl Args {
    /// Parses `--NAME VALUE` pairs.
    pub fn parse(words: &[String]) -> Result<Self, Failure> {
        let mut values = BTreeMap::new();
        let mut words = words.iter();
        while let Some(word) = words.next() {
            let name = word
                .strip_prefix("--")
                .ok_or_else(|| format!("expected --NAME, got {word:?}"))?;
            let value = words
                .next()
                .ok_or_else(|| format!("--{name} needs a value"))?;
            if values.insert(name.to_owned(), value.clone()).is_some() {
                return Err(format!("--{name} given twice"));
            }
        }
        Ok(Self { values })
    }

    /// A required string.
    pub fn string(&mut self, name: &str) -> Result<String, Failure> {
        self.values
            .remove(name)
            .ok_or_else(|| format!("--{name} is required"))
    }

    /// An optional string.
    pub fn optional(&mut self, name: &str) -> Option<String> {
        self.values.remove(name)
    }

    /// A required path.
    pub fn path(&mut self, name: &str) -> Result<PathBuf, Failure> {
        self.string(name).map(PathBuf::from)
    }

    /// A required unsigned integer.
    pub fn u64(&mut self, name: &str) -> Result<u64, Failure> {
        let text = self.string(name)?;
        text.parse().map_err(|e| format!("--{name} {text:?}: {e}"))
    }

    /// One of `choices`.
    pub fn choice(&mut self, name: &str, choices: &[&str]) -> Result<String, Failure> {
        let value = self.string(name)?;
        if choices.contains(&value.as_str()) {
            Ok(value)
        } else {
            Err(format!("--{name} {value:?}: expected one of {choices:?}"))
        }
    }

    /// Refuses any argument no reader took.
    pub fn finish(self) -> Outcome {
        match self.values.keys().next() {
            None => Ok(()),
            Some(name) => Err(format!("unknown argument --{name}")),
        }
    }
}

/// A complete scalar record with optional sparse histogram bins.
pub fn counters(
    line: &str,
    required: &[&str],
    histograms: &[&str],
) -> Result<BTreeMap<String, u64>, Failure> {
    let mut values = BTreeMap::new();
    for word in line.split_whitespace() {
        let (name, value) = word.split_once('=').ok_or("missing counter value")?;
        let bucket = name.split_once("_bits_").is_some_and(|(prefix, bits)| {
            histograms.contains(&prefix)
                && bits
                    .parse::<u32>()
                    .is_ok_and(|n| n <= 32 && n.to_string() == bits)
        });
        if !bucket && !required.contains(&name) {
            return Err(format!("unknown counter {name}"));
        }
        let n = value.parse().map_err(|e| format!("counter {name}: {e}"))?;
        if values.insert(name.to_owned(), n).is_some() {
            return Err(format!("duplicate counter {name}"));
        }
    }
    for &name in required {
        if !values.contains_key(name) {
            return Err(format!("missing counter {name}"));
        }
    }
    Ok(values)
}

/// The result block, printed in insertion order when the instrument returns.
/// A key given twice is a bug in the instrument and fails it.
#[derive(Default)]
pub struct Report {
    lines: Vec<(String, String)>,
}

impl Report {
    /// Adds one `key=value` line.
    pub fn put(&mut self, key: &str, value: impl std::fmt::Display) {
        assert!(
            !key.is_empty() && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'),
            "report key {key:?}"
        );
        self.lines.push((key.to_owned(), value.to_string()));
    }

    /// Prints the block on stderr, refusing a key given twice.
    pub fn emit(self) -> Outcome {
        let mut seen = std::collections::BTreeSet::new();
        for (key, _) in &self.lines {
            if !seen.insert(key.as_str()) {
                return Err(format!("report key {key} given twice"));
            }
        }
        let mut err = std::io::stderr().lock();
        for (key, value) in &self.lines {
            writeln!(err, "{key}={value}").map_err(|e| e.to_string())?;
        }
        Ok(())
    }
}

/// The brokkr marker FIFO named in `BROKKR_MARKER_FIFO`, when there is one.
/// Each marker is one whole line written with one `write`, or dropped:
/// `<microseconds since this process started> <NAME>`.
pub struct Markers {
    fifo: Option<File>,
    start: Instant,
}

impl Markers {
    /// Opens the FIFO brokkr names, if any. A FIFO that cannot be opened
    /// costs the run its markers, never its result.
    pub fn open() -> Self {
        let start = Instant::now();
        let fifo =
            std::env::var_os("BROKKR_MARKER_FIFO").and_then(
                |path| match std::fs::OpenOptions::new().write(true).open(&path) {
                    Ok(file) => Some(file),
                    Err(e) => {
                        eprintln!(
                            "note: cannot open the marker FIFO ({e}); this run records no markers"
                        );
                        None
                    }
                },
            );
        Self { fifo, start }
    }

    /// Writes one marker.
    pub fn mark(&self, name: &str) {
        let Some(fifo) = &self.fifo else { return };
        let micros = self.start.elapsed().as_micros();
        let line = format!("{micros} {name}\n");
        // One write, so the line arrives whole or not at all.
        let _written = (&*fifo).write(line.as_bytes());
    }
}

/// The three phases every instrument reports: setup until the workload is
/// ready, the operation window the result is about, and teardown. Each
/// boundary writes a marker, so the sidecar shows the phases on the child's
/// timeline, and the durations go into the result block.
pub struct Phases<'a> {
    markers: &'a Markers,
    started: Instant,
    window: Option<Instant>,
    window_len: Option<Duration>,
    /// What the window allocated, in a build that counts.
    allocated: Option<Allocated>,
    sizes: Option<String>,
}

impl<'a> Phases<'a> {
    /// Starts setup.
    pub fn start(markers: &'a Markers) -> Self {
        markers.mark("SETUP_START");
        Self {
            markers,
            started: Instant::now(),
            window: None,
            window_len: None,
            allocated: None,
            sizes: None,
        }
    }

    /// Ends setup and opens the operation window.
    pub fn open_window(&mut self) {
        self.markers.mark("SETUP_END");
        self.markers.mark("WINDOW_START");
        if alloc::COUNTING {
            alloc::open_window();
        }
        self.window = Some(Instant::now());
    }

    /// Closes the operation window and starts teardown. Returns the window.
    pub fn close_window(&mut self) -> Duration {
        let opened = self.window.expect("the window was opened");
        let len = opened.elapsed();
        if alloc::COUNTING {
            self.allocated = Some(alloc::close_window());
            self.sizes = Some(alloc::sizes().made());
        }
        self.markers.mark("WINDOW_END");
        self.markers.mark("TEARDOWN_START");
        self.window_len = Some(len);
        len
    }

    /// Ends teardown and puts `setup_ms`, `window_ms` and `teardown_ms` (with
    /// microsecond fractions) into `report`, and in a build that counts them the
    /// window's allocations.
    pub fn finish(self, report: &mut Report) {
        let opened = self.window.expect("the window was opened");
        let window = self.window_len.expect("the window was closed");
        let teardown = (opened + window).elapsed();
        self.markers.mark("TEARDOWN_END");
        report.put("setup_ms", millis(opened - self.started));
        report.put("window_ms", millis(window));
        report.put("teardown_ms", millis(teardown));
        if let Some(allocated) = self.allocated {
            report.put("window_allocations", allocated.allocations);
            report.put("window_reallocations", allocated.reallocations);
            report.put("window_allocated_bytes", allocated.bytes);
            report.put("window_peak_bytes", allocated.peak_bytes);
            report.put("window_retained_bytes", allocated.retained_bytes);
            report.put("window_sizes", self.sizes.unwrap_or_default());
        }
    }
}

/// Fails if some dependency has turned the observer on by itself. Every other bench would
/// then time what the crates gather for it, which an application does not have.
pub fn check_observer() -> Outcome {
    if straumr_diagnostics::REPORTING == cfg!(feature = "observer") {
        return Ok(());
    }
    Err("straumr-diagnostics has an observer, and this build did not ask for one".to_owned())
}

/// Fails in a build that cannot count events, so that no figure is without them.
pub fn needs_observer() -> Outcome {
    if cfg!(feature = "observer") {
        return Ok(());
    }
    Err("this bench counts events, which needs the feature `observer`".to_owned())
}

/// Has `observer` hear every event of this process from now on.
#[cfg(feature = "observer")]
pub fn observe(observer: fn(straumr_diagnostics::Event)) -> Outcome {
    straumr_diagnostics::set_observer(observer)
        .map_err(|_| "there is an observer already".to_owned())
}

/// Fails, see [`needs_observer`].
#[cfg(not(feature = "observer"))]
pub fn observe(_observer: fn(straumr_diagnostics::Event)) -> Outcome {
    needs_observer()
}

/// Milliseconds with three decimals.
pub fn millis(d: Duration) -> String {
    format!("{:.3}", d.as_secs_f64() * 1e3)
}

/// How many live threads of this process are named (`comm`) `name`. A count
/// only: CPU time and context switches over the window come from the
/// sidecar's window phase, not from the instrument.
pub fn threads_named(name: &str) -> Result<u64, Failure> {
    count_threads(|comm| comm == name)
}

// Linux truncates the numeric suffix of long thread names.
pub fn threads_with_prefix(prefix: &str) -> Result<u64, Failure> {
    count_threads(|comm| comm.starts_with(prefix))
}

fn count_threads(matches: impl Fn(&str) -> bool) -> Result<u64, Failure> {
    let mut count = 0;
    let tasks = std::fs::read_dir("/proc/self/task").map_err(|e| e.to_string())?;
    for task in tasks {
        let dir = task.map_err(|e| e.to_string())?.path();
        let Some(comm) = task_file(&dir, "comm")? else {
            continue; // the thread ended while we looked
        };
        if matches(comm.trim_end()) {
            count += 1;
        }
    }
    Ok(count)
}

/// Reads a fixture file the bench bound as an input.
pub fn read_fixture(path: &std::path::Path) -> Result<Vec<u8>, Failure> {
    std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))
}

/// Resident memory of this process in KiB.
pub fn resident_kib() -> Result<usize, Failure> {
    usize::try_from(status_kib("VmRSS:")?).map_err(|e| e.to_string())
}

pub fn task_file(dir: &std::path::Path, field: &str) -> Result<Option<String>, Failure> {
    let path = dir.join(field);
    match std::fs::read_to_string(&path) {
        Ok(value) => Ok(Some(value)),
        Err(_) if matches!(dir.try_exists(), Ok(false)) => Ok(None),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

pub fn kib(status: &str, field: &str) -> Result<u64, Failure> {
    let mut fields = status
        .lines()
        .find_map(|line| line.strip_prefix(field))
        .ok_or_else(|| format!("no {field}"))?
        .split_whitespace();
    match (fields.next(), fields.next(), fields.next()) {
        (Some(value), Some("kB"), None) => value.parse().map_err(|e| format!("{field}: {e}")),
        _ => Err(format!("invalid KiB field {field}")),
    }
}

pub fn status_kib(field: &str) -> Result<u64, Failure> {
    let status =
        std::fs::read_to_string("/proc/self/status").map_err(|e| format!("status: {e}"))?;
    kib(&status, field)
}

#[cfg(target_os = "linux")]
pub fn peak_kib() -> Result<u64, Failure> {
    status_kib("VmHWM:")
}

#[cfg(target_os = "linux")]
pub fn reset_peak() -> Outcome {
    std::fs::write("/proc/self/clear_refs", "5").map_err(|e| format!("clear_refs: {e}"))
}

/// Clock ticks in a second, as the kernel tells every process.
pub fn tick_rate() -> Result<f64, Failure> {
    let words = std::fs::read("/proc/self/auxv").map_err(|e| format!("auxv: {e}"))?;
    parse_rate(&words)
}

fn parse_rate(words: &[u8]) -> Result<f64, Failure> {
    const AT_CLKTCK: usize = 17;
    const WORD: usize = size_of::<usize>();
    if !words.len().is_multiple_of(2 * WORD) {
        return Err("truncated auxv".to_owned());
    }
    let (words, _) = words.as_chunks::<WORD>();
    let words: Vec<usize> = words
        .iter()
        .map(|word| usize::from_ne_bytes(*word))
        .collect();
    let (pairs, _) = words.as_chunks::<2>();
    pairs
        .iter()
        .find_map(|[kind, value]| (*kind == AT_CLKTCK && *value != 0).then_some(*value as f64))
        .ok_or_else(|| "the kernel does not say how long a tick is".to_owned())
}

/// CPU time of this process in clock ticks (the duration depends on the host).
pub fn cpu_ticks() -> Result<u64, Failure> {
    let stat = std::fs::read_to_string("/proc/self/stat").map_err(|e| e.to_string())?;
    stat_ticks(&stat)
}

pub fn stat_ticks(stat: &str) -> Result<u64, Failure> {
    let (pid, tail) = stat.split_once(" (").ok_or("missing stat name")?;
    pid.parse::<u32>().map_err(|e| format!("stat pid: {e}"))?;
    let (_, fields) = tail.rsplit_once(") ").ok_or("unterminated stat name")?;
    let ticks = |field| -> Result<u64, Failure> {
        let text = fields.split_whitespace().nth(field).ok_or("a short stat")?;
        text.parse().map_err(|e| format!("stat {text:?}: {e}"))
    };
    ticks(11)?
        .checked_add(ticks(12)?)
        .ok_or_else(|| "stat tick overflow".to_owned())
}

#[test]
fn peer_cpu_and_memory_units() {
    let rate: Vec<_> = [17usize, 250, 0, 0]
        .into_iter()
        .flat_map(usize::to_ne_bytes)
        .collect();
    let stat = "17 (name ) more) S 1 2 3 4 5 6 7 8 9 10 100 400";
    assert_eq!(
        stat_ticks(stat).unwrap() as f64 / parse_rate(&rate).unwrap(),
        2.0
    );
    assert!(stat_ticks(&stat.replace(')', "")).is_err());
    assert!(parse_rate(&[]).is_err());
    assert!(kib("VmRSS: 42 B", "VmRSS:").is_err());
    assert_eq!(kib("VmRSS: 42 kB", "VmRSS:").unwrap(), 42);
}
