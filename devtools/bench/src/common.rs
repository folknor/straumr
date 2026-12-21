//! What every instrument shares: its command line, its result block, its
//! phases and markers, and the process counters the idle workloads read.
//!
//! The result block is `key=value` lines on stderr, one key once, which the
//! bench script parses into `record`. Diagnostics never take that shape:
//! they carry prose and a `note:` or `error:` prefix.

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
        text.parse()
            .map_err(|e| format!("--{name} {text:?}: {e}"))
    }

    /// An unsigned integer with a default.
    pub fn u64_or(&mut self, name: &str, default: u64) -> Result<u64, Failure> {
        match self.values.remove(name) {
            None => Ok(default),
            Some(text) => text
                .parse()
                .map_err(|e| format!("--{name} {text:?}: {e}")),
        }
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

/// The result block, printed in insertion order when the instrument returns.
/// A key given twice is a bug in the instrument and fails it.
#[derive(Default)]
pub struct Report {
    lines: Vec<(String, String)>,
}

impl Report {
    /// Adds one `key=value` line.
    pub fn put(&mut self, key: &str, value: impl std::fmt::Display) {
        debug_assert!(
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
        let fifo = std::env::var_os("BROKKR_MARKER_FIFO").and_then(|path| {
            match std::fs::OpenOptions::new().write(true).open(&path) {
                Ok(file) => Some(file),
                Err(e) => {
                    eprintln!("note: cannot open the marker FIFO ({e}); this run records no markers");
                    None
                }
            }
        });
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
        }
    }

    /// Ends setup and opens the operation window.
    pub fn open_window(&mut self) {
        self.markers.mark("SETUP_END");
        self.markers.mark("WINDOW_START");
        self.window = Some(Instant::now());
    }

    /// Closes the operation window and starts teardown. Returns the window.
    pub fn close_window(&mut self) -> Duration {
        let opened = self.window.expect("the window was opened");
        let len = opened.elapsed();
        self.markers.mark("WINDOW_END");
        self.markers.mark("TEARDOWN_START");
        self.window_len = Some(len);
        len
    }

    /// Ends teardown and puts `setup_ms`, `window_ms` and `teardown_ms` (with
    /// microsecond fractions) into `report`.
    pub fn finish(self, report: &mut Report) {
        let opened = self.window.expect("the window was opened");
        let window = self.window_len.expect("the window was closed");
        let teardown = (opened + window).elapsed();
        self.markers.mark("TEARDOWN_END");
        report.put("setup_ms", millis(opened - self.started));
        report.put("window_ms", millis(window));
        report.put("teardown_ms", millis(teardown));
    }
}

/// Milliseconds with three decimals.
pub fn millis(d: Duration) -> String {
    format!("{:.3}", d.as_secs_f64() * 1e3)
}

/// CPU time and context switches of this process, or of one of its threads,
/// read from procfs.
#[derive(Clone, Copy, Debug, Default)]
pub struct ProcStat {
    /// User CPU time, in clock ticks.
    pub utime: u64,
    /// Kernel CPU time, in clock ticks.
    pub stime: u64,
    /// Voluntary context switches: how often it went to sleep.
    pub voluntary: u64,
    /// Involuntary context switches.
    pub involuntary: u64,
}

impl ProcStat {
    /// The whole process. CPU time comes from `/proc/self/stat`, which sums
    /// every thread, live and exited. Context switches do not: the
    /// `/proc/self/status` counts are the main thread's alone, so they are
    /// summed over the live threads, and a thread that exited inside an
    /// interval takes its switches with it.
    pub fn process() -> Result<Self, Failure> {
        let whole = Self::read("/proc/self")?;
        let mut voluntary = 0;
        let mut involuntary = 0;
        let tasks = std::fs::read_dir("/proc/self/task").map_err(|e| e.to_string())?;
        for task in tasks {
            let dir = task.map_err(|e| e.to_string())?.path();
            let Ok(stat) = Self::read(&dir.to_string_lossy()) else {
                continue; // the thread ended while we looked
            };
            voluntary += stat.voluntary;
            involuntary += stat.involuntary;
        }
        Ok(Self {
            voluntary,
            involuntary,
            ..whole
        })
    }

    /// Every thread of this process whose name (`comm`) is `name`, summed,
    /// with how many there were.
    pub fn threads_named(name: &str) -> Result<(Self, u64), Failure> {
        let mut total = Self::default();
        let mut count = 0;
        let tasks = std::fs::read_dir("/proc/self/task").map_err(|e| e.to_string())?;
        for task in tasks {
            let dir = task.map_err(|e| e.to_string())?.path();
            let Ok(comm) = std::fs::read_to_string(dir.join("comm")) else {
                continue; // the thread ended while we looked
            };
            if comm.trim_end() != name {
                continue;
            }
            let Ok(stat) = Self::read(&dir.to_string_lossy()) else {
                continue;
            };
            total.utime += stat.utime;
            total.stime += stat.stime;
            total.voluntary += stat.voluntary;
            total.involuntary += stat.involuntary;
            count += 1;
        }
        Ok((total, count))
    }

    fn read(dir: &str) -> Result<Self, Failure> {
        let stat = std::fs::read_to_string(format!("{dir}/stat")).map_err(|e| e.to_string())?;
        // The command name is in parentheses and may hold spaces: the fields
        // after it start past the last ')'.
        let rest = stat
            .rsplit_once(')')
            .ok_or("malformed stat")?
            .1
            .split_whitespace()
            .collect::<Vec<_>>();
        // `rest[0]` is field 3 (state), so field N is `rest[N - 3]`.
        let field = |n: usize| -> Result<u64, Failure> {
            rest.get(n - 3)
                .ok_or("short stat")?
                .parse()
                .map_err(|e: std::num::ParseIntError| e.to_string())
        };
        let status = std::fs::read_to_string(format!("{dir}/status")).map_err(|e| e.to_string())?;
        let switches = |key: &str| -> Result<u64, Failure> {
            status
                .lines()
                .find_map(|line| line.strip_prefix(key))
                .ok_or_else(|| format!("no {key} in status"))?
                .trim()
                .parse()
                .map_err(|e: std::num::ParseIntError| e.to_string())
        };
        Ok(Self {
            utime: field(14)?,
            stime: field(15)?,
            voluntary: switches("voluntary_ctxt_switches:")?,
            involuntary: switches("nonvoluntary_ctxt_switches:")?,
        })
    }

    /// The change from `earlier` to `self`.
    #[must_use]
    pub fn since(self, earlier: Self) -> Self {
        Self {
            utime: self.utime.saturating_sub(earlier.utime),
            stime: self.stime.saturating_sub(earlier.stime),
            voluntary: self.voluntary.saturating_sub(earlier.voluntary),
            involuntary: self.involuntary.saturating_sub(earlier.involuntary),
        }
    }

    /// Puts the four fields into `report`, each key prefixed.
    pub fn put(self, report: &mut Report, prefix: &str) {
        report.put(&format!("{prefix}utime_ticks"), self.utime);
        report.put(&format!("{prefix}stime_ticks"), self.stime);
        report.put(&format!("{prefix}voluntary_switches"), self.voluntary);
        report.put(&format!("{prefix}involuntary_switches"), self.involuntary);
    }
}

/// Reads a fixture file the bench bound as an input.
pub fn read_fixture(path: &std::path::Path) -> Result<Vec<u8>, Failure> {
    std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))
}

/// Allocation counts from the instrument's global allocator, which exists
/// only in the evidence build (`straumr_bench_counters`), so a timing run
/// never pays for counting. The counts are process-wide; a workload that
/// attributes them to one thread's scope reads them around that scope on
/// that thread, with every other thread idle.
#[cfg(straumr_bench_counters)]
pub mod alloc {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

    /// Counts calls and bytes, then defers to the system allocator.
    pub struct Counting;

    static ALLOCS: AtomicU64 = AtomicU64::new(0);
    static REALLOCS: AtomicU64 = AtomicU64::new(0);
    static BYTES: AtomicU64 = AtomicU64::new(0);

    // SAFETY: every method defers to `System` with the caller's arguments,
    // so `System`'s guarantees are the caller's.
    unsafe impl GlobalAlloc for Counting {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            ALLOCS.fetch_add(1, Relaxed);
            BYTES.fetch_add(layout.size() as u64, Relaxed);
            // SAFETY: as the trait requires of the caller.
            unsafe { System.alloc(layout) }
        }

        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            // SAFETY: as the trait requires of the caller.
            unsafe { System.dealloc(ptr, layout) }
        }

        unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
            REALLOCS.fetch_add(1, Relaxed);
            BYTES.fetch_add(new_size as u64, Relaxed);
            // SAFETY: as the trait requires of the caller.
            unsafe { System.realloc(ptr, layout, new_size) }
        }
    }

    /// Calls and bytes so far: (allocations, reallocations, bytes requested).
    pub fn snapshot() -> (u64, u64, u64) {
        (
            ALLOCS.load(Relaxed),
            REALLOCS.load(Relaxed),
            BYTES.load(Relaxed),
        )
    }
}
