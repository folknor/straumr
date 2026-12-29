//! What every instrument shares: its command line, its result block, its
//! phases and markers, and the thread count the idle workloads check.
//!
//! The result block is a bounded, typed frame on stderr, one key once, which the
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
use std::ffi::OsString;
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
    values: BTreeMap<String, OsString>,
    usage: Option<Usage>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Usage {
    Missing,
    Text,
    Number,
    Choice,
    Unknown,
}

impl Args {
    fn invalid(&mut self, class: Usage, message: String) -> Failure {
        self.usage = Some(class);
        message
    }

    pub fn failure_code(&self) -> std::process::ExitCode {
        if self.usage.is_some() {
            2.into()
        } else {
            std::process::ExitCode::FAILURE
        }
    }

    /// Parses `--NAME VALUE` pairs.
    pub fn parse(words: &[OsString]) -> Result<Self, Failure> {
        let mut values = BTreeMap::new();
        let mut words = words.iter();
        while let Some(word) = words.next() {
            let name = word
                .to_str()
                .and_then(|s| s.strip_prefix("--"))
                .filter(|name| !name.is_empty())
                .ok_or_else(|| format!("expected --NAME, got {word:?}"))?;
            let value = words
                .next()
                .ok_or_else(|| format!("--{name} needs a value"))?;
            if values.insert(name.to_owned(), value.clone()).is_some() {
                return Err(format!("--{name} given twice"));
            }
        }
        Ok(Self {
            values,
            usage: None,
        })
    }

    /// A required string.
    pub fn string(&mut self, name: &str) -> Result<String, Failure> {
        self.optional(name)?
            .ok_or_else(|| self.invalid(Usage::Missing, format!("--{name} is required")))
    }

    pub fn raw(&mut self, name: &str) -> Option<OsString> {
        self.values.remove(name)
    }

    /// Text parameters require Unicode. Paths and forwarded arguments do not.
    pub fn optional(&mut self, name: &str) -> Result<Option<String>, Failure> {
        self.raw(name)
            .map(|value| {
                value
                    .into_string()
                    .map_err(|_| self.invalid(Usage::Text, format!("--{name} must be Unicode")))
            })
            .transpose()
    }

    pub fn path(&mut self, name: &str) -> Result<PathBuf, Failure> {
        self.raw(name)
            .map(PathBuf::from)
            .ok_or_else(|| self.invalid(Usage::Missing, format!("--{name} is required")))
    }

    /// A required unsigned integer.
    pub fn u64(&mut self, name: &str) -> Result<u64, Failure> {
        let text = self.string(name)?;
        text.parse()
            .map_err(|e| self.invalid(Usage::Number, format!("--{name} {text:?}: {e}")))
    }

    /// One of `choices`.
    pub fn choice(&mut self, name: &str, choices: &[&str]) -> Result<String, Failure> {
        let value = self.string(name)?;
        if choices.contains(&value.as_str()) {
            Ok(value)
        } else {
            Err(self.invalid(
                Usage::Choice,
                format!("--{name} {value:?}: expected one of {choices:?}"),
            ))
        }
    }

    /// Refuses any argument no reader took.
    pub fn finish(&mut self) -> Outcome {
        match self.values.keys().next().cloned() {
            None => Ok(()),
            Some(name) => Err(self.invalid(Usage::Unknown, format!("unknown argument --{name}"))),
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
    /// Keep the original display precision of measured decimal quantities.
    pub fn put(&mut self, key: &str, value: impl std::fmt::Display) {
        self.lines.push((key.to_owned(), value.to_string()));
    }

    fn frame(&self) -> Result<String, Failure> {
        use std::fmt::Write as _;
        let mut seen = std::collections::BTreeSet::new();
        let mut block = String::from("@straumr-v1 begin\n");
        for (key, value) in &self.lines {
            if key.is_empty()
                || key.len() > 128
                || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            {
                return Err(format!("invalid report key {key:?}"));
            }
            if !seen.insert(key.as_str()) {
                return Err(format!("report key {key} given twice"));
            }
            if value.contains(['\n', '\r', '\0']) {
                return Err(format!("invalid value for {key}"));
            }
            let text = matches!(
                key.as_str(),
                "fixture" | "out" | "scheme" | "protocol" | "window_sizes"
            ) || value
                .strip_prefix('0')
                .is_some_and(|tail| tail.as_bytes().first().is_some_and(u8::is_ascii_digit));
            let tag = match value.parse::<f64>() {
                _ if text => 's',
                Ok(n) if n.is_finite() => 'n',
                Ok(_) => return Err(format!("non-finite {key}")),
                Err(_) => 's',
            };
            writeln!(block, "@straumr-v1 {tag} {key}={value}").map_err(|e| e.to_string())?;
            if block.len() > 512 * 1024 {
                return Err("instrument report exceeds 512 KiB".into());
            }
        }
        writeln!(block, "@straumr-v1 end {}", seen.len()).map_err(|e| e.to_string())?;
        Ok(block)
    }

    pub fn emit(self) -> Outcome {
        if self.lines.is_empty() {
            return Ok(());
        }
        let frame = self.frame()?;
        std::io::stderr()
            .lock()
            .write_all(frame.as_bytes())
            .map_err(|e| e.to_string())
    }
}

#[test]
fn peer_report_rejects_invalid_fields_before_printing() {
    for (key, value) in [
        ("", "x"),
        ("a=b", "x"),
        ("a", "one\ntwo"),
        ("a", "one\rtwo"),
        ("a", "NaN"),
    ] {
        let mut r = Report::default();
        r.put(key, value);
        assert!(r.frame().is_err());
    }
    let mut r = Report::default();
    r.put("id", "001");
    r.put("path", "a=b");
    r.put("n", 2);
    assert_eq!(
        r.frame().unwrap(),
        "@straumr-v1 begin\n@straumr-v1 s id=001\n@straumr-v1 s path=a=b\n@straumr-v1 n n=2\n@straumr-v1 end 3\n"
    );
    r.put("n", 3);
    assert!(r.frame().is_err());
}

/// The brokkr marker FIFO named in `BROKKR_MARKER_FIFO`, when there is one.
/// Each marker is one whole line written with one `write`, or dropped:
/// `<microseconds since this process started> <NAME>`.
pub struct Markers {
    fifo: std::sync::OnceLock<Option<File>>,
    path: Option<PathBuf>,
    lost: std::sync::atomic::AtomicBool,
    start: Instant,
}

impl Markers {
    /// Delay opening until the first marker, after any namespace re-exec.
    pub fn open() -> Self {
        Self::at(std::env::var_os("BROKKR_MARKER_FIFO").map(PathBuf::from))
    }

    fn at(path: Option<PathBuf>) -> Self {
        Self {
            fifo: std::sync::OnceLock::new(),
            path,
            lost: std::sync::atomic::AtomicBool::new(false),
            start: Instant::now(),
        }
    }

    #[cfg(unix)]
    fn connect(path: &std::path::Path) -> std::io::Result<File> {
        use rustix::fs::{Mode, OFlags};
        use std::os::unix::fs::FileTypeExt;
        if !path.symlink_metadata()?.file_type().is_fifo() {
            return Err(std::io::Error::other("expected a marker FIFO"));
        }
        let file = File::from(rustix::fs::open(
            path,
            OFlags::WRONLY | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
        )?);
        if !file.metadata()?.file_type().is_fifo() {
            return Err(std::io::Error::other("marker FIFO changed"));
        }
        Ok(file)
    }

    #[cfg(not(unix))]
    fn connect(_: &std::path::Path) -> std::io::Result<File> {
        Err(std::io::ErrorKind::Unsupported.into())
    }

    fn complete(&self) -> bool {
        matches!(self.fifo.get(), Some(Some(_)))
            && !self.lost.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn mark(&self, name: &str) {
        let Some(path) = &self.path else { return };
        let Some(fifo) = self.fifo.get_or_init(|| {
            Self::connect(path)
                .map_err(|e| {
                    eprintln!("note: cannot open marker FIFO {}: {e}", path.display());
                })
                .ok()
        }) else {
            return;
        };
        let micros = self.start.elapsed().as_micros();
        let line = format!("{micros} {name}\n");
        if !matches!((&*fifo).write(line.as_bytes()), Ok(n) if n == line.len()) {
            self.lost.store(true, std::sync::atomic::Ordering::Relaxed);
        }
    }
}

/// The three phases every instrument reports: setup until the workload is
/// ready, the operation window the result is about, and teardown. Each
/// boundary writes a marker, so the sidecar shows the phases on the child's
/// timeline, and the durations go into the result block.
pub struct Phases<'a> {
    markers: &'a Markers,
    started: Instant,
    phase: Phase,
}

// A workload may cross the boundary in a callback. Moving the phase out
// of its slot lets the callback consume it exactly once.
enum Phase {
    Setup,
    Measuring(Instant, Option<alloc::Window>),
    Teardown(Instant, Duration, Option<(Allocated, alloc::Sizes)>),
    Finished,
}

impl<'a> Phases<'a> {
    pub fn start(markers: &'a Markers) -> Self {
        markers.mark("SETUP_START");
        Self {
            markers,
            started: Instant::now(),
            phase: Phase::Setup,
        }
    }

    pub fn open_window(&mut self) {
        assert!(matches!(self.phase, Phase::Setup), "window already opened");
        self.markers.mark("SETUP_END");
        self.markers.mark("WINDOW_START");
        let counters = alloc::COUNTING.then(alloc::Window::open);
        self.phase = Phase::Measuring(Instant::now(), counters);
    }

    /// The sidecar includes switching accounting on and freezing its
    /// counters. Rendering the size list waits until after teardown.
    pub fn close_window(&mut self) -> Duration {
        let Phase::Measuring(opened, counters) =
            std::mem::replace(&mut self.phase, Phase::Finished)
        else {
            panic!("window is not open")
        };
        let len = opened.elapsed();
        let sample = counters.map(alloc::Window::close);
        self.markers.mark("WINDOW_END");
        self.markers.mark("TEARDOWN_START");
        self.phase = Phase::Teardown(opened, len, sample);
        len
    }

    pub fn finish(self, report: &mut Report) {
        let Phase::Teardown(opened, window, sample) = self.phase else {
            panic!("window was not completed")
        };
        let teardown = (opened + window).elapsed();
        self.markers.mark("TEARDOWN_END");
        report.put("markers_complete", u8::from(self.markers.complete()));
        report.put("setup_ms", millis(opened - self.started));
        report.put("window_ms", millis(window));
        report.put("teardown_ms", millis(teardown));
        if let Some((allocated, sizes)) = sample {
            report.put("window_allocations", allocated.allocations);
            report.put("window_reallocations", allocated.reallocations);
            report.put("window_allocated_bytes", allocated.bytes);
            report.put("window_peak_bytes", allocated.peak_bytes);
            report.put("window_retained_bytes", allocated.retained_bytes);
            report.put("window_sizes", sizes.made());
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
    use std::io::Read as _;
    let limit = match path.file_name().and_then(|name| name.to_str()) {
        Some("manifest.json") => 16 * 1024,
        Some("crl.der" | "crls.der") => 4 * 1024 * 1024,
        Some("roads.json") => 2 * 1024 * 1024,
        _ => 1024 * 1024,
    };
    let mut bytes = Vec::new();
    File::open(path)
        .and_then(|file| file.take(limit + 1).read_to_end(&mut bytes))
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if bytes.len() as u64 > limit {
        return Err(format!("{} exceeds {limit} bytes", path.display()));
    }
    Ok(bytes)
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

#[cfg(all(test, unix))]
#[test]
fn peer_markers_require_a_fifo_and_a_reader() {
    use rustix::fs::{CWD, Mode, OFlags, mkfifoat, open};
    use std::io::Read as _;
    let scratch = straumr_test_support::Scratch::new("marker");
    let path = scratch.path().join("markers");
    std::fs::write(&path, b"keep").unwrap();
    for target in [None, Some(PathBuf::new()), Some(path.clone())] {
        let sink = Markers::at(target);
        sink.mark("TEST");
        assert!(!sink.complete());
    }
    assert_eq!(std::fs::read(&path).unwrap(), b"keep");
    std::fs::remove_file(&path).unwrap();
    mkfifoat(CWD, &path, Mode::RUSR | Mode::WUSR).unwrap();
    let absent = Markers::at(Some(path.clone()));
    absent.mark("TEST");
    assert!(!absent.complete());
    let mut reader =
        File::from(open(&path, OFlags::RDONLY | OFlags::NONBLOCK, Mode::empty()).unwrap());
    let sink = Markers::at(Some(path));
    let mut phases = Phases::start(&sink);
    phases.open_window();
    phases.close_window();
    phases.finish(&mut Report::default());
    assert!(sink.complete());
    let mut buf = [0; 512];
    let n = reader.read(&mut buf).unwrap();
    let lines = std::str::from_utf8(&buf[..n]).unwrap();
    assert_eq!(
        lines
            .lines()
            .map(|line| line.split_once(' ').unwrap().1)
            .collect::<Vec<_>>(),
        [
            "SETUP_START",
            "SETUP_END",
            "WINDOW_START",
            "WINDOW_END",
            "TEARDOWN_START",
            "TEARDOWN_END"
        ]
    );
    drop(reader);
    sink.mark("TEST");
    assert!(!sink.complete());
}

/// A directory created exclusively below the runner's iteration directory.
/// The runner owns the parent, even if setup fails halfway through.
pub struct Iteration(pub PathBuf);

impl Iteration {
    pub fn create(root: PathBuf) -> Result<Self, Failure> {
        if !root.is_absolute() {
            return Err("--scratch must be absolute".into());
        }
        let root = root
            .canonicalize()
            .map_err(|e| format!("{}: {e}", root.display()))?;
        let child = root.join("instrument");
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt as _;
            builder.mode(0o700);
        }
        builder
            .create(&child)
            .map_err(|e| format!("{}: {e}", child.display()))?;
        Ok(Self(child))
    }
}

impl Drop for Iteration {
    fn drop(&mut self) {
        if let Err(error) = std::fs::remove_dir_all(&self.0) {
            if std::thread::panicking() {
                eprintln!("error: removing {}: {error}", self.0.display());
            } else {
                panic!("removing {}: {error}", self.0.display());
            }
        }
    }
}

pub fn write_new(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    File::create_new(path)?.write_all(bytes)
}

#[test]
fn peer_iteration_owns_only_its_child() {
    let root = straumr_test_support::Scratch::new("iteration");
    let keep = root.path().join("remote");
    write_new(&keep, b"original").unwrap();
    let partial = || -> Outcome {
        let dir = Iteration::create(root.path().to_owned())?;
        assert!(Iteration::create(root.path().to_owned()).is_err());
        write_new(&dir.0.join("local"), b"x").unwrap();
        Err("failed session".into())
    };
    assert!(partial().is_err());
    assert!(!root.path().join("instrument").exists());
    assert!(write_new(&keep, b"other").is_err());
    assert_eq!(std::fs::read(keep).unwrap(), b"original");
}

#[test]
fn peer_usage_is_distinct_from_runtime_failure() {
    let words = [OsString::from("--x"), OsString::from("bad")];
    let mut args = Args::parse(&words).unwrap();
    assert_eq!(args.failure_code(), std::process::ExitCode::FAILURE);
    assert!(args.finish().is_err());
    assert_eq!(args.failure_code(), 2.into());
    for reason in [Usage::Missing, Usage::Choice, Usage::Number] {
        let mut args = Args::parse(&words).unwrap();
        match reason {
            Usage::Missing => assert!(args.path("missing").is_err()),
            Usage::Choice => assert!(args.choice("x", &["yes"]).is_err()),
            _ => assert!(args.u64("x").is_err()),
        }
        assert_eq!(args.usage, Some(reason));
        assert_eq!(args.failure_code(), 2.into());
    }
    assert!(Args::parse(&words[..1]).is_err());
    assert!(Args::parse(&[words.clone(), words].concat()).is_err());
}

#[cfg(unix)]
#[test]
fn peer_non_unicode_values_are_paths_only() {
    use std::os::unix::ffi::OsStringExt as _;
    let raw = OsString::from_vec(vec![0xff]);
    let words = [OsString::from("--path"), raw.clone()];
    let mut args = Args::parse(&words).unwrap();
    assert_eq!(args.path("path").unwrap().into_os_string(), raw);
    let mut args = Args::parse(&words).unwrap();
    assert!(args.string("path").is_err());
    assert_eq!(args.failure_code(), 2.into());
}
