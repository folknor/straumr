//! Only a closed window can publish its sample. Dropping an open window
//! abandons the allocation guard without sending a completion marker.
use crate::{
    alloc::{self, Allocated},
    common::{Report, millis},
    figure::field,
};
use std::{
    fs::File,
    io::Write as _,
    path::PathBuf,
    time::{Duration, Instant},
};

pub(crate) const FIFO: &str = "BROKKR_MARKER_FIFO";

/// Only the measured process keeps the FIFO across namespace re-exec.
pub fn scrub(command: &mut std::process::Command) -> &mut std::process::Command {
    command.env_remove(FIFO)
}

/// The brokkr marker FIFO, when there is one.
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
        Self::at(std::env::var_os(FIFO).map(PathBuf::from))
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

    #[expect(
        clippy::print_stderr,
        reason = "report a missing measurement marker channel"
    )]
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

pub struct Setup {
    markers: &'static Markers,
    started: Instant,
}
pub struct Open {
    setup: Setup,
    opened: Instant,
    counters: Option<alloc::Window>,
}
pub struct Closed {
    setup: Setup,
    opened: Instant,
    window: Duration,
    sample: Option<(Allocated, alloc::Sizes)>,
}
#[derive(Debug)]
pub struct Finished(());
pub type Completed = Result<Finished, crate::common::Failure>;

impl Setup {
    pub fn start(markers: &'static Markers) -> Self {
        markers.mark("SETUP_START");
        Self {
            markers,
            started: Instant::now(),
        }
    }
    pub fn markers(&self) -> &'static Markers {
        self.markers
    }
    pub fn open(self) -> Open {
        self.markers.mark("SETUP_END");
        self.markers.mark("WINDOW_START");
        let counters = alloc::COUNTING.then(alloc::Window::open);
        Open {
            setup: self,
            counters,
            opened: Instant::now(),
        }
    }
}
impl Open {
    pub fn started(&self) -> Instant {
        self.opened
    }
    pub fn close(self) -> Closed {
        let window = self.opened.elapsed();
        let sample = self.counters.map(alloc::Window::close);
        self.setup.markers.mark("WINDOW_END");
        self.setup.markers.mark("TEARDOWN_START");
        Closed {
            setup: self.setup,
            opened: self.opened,
            window,
            sample,
        }
    }
}
impl Closed {
    pub fn duration(&self) -> Duration {
        self.window
    }
    pub fn finish(self, report: &mut Report) -> Finished {
        let Self {
            setup,
            opened,
            window,
            sample,
        } = self;
        let teardown = (opened + window).elapsed();
        setup.markers.mark("TEARDOWN_END");
        report.measure(field::MARKERS_COMPLETE, u8::from(setup.markers.complete()));
        report.measure(field::SETUP_MS, millis(opened - setup.started));
        report.measure(field::WINDOW_MS, millis(window));
        report.measure(field::TEARDOWN_MS, millis(teardown));
        if let Some((allocated, sizes)) = sample {
            report.measure(field::WINDOW_ALLOCATIONS, allocated.allocations);
            report.measure(field::WINDOW_REALLOCATIONS, allocated.reallocations);
            report.measure(field::WINDOW_ALLOCATED_BYTES, allocated.bytes);
            report.measure(field::WINDOW_PEAK_BYTES, allocated.peak_bytes);
            report.measure(field::WINDOW_RETAINED_BYTES, allocated.retained_bytes);
            report.describe(field::WINDOW_SIZES, sizes.made());
        }
        Finished(())
    }
}
#[test]
fn abandoned_phases_leave_no_sample() {
    let sink = Box::leak(Box::new(Markers::at(None)));
    for phase in 0..3 {
        let setup = Setup::start(sink);
        if phase == 0 {
            continue;
        }
        let open = setup.open();
        if phase == 1 {
            continue;
        }
        let _closed = open.close();
    }
    let mut report = Report::default();
    Setup::start(sink).open().close().finish(&mut report);
    assert!(report.frame().unwrap().contains("markers_complete=0"));
}
#[cfg(all(test, unix))]
#[test]
fn markers_require_a_fifo_and_a_reader() {
    use rustix::fs::{CWD, Mode, OFlags, mkfifoat, open};
    use std::io::Read as _;
    let scratch = straumr_test_base::Scratch::new("marker");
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
    let sink = Box::leak(Box::new(Markers::at(Some(path))));
    Setup::start(sink)
        .open()
        .close()
        .finish(&mut Report::default());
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
