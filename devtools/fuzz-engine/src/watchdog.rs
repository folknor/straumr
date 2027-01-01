//! Brokkr starts the supervisor. Only its child executes targets or reads coverage.
//! Reuse one private file per worker. The first word is zero between calls and
//! a different sequence number for each input, even for identical bytes.
//! Polling can delay intervention by one tick. The worker still measures the
//! call itself, so a slow return between polls cannot pass.

use std::{
    env,
    fs::{self, File},
    io::{self, Read as _, Seek as _, SeekFrom, Write as _},
    path::Path,
    process::{Child, Command},
    thread,
    time::{Duration, Instant},
};

use crate::{
    INPUT_LIMIT,
    cli::{Command as Action, Outcome},
    corpus::save,
    target::Target,
};

pub(crate) const WORKER: &str = "STRAUMR_FUZZ_CHECKPOINT";
/// `INDEX/COUNT` of a worker that does one part of the work.
const PART: &str = "STRAUMR_FUZZ_PART";
/// The CPU that straumr-crypto takes this for. It reads that once in a process, and only in a
/// build with `straumr_probe`, as those of the fuzz packages are when started in their directories.
pub(crate) const CPU: &str = "STRAUMR_TEST_CPU";
/// What chooses between kernels by the CPU has one worker after the other for each of these, so
/// that a run reaches more than the fastest ones that this machine has.
#[cfg(straumr_probe)]
pub(crate) const CPUS: &[&str] = {
    use straumr_crypto::probe::Level;
    &[
        Level::HOST.name(),
        Level::SANDYBRIDGE.name(),
        Level::PORTABLE.name(),
    ]
};
// A plain workspace build cannot change the dispatcher. Never report
// coverage for a mask it would ignore.
#[cfg(not(straumr_probe))]
pub(crate) const CPUS: &[&str] = &[];

#[cfg(straumr_probe)]
pub(crate) fn cpu_mask() -> io::Result<Option<&'static str>> {
    straumr_crypto::probe::cpu_mask().map_err(io::Error::other)
}

#[cfg(not(straumr_probe))]
pub(crate) fn cpu_mask() -> io::Result<Option<&'static str>> {
    match env::var_os(CPU) {
        None => Ok(None),
        Some(value) => Err(io::Error::other(format!(
            "{CPU}={value:?} requires a probe build"
        ))),
    }
}

// A worker that reported an error can leave a live frame if retiring
// the input itself failed. Do not issue a second verdict for that frame.
pub(crate) const REPORTED_ERROR: i32 = 74;

#[derive(Clone, Copy, PartialEq)]
struct InputId(u64);
#[derive(Clone, Copy, PartialEq)]
enum Checkpoint {
    Idle,
    Running(InputId),
    Finished,
}

impl Checkpoint {
    fn write(self, file: &mut File) -> io::Result<()> {
        let word = match self {
            Self::Idle => 0,
            Self::Running(sequence) => sequence.0,
            Self::Finished => u64::MAX,
        };
        file.rewind()?;
        file.write_all(&word.to_le_bytes())
    }

    // Leave the cursor at the frame, which is stable only after reaping.
    fn read(file: &mut File) -> io::Result<Self> {
        let mut word = [0; 8];
        file.rewind()?;
        file.read_exact(&mut word)?;
        Ok(match u64::from_le_bytes(word) {
            0 => Self::Idle,
            u64::MAX => Self::Finished,
            sequence => Self::Running(InputId(sequence)),
        })
    }
}

// Only the first word may be observed live. A shorter successor leaves
// trailing bytes, so decode exactly the published length after reaping.
#[derive(Debug, PartialEq)]
struct Frame<'a> {
    seed: bool,
    name: &'a str,
    input: &'a [u8],
}

impl<'a> Frame<'a> {
    fn encode(&self, buffer: &mut Vec<u8>) {
        buffer.clear();
        buffer.push(u8::from(self.seed));
        buffer.extend((self.input.len() as u64).to_le_bytes());
        buffer.extend(self.name.as_bytes());
        buffer.push(0);
        buffer.extend(self.input);
    }

    fn publish(&self, file: &mut File, sequence: InputId, buffer: &mut Vec<u8>) -> io::Result<()> {
        self.encode(buffer);
        file.seek(SeekFrom::Start(8))?;
        file.write_all(buffer)?;
        Checkpoint::Running(sequence).write(file)
    }

    fn decode(bytes: &'a [u8]) -> Option<Self> {
        let (&flag, rest) = bytes.split_first()?;
        let seed = match flag {
            0 => false,
            1 => true,
            _ => return None,
        };
        let (length, rest) = rest.split_first_chunk::<8>()?;
        let len = usize::try_from(u64::from_le_bytes(*length)).ok()?;
        let mut fields = rest.splitn(2, |b| *b == 0);
        let name = std::str::from_utf8(fields.next()?).ok()?;
        if !crate::target::valid_name(name) {
            return None;
        }
        let input = fields.next()?.get(..len)?;
        Some(Self { seed, name, input })
    }
}

const TICK: Duration = Duration::from_millis(50);

/// The work of one worker among those of a command.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct Part {
    pub(crate) index: u32,
    pub(crate) count: u32,
}
impl Part {
    fn read(text: &str) -> Option<Self> {
        let (index, count) = text.split_once('/')?;
        let part = Self {
            index: index.parse().ok()?,
            count: count.parse().ok()?,
        };
        (part.index < part.count).then_some(part)
    }
    pub(crate) fn is_last(self) -> bool {
        self.index + 1 == self.count
    }
    /// The CPU that this worker was given, or the user has asked for.
    pub(crate) fn cpu() -> &'static str {
        cpu_mask()
            .expect("worker mask validated before launch")
            .unwrap_or("host")
    }
}

pub(crate) struct Watch {
    pub(crate) now: fn() -> Instant,
    pub(crate) part: Part,
    file: Option<File>,
    sequence: InputId,
    buffer: Vec<u8>,
}

impl Default for Watch {
    fn default() -> Self {
        Self {
            now: Instant::now,
            part: Part { index: 0, count: 1 },
            file: None,
            sequence: InputId(0),
            buffer: Vec::new(),
        }
    }
}

impl Watch {
    // Publish outside the coverage window. The worker finishes writing the
    // whole frame before entering even a seed, and retires it on return.
    pub(crate) fn input<T>(
        &mut self,
        target: &Target,
        seed: bool,
        input: &[u8],
        run: impl FnOnce() -> T,
    ) -> io::Result<T> {
        let Some(file) = &mut self.file else {
            return Ok(run());
        };
        if self.sequence.0 >= u64::MAX - 1 {
            return Err(io::Error::other("checkpoint sequence exhausted"));
        }
        self.sequence.0 += 1;
        Frame {
            seed,
            name: target.name,
            input,
        }
        .publish(file, self.sequence, &mut self.buffer)?;
        let result = run();
        Checkpoint::Idle.write(file)?;
        Ok(result)
    }
}

// A coverage worker must be single-threaded, even when a target hangs.
// Ask Linux to kill it when the spawning thread exits. Compare the parent
// *after* arming the signal to catch a death between spawn and prctl.
#[cfg(target_os = "linux")]
fn follow_supervisor(parent: u32) -> io::Result<()> {
    use std::ffi::{c_int, c_ulong};

    unsafe extern "C" {
        fn prctl(option: c_int, ...) -> c_int;
        fn getppid() -> c_int;
    }
    const PR_SET_PDEATHSIG: c_int = 1;
    const SIGKILL: c_ulong = 9;
    const UNUSED: c_ulong = 0;
    // SAFETY: This Linux operation takes the signal number and three
    // unused machine words. Neither call takes any pointers.
    if unsafe { prctl(PR_SET_PDEATHSIG, SIGKILL, UNUSED, UNUSED, UNUSED) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: getppid takes no arguments and has no preconditions.
    if u32::try_from(unsafe { getppid() }) != Ok(parent) {
        return Err(io::Error::other("fuzz supervisor exited during startup"));
    }
    Ok(())
}

// Elsewhere only uninstrumented replay runs. The supervisor owns the
// sole writer of the worker's stdin pipe. EOF must stop even a stuck input.
#[cfg(not(target_os = "linux"))]
fn follow_supervisor(_: u32) -> io::Result<()> {
    let _watcher = thread::Builder::new().spawn(|| {
        let _closed = io::stdin().read_exact(&mut [0]);
        std::process::exit(1);
    })?;
    Ok(())
}

/// Re-execute the same binary with a private checkpoint, including in libtest.
/// Only the worker calls the supplied function. There is one for each of `cpus`, until one
/// fails, or a single one with the CPU as it is if there are none or the user has named one.
pub(crate) fn supervise(
    root: &Path,
    args: &[&str],
    cpus: &[&str],
    report: Option<(&str, Action)>,
    run: impl FnOnce(&mut Watch) -> io::Result<()>,
) -> io::Result<()> {
    if let Some(path) = env::var_os(WORKER) {
        let path = Path::new(&path);
        let parent = path
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| name.strip_prefix(".worker-"))
            .and_then(|name| name.split_once('-'))
            .and_then(|(pid, _)| pid.parse().ok())
            .ok_or_else(|| io::Error::other("invalid worker checkpoint"))?;
        let file = File::options().write(true).open(path)?;
        // Both processes now have independent cursors. Neither needs the
        // name again, even for recovery after killing the worker.
        fs::remove_file(path)?;
        follow_supervisor(parent)?;
        let mut watch = Watch {
            file: Some(file),
            ..Watch::default()
        };
        if let Ok(part) = env::var(PART) {
            watch.part =
                Part::read(&part).ok_or_else(|| io::Error::other("invalid part of a worker"))?;
        }
        run(&mut watch)?;
        // A libtest filter matching zero tests also exits successfully.
        let mut file = watch
            .file
            .take()
            .ok_or_else(|| io::Error::other("missing worker checkpoint"))?;
        return Checkpoint::Finished.write(&mut file);
    }
    let mut command = Command::new(env::current_exe()?);
    command.args(args);
    if cpus.is_empty() || env::var_os(CPU).is_some() {
        return launch(root, &mut command, report, INPUT_LIMIT);
    }
    for (index, cpu) in cpus.iter().enumerate() {
        command.env(CPU, cpu);
        command.env(PART, format!("{index}/{}", cpus.len()));
        launch(root, &mut command, report, INPUT_LIMIT)?;
    }
    Ok(())
}

fn launch(
    root: &Path,
    command: &mut Command,
    report: Option<(&str, Action)>,
    limit: Duration,
) -> io::Result<()> {
    let dir = root.join("artifacts");
    fs::create_dir_all(&dir)?;
    // An exclusive checkpoint file in artifacts. Its name tells the worker
    // which supervisor to follow. A test Scratch directory has neither role.
    let path = dir.join(format!(
        ".worker-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let mut file = File::create_new(&path)?;
    let result = (|| {
        Checkpoint::Idle.write(&mut file)?;
        #[cfg(not(target_os = "linux"))]
        command.stdin(std::process::Stdio::piped());
        let mut child = command.env(WORKER, &path).spawn()?;
        let result = monitor(&mut child, &mut file, &dir, report, limit, Instant::now);
        if result.is_err() {
            // A read error must not leave the worker running either.
            let _kill = child.kill();
            let _wait = child.wait();
        }
        result
    })();
    drop(file);
    // Also clean up if spawn failed or the worker never opened the file.
    match fs::remove_file(path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => result.and(Err(error)),
        _ => result,
    }
}

fn monitor(
    child: &mut Child,
    file: &mut File,
    dir: &Path,
    report: Option<(&str, Action)>,
    limit: Duration,
    now: impl Fn() -> Instant,
) -> io::Result<()> {
    let mut last = Checkpoint::Idle;
    let mut since = now();
    loop {
        if let Some(status) = child.try_wait()? {
            let reason = format!("worker stopped ({status})");
            return match Checkpoint::read(file)? {
                Checkpoint::Finished if status.success() => Ok(()),
                Checkpoint::Running(_)
                    if report.is_none() || status.code() != Some(REPORTED_ERROR) =>
                {
                    recover(file, dir, report, &reason)
                }
                _ => Err(io::Error::other(reason)),
            };
        }
        let current = Checkpoint::read(file)?;
        if current != last {
            last = current;
            since = now();
        } else if matches!(current, Checkpoint::Running(_)) && now().duration_since(since) > limit {
            child.kill()?;
            child.wait()?;
            // Never attribute the timeout to a successor that raced the kill.
            if Checkpoint::read(file)? != current {
                return Err(io::Error::other("worker advanced during timeout"));
            }
            let reason = format!("watchdog stopped worker after {limit:?}");
            return recover(file, dir, report, &reason);
        }
        thread::sleep(TICK);
    }
}

fn recover(
    file: &mut File,
    dir: &Path,
    report: Option<(&str, Action)>,
    reason: &str,
) -> io::Result<()> {
    let mut bytes = Vec::new();
    file.seek(SeekFrom::Start(8))?;
    file.read_to_end(&mut bytes)?;
    let Frame { seed, name, input } = Frame::decode(&bytes)
        .filter(|frame| report.is_none_or(|(target, _)| frame.name == target))
        .ok_or_else(|| io::Error::other("invalid checkpoint frame"))?;
    let saved = match save(&dir.join(name), input) {
        Ok(path) => format!("input in {path}"),
        Err(error) => format!("could not save input: {error}"),
    };
    let message = format!("{name}: {reason}, {saved}");
    if let Some((target, command)) = report {
        let outcome = if seed {
            Outcome::Seeds
        } else {
            Outcome::Failed
        };
        outcome.terminal(command, target, &message);
    }
    Err(io::Error::other(message))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Seed, execution::check_seeds};

    #[test]
    fn frame_keeps_only_the_published_input() {
        let mut bytes = Vec::new();
        for seed in [false, true] {
            let frame = Frame {
                seed,
                name: "test_1",
                input: &[0, 42],
            };
            frame.encode(&mut bytes);
            for end in 0..bytes.len() {
                assert_eq!(Frame::decode(&bytes[..end]), None);
            }
            bytes.extend([1; 30]);
            assert_eq!(Frame::decode(&bytes), Some(frame));
            bytes[0] = 2;
            assert_eq!(Frame::decode(&bytes), None);
            bytes[0] = 0;
            bytes[9] = b'/';
            assert_eq!(Frame::decode(&bytes), None);
        }
    }

    #[test]
    fn seed_checkpoint_write_error_is_a_harness_error() {
        use crate::{coverage::Counters, execution::RunError, run::fuzz};

        let scratch = straumr_test_base::Scratch::new("read-only-checkpoint");
        let path = scratch.path().join("checkpoint");
        fs::write(&path, [0; 8]).unwrap();
        let mut watch = Watch {
            file: Some(File::open(path).unwrap()),
            ..Watch::default()
        };
        let target = Target {
            name: "unreachable",
            run: |_, _| panic!("entered without a checkpoint"),
            words: &[],
            seeds: || vec![Seed::new("first", [42], &["read"])],
            mutate: None,
        };
        let result = fuzz(
            &mut watch,
            scratch.path(),
            &target,
            Duration::ZERO,
            1,
            Counters::empty(),
            |_| {},
        );
        assert!(matches!(result, Err(RunError::Harness(_))));
    }

    // A fresh process per setting, as the dispatcher caches both success and failure.
    #[test]
    #[expect(
        clippy::print_stdout,
        reason = "confirm that the child checked the CPU mask"
    )]
    fn only_an_unset_mask_defaults_to_host() {
        const CASE: &str = "STRAUMR_FUZZ_MASK_CASE";
        if let Ok(case) = env::var(CASE) {
            match case.as_str() {
                "unset" => assert_eq!(cpu_mask().unwrap(), None),
                "invalid" => assert!(cpu_mask().unwrap_err().to_string().contains(CPU)),
                _ => assert_eq!(cpu_mask().unwrap(), Some(case.as_str())),
            }
            println!("checked mask");
            return;
        }
        let mut command = Command::new(env::current_exe().unwrap());
        command.args([
            "--exact",
            "watchdog::tests::only_an_unset_mask_defaults_to_host",
            "--nocapture",
        ]);
        let mut check = |case: &str, value: Option<&std::ffi::OsStr>| {
            command.env(CASE, case).env_remove(CPU);
            if let Some(value) = value {
                command.env(CPU, value);
            }
            let output = command.output().unwrap();
            assert!(
                output.status.success()
                    && String::from_utf8_lossy(&output.stdout).contains("checked mask"),
                "{case}: {output:?}"
            );
        };
        check("unset", None);
        check("invalid", Some("".as_ref()));
        check("invalid", Some("unknown".as_ref()));
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            check("invalid", Some(std::ffi::OsStr::from_bytes(b"host\xff")));
        }
        #[cfg(straumr_probe)]
        for mask in ["host", "haswell"] {
            check(mask, Some(mask.as_ref()));
        }
    }

    /// Each writes down what it was given, one after the other, and none follows one that fails.
    #[test]
    fn every_cpu_has_a_worker_of_its_own() {
        const TEST: &str = "watchdog::tests::every_cpu_has_a_worker_of_its_own";
        const ROOT: &str = "STRAUMR_CPU_TEST_ROOT";
        let run = |root: &Path, cpus: &[&str]| {
            supervise(root, &["--exact", TEST], cpus, None, |watch| {
                let mut log = File::options()
                    .append(true)
                    .create(true)
                    .open(root.join("log"))?;
                let part = watch.part;
                let label = env::var(CPU).unwrap();
                #[cfg(straumr_probe)]
                assert_eq!(label, Part::cpu());
                writeln!(log, "{label} {}/{}", part.index, part.count)?;
                if label == "portable" {
                    return Err(io::Error::other("on purpose"));
                }
                Ok(())
            })
        };
        if let Some(root) = env::var_os(ROOT) {
            // Exercise the scheduler even in workspace builds without dispatch overrides.
            #[cfg(not(straumr_probe))]
            let labels = &["host", "sandybridge", "portable"][..];
            #[cfg(straumr_probe)]
            let labels = CPUS;
            let done = run(Path::new(&root), labels);
            // The worker of a test says how it went by its own exit alone.
            assert!(done.is_ok(), "{done:?}");
            return;
        }
        let root = straumr_test_base::Scratch::new("cpus");
        let mut command = Command::new(env::current_exe().unwrap());
        command.args(["--exact", TEST]).env(ROOT, root.path());
        let failed = command.env_remove(CPU).status().unwrap();
        assert!(!failed.success());
        let log = || fs::read_to_string(root.path().join("log")).unwrap();
        assert_eq!(log(), "host 0/3\nsandybridge 1/3\nportable 2/3\n");
        fs::remove_file(root.path().join("log")).unwrap();
        for explicit in ["host", "haswell"] {
            assert!(command.env(CPU, explicit).status().unwrap().success());
            assert_eq!(log(), format!("{explicit} 0/1\n"));
            fs::remove_file(root.path().join("log")).unwrap();
        }
        assert_eq!(Part::read("3/3"), None);
    }

    #[test]
    fn supervisor_death_releases_a_wedged_workers_lock() {
        use straumr_test_base::Scratch;
        use straumr_test_wait::{eventually, patience};

        const ROOT: &str = "STRAUMR_ORPHAN_TEST_ROOT";
        const TEST: &str = "watchdog::tests::supervisor_death_releases_a_wedged_workers_lock";
        if let Some(root) = env::var_os(ROOT) {
            let root = Path::new(&root);
            supervise(root, &["--exact", TEST], &[], None, |_| {
                let _guard = crate::corpus::guard(root)?;
                fs::write(root.join("locked"), [])?;
                // No checkpoint is active. Even a broken implementation
                // must eventually let the test worker go.
                // real-time: fail-safe for an orphan if the supervisor link breaks.
                thread::sleep(patience().saturating_mul(3));
                Ok(())
            })
            .unwrap();
            return;
        }

        let root = Scratch::new("supervisor-death");
        let root = root.path();
        let mut supervisor = Command::new(env::current_exe().unwrap())
            .args(["--exact", TEST])
            .env(ROOT, root)
            .spawn()
            .unwrap();
        eventually("worker to acquire the corpus lock", || {
            root.join("locked").exists()
        });
        let lock = File::options()
            .write(true)
            .open(root.join("corpus/.lock"))
            .unwrap();
        assert!(matches!(lock.try_lock(), Err(fs::TryLockError::WouldBlock)));
        supervisor.kill().unwrap();
        supervisor.wait().unwrap();
        eventually("worker to release the corpus lock", || {
            lock.try_lock().is_ok()
        });
        assert_eq!(fs::read_dir(root.join("artifacts")).unwrap().count(), 0);
    }

    #[test]
    fn wedged_seed_is_reaped_and_saved() {
        if env::var_os(WORKER).is_some() {
            let target = Target {
                name: "wedged",
                run: |input, marks| {
                    if input == [0, 42] {
                        loop {
                            thread::park();
                        }
                    }
                    marks.reached("read");
                },
                words: &[],
                seeds: || {
                    vec![
                        Seed::new("first", [1; 512], &["read"]),
                        Seed::new("stuck", [0, 42], &[]),
                    ]
                },
                mutate: None,
            };
            supervise(Path::new("."), &[], &[], None, |watch| {
                check_seeds(watch, &target, &target.checked_seeds()?)?;
                Ok(())
            })
            .unwrap();
            return;
        }
        let root = straumr_test_base::Scratch::new("watchdog");
        let mut command = Command::new(env::current_exe().unwrap());
        command.args([
            "--exact",
            "watchdog::tests::wedged_seed_is_reaped_and_saved",
        ]);
        let error =
            launch(root.path(), &mut command, None, Duration::from_millis(100)).unwrap_err();
        assert!(
            error.to_string().contains("watchdog stopped worker"),
            "{error}"
        );
        let dir = root.path().join("artifacts");
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        let path = fs::read_dir(dir.join("wedged"))
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        assert_eq!(fs::read(path).unwrap(), [0, 42]);
    }
}
