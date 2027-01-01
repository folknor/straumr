//! Process counters and units sampled outside measurement windows.
use crate::common::Failure;
#[cfg(target_os = "linux")]
use crate::common::Outcome;

/// How many live threads of this process are named (`comm`) `name`. A count
/// only: CPU time and context switches over the window come from the
/// sidecar's window phase, not from the instrument.
pub fn threads_named(name: &str) -> Result<u64, Failure> {
    count_threads(|comm| comm == name.as_bytes())
}

// Linux truncates the numeric suffix of long thread names.
pub fn threads_with_prefix(prefix: &str) -> Result<u64, Failure> {
    count_threads(|comm| comm.starts_with(prefix.as_bytes()))
}

pub fn threads() -> Result<u64, Failure> {
    count_threads(|_| true)
}

fn count_threads(matches: impl Fn(&[u8]) -> bool) -> Result<u64, Failure> {
    straumr_test_support_unobserved::count_threads(matches)
        .map(|count| count as u64)
        .map_err(|error| crate::common::Class::Unavailable.error(error))
}

/// Resident memory of this process in KiB.
pub fn resident_kib() -> Result<usize, Failure> {
    usize::try_from(status_kib("VmRSS:")?).map_err(|e| e.to_string().into())
}

pub fn task_file(dir: &std::path::Path, field: &str) -> Result<Option<String>, Failure> {
    let path = dir.join(field);
    match std::fs::read_to_string(&path) {
        Ok(value) => Ok(Some(value)),
        Err(e)
            if (e.kind() == std::io::ErrorKind::NotFound || e.raw_os_error() == Some(3))
                && matches!(dir.try_exists(), Ok(false)) =>
        {
            Ok(None)
        }
        Err(e) => Err(crate::common::Class::Unavailable.error(format!("{}: {e}", path.display()))),
    }
}

pub fn kib(status: &str, field: &str) -> Result<u64, Failure> {
    let mut fields = status
        .lines()
        .find_map(|line| line.strip_prefix(field))
        .ok_or_else(|| format!("no {field}"))?
        .split_whitespace();
    match (fields.next(), fields.next(), fields.next()) {
        (Some(value), Some("kB"), None) => {
            value.parse().map_err(|e| format!("{field}: {e}").into())
        }
        _ => Err(format!("invalid KiB field {field}").into()),
    }
}

pub fn status_kib(field: &str) -> Result<u64, Failure> {
    let status = std::fs::read_to_string("/proc/self/status")
        .map_err(|e| crate::common::Class::Unavailable.error(format!("status: {e}")))?;
    kib(&status, field)
}

#[cfg(target_os = "linux")]
pub fn peak_kib() -> Result<u64, Failure> {
    status_kib("VmHWM:")
}

#[cfg(target_os = "linux")]
pub fn reset_peak() -> Outcome {
    std::fs::write("/proc/self/clear_refs", "5")
        .map_err(|e| crate::common::Class::Unavailable.error(format!("clear_refs: {e}")))
}

/// Clock ticks in a second, as the kernel tells every process.
pub fn tick_rate() -> Result<f64, Failure> {
    let words = std::fs::read("/proc/self/auxv")
        .map_err(|e| crate::common::Class::Unavailable.error(format!("auxv: {e}")))?;
    parse_rate(&words)
}

fn parse_rate(words: &[u8]) -> Result<f64, Failure> {
    const AT_CLKTCK: usize = 17;
    const WORD: usize = size_of::<usize>();
    if !words.len().is_multiple_of(2 * WORD) {
        return Err("truncated auxv".to_owned().into());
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
        .ok_or_else(|| {
            "the kernel does not say how long a tick is"
                .to_owned()
                .into()
        })
}

/// CPU time of this process in clock ticks (the duration depends on the host).
pub fn cpu_ticks() -> Result<u64, Failure> {
    let stat = std::fs::read_to_string("/proc/self/stat")
        .map_err(|e| crate::common::Class::Unavailable.error(e))?;
    Ok(stat_sample(&stat)?.1)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Task {
    id: u32,
    started: u64,
}

fn stat_sample(stat: &str) -> Result<(Task, u64), Failure> {
    let (pid, tail) = stat.split_once(" (").ok_or("missing stat name")?;
    let id = pid.parse::<u32>().map_err(|e| format!("stat pid: {e}"))?;
    let (_, fields) = tail.rsplit_once(") ").ok_or("unterminated stat name")?;
    let ticks = |field| -> Result<u64, Failure> {
        let text = fields.split_whitespace().nth(field).ok_or("a short stat")?;
        text.parse()
            .map_err(|e| format!("stat {text:?}: {e}").into())
    };
    let total = ticks(11)?
        .checked_add(ticks(12)?)
        .ok_or_else(|| "stat tick overflow".to_owned())?;
    Ok((
        Task {
            id,
            started: ticks(19)?,
        },
        total,
    ))
}

fn sample(path: &std::path::Path) -> Result<Option<(Task, u64)>, Failure> {
    task_file(path, "stat")?
        .as_deref()
        .map(stat_sample)
        .transpose()
}

/// Bracket status with stat so a recycled task id cannot join two threads.
fn switches_at(path: &std::path::Path) -> Result<Option<(Task, u64)>, Failure> {
    for _ in 0..3 {
        let Some((before, _)) = sample(path)? else {
            return Ok(None);
        };
        let Some(status) = task_file(path, "status")? else {
            return Ok(None);
        };
        let Some((after, _)) = sample(path)? else {
            return Ok(None);
        };
        if before == after {
            let n = status
                .lines()
                .find_map(|s| s.strip_prefix("voluntary_ctxt_switches:"))
                .and_then(|s| s.trim().parse().ok())
                .ok_or("invalid task switch count")?;
            return Ok(Some((after, n)));
        }
    }
    Err(crate::common::Class::Void.error("thread changed during every sample"))
}

fn tasks<T: FromIterator<(Task, V)>, V>(
    read: impl Fn(&std::path::Path) -> Result<Option<(Task, V)>, Failure>,
) -> Result<T, Failure> {
    std::fs::read_dir("/proc/self/task")
        .map_err(|e| crate::common::Class::Unavailable.error(e))?
        .filter_map(|entry| {
            entry
                .map_err(|e| crate::common::Class::Unavailable.error(e))
                .and_then(|task| read(&task.path()))
                .transpose()
        })
        .collect()
}
pub fn switches() -> Result<std::collections::BTreeMap<Task, u64>, Failure> {
    tasks(switches_at)
}
pub fn thread_seconds() -> Result<std::collections::HashMap<Task, f64>, Failure> {
    let rate = tick_rate()?;
    tasks(|path| Ok(sample(path)?.map(|(id, ticks)| (id, ticks as f64 / rate))))
}

#[test]
fn disappearance_requires_a_missing_task_directory() {
    let dir = straumr_test_support::Scratch::new("task");
    assert_eq!(switches_at(&dir.path().join("gone")).unwrap(), None);
    assert!(switches_at(dir.path()).is_err());
    std::fs::write(
        dir.path().join("stat"),
        "17 (name ) more) S 1 2 3 4 5 6 7 8 9 10 100 400 13 14 15 16 17 18 42",
    )
    .unwrap();
    assert!(switches_at(dir.path()).is_err());
    let status = dir.path().join("status");
    std::fs::write(&status, "voluntary_ctxt_switches: x").unwrap();
    assert!(switches_at(dir.path()).is_err());
    std::fs::write(status, "voluntary_ctxt_switches: 9").unwrap();
    assert_eq!(
        switches_at(dir.path()).unwrap(),
        Some((
            Task {
                id: 17,
                started: 42
            },
            9
        ))
    );
}

#[test]
fn cpu_and_memory_units() {
    let rate: Vec<_> = [17usize, 250, 0, 0]
        .into_iter()
        .flat_map(usize::to_ne_bytes)
        .collect();
    let stat = "17 (name ) more) S 1 2 3 4 5 6 7 8 9 10 100 400 13 14 15 16 17 18 42";
    assert_eq!(
        stat_sample(stat).unwrap().1 as f64 / parse_rate(&rate).unwrap(),
        2.0
    );
    assert!(stat_sample(&stat.replace(')', "")).is_err());
    assert!(parse_rate(&[]).is_err());
    assert!(kib("VmRSS: 42 B", "VmRSS:").is_err());
    assert_eq!(kib("VmRSS: 42 kB", "VmRSS:").unwrap(), 42);
}

/// Resident memory in KiB, all of it and what is no file's.
#[derive(Clone, Copy)]
pub struct Resident {
    pub all: u64,
    pub anonymous: u64,
}

impl Resident {
    pub fn now() -> Result<Self, Failure> {
        let status = std::fs::read_to_string("/proc/self/status")
            .map_err(|e| crate::common::Class::Unavailable.error(e))?;
        let field = |name| kib(&status, name);
        Ok(Self {
            all: field("VmRSS:")?,
            anonymous: field("RssAnon:")?,
        })
    }
}
