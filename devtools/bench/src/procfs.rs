//! Process counters and units sampled outside measurement windows.
use crate::common::Failure;
#[cfg(target_os = "linux")]
use crate::common::Outcome;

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
