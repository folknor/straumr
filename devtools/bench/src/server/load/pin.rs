//! Which CPUs each side runs on. The server has the first `cores` whole cores and
//! the load generator the second half of all there are, whatever `cores` is: so
//! neither takes time from the other, and a sweep over `cores` leaves the
//! generator as it was.

use crate::common::Failure;
use rustix::thread::{CpuSet, sched_getaffinity, sched_setaffinity};

pub struct Split {
    pub server: Vec<usize>,
    pub generator: Vec<usize>,
    pub partial: Vec<usize>,
}

impl Split {
    pub fn new(cores: usize) -> Result<Self, Failure> {
        let allowed = sched_getaffinity(None).map_err(|e| format!("CPU affinity: {e}"))?;
        let cpus = (0..CpuSet::MAX_CPU)
            .filter(|&cpu| allowed.is_set(cpu))
            .collect::<Vec<_>>();
        Self::plan(cores, &cpus, |cpu| {
            let path = format!("/sys/devices/system/cpu/cpu{cpu}/topology/thread_siblings_list");
            std::fs::read_to_string(&path).map_err(|e| format!("{path}: {e}").into())
        })
    }

    fn plan(
        cores: usize,
        allowed: &[usize],
        topology: impl Fn(usize) -> Result<String, Failure>,
    ) -> Result<Self, Failure> {
        let mut groups = Vec::new();
        let mut partial = Vec::new();
        let mut seen = std::collections::BTreeSet::new();
        for &cpu in allowed {
            if seen.contains(&cpu) {
                continue;
            }
            let siblings = parse(topology(cpu)?.trim())?;
            if !siblings.contains(&cpu) || siblings.iter().any(|s| !seen.insert(*s)) {
                return Err(format!("inconsistent topology for CPU {cpu}").into());
            }
            if siblings.iter().all(|s| allowed.contains(s)) {
                groups.push(siblings);
            } else {
                partial.extend(siblings.into_iter().filter(|s| allowed.contains(s)));
            }
        }
        let half = groups.len() / 2;
        if cores == 0 || cores > half {
            return Err(format!(
                "--cores {cores}: this host has {} complete cores, of which the server can have 1 to {half}",
                groups.len()
            ).into());
        }
        let cpus = |groups: &[Vec<usize>]| groups.concat();
        let (first, second) = groups.split_at(groups.len() - half);
        Ok(Self {
            server: cpus(first.get(..cores).unwrap_or_default()),
            generator: cpus(second),
            partial,
        })
    }
}

/// `0,12,1,13`, as the generator is told and the report says.
pub fn list(cpus: &[usize]) -> String {
    let cpus: Vec<_> = cpus.iter().map(ToString::to_string).collect();
    cpus.join(",")
}

pub fn parse(list: &str) -> Result<Vec<usize>, Failure> {
    let index = |text: &str| {
        text.parse::<usize>()
            .ok()
            .filter(|&cpu| cpu < CpuSet::MAX_CPU)
            .ok_or_else(|| format!("invalid CPU {text:?}"))
    };
    let mut cpus = Vec::new();
    for item in list.split(',') {
        let (first, last) = item.split_once('-').unwrap_or((item, item));
        let (first, last) = (index(first)?, index(last)?);
        if last < first {
            return Err(format!("reversed CPU range {item}").into());
        }
        for cpu in first..=last {
            if cpus.contains(&cpu) {
                return Err(format!("repeated CPU {cpu}").into());
            }
            cpus.push(cpu);
        }
    }
    Ok(cpus)
}

/// For this thread and every one it starts from here on.
pub fn to(cpus: &[usize]) -> Result<(), Failure> {
    let mut set = CpuSet::new();
    for &cpu in cpus {
        if cpu >= CpuSet::MAX_CPU {
            return Err(format!("CPU {cpu} exceeds the affinity mask").into());
        }
        set.set(cpu);
    }
    sched_setaffinity(None, &set).map_err(|e| format!("setting the CPU affinity: {e}"))?;
    let actual = sched_getaffinity(None).map_err(|e| format!("reading CPU affinity: {e}"))?;
    if (0..CpuSet::MAX_CPU).any(|cpu| actual.is_set(cpu) != set.is_set(cpu)) {
        return Err(format!("could not pin to CPUs {}", list(cpus)).into());
    }
    Ok(())
}

#[test]
fn affinity_uses_only_whole_cores() {
    let plan = Split::plan(1, &[0, 1, 4, 6, 9, 10, 11], |cpu| {
        Ok(match cpu {
            0 => "0-1",
            4 => "4,7",
            6 => "6,9",
            10 => "10-11",
            _ => unreachable!(),
        }
        .to_owned())
    })
    .unwrap();
    assert_eq!(plan.server, [0, 1]);
    assert_eq!(plan.partial, [4]);
    assert_eq!(plan.generator, [10, 11]);
    assert!(parse(&CpuSet::MAX_CPU.to_string()).is_err());
    assert!(parse("1-0").is_err());
    assert!(parse("1,1").is_err());
}
