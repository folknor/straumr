//! Which CPUs each side runs on. The server has the first `cores` whole cores and
//! the load generator the second half of all there are, whatever `cores` is: so
//! neither takes time from the other, and a sweep over `cores` leaves the
//! generator as it was.

use crate::common::Failure;
use rustix::thread::{CpuSet, sched_getaffinity, sched_setaffinity};

pub struct Split {
    pub server: Vec<usize>,
    pub generator: Vec<usize>,
}

impl Split {
    pub fn new(cores: usize) -> Result<Self, Failure> {
        let allowed = sched_getaffinity(None).map_err(|e| format!("CPU affinity: {e}"))?;
        // CPUs of one core stand together, cores in the order of their first.
        let mut groups: Vec<(String, Vec<usize>)> = Vec::new();
        for cpu in (0..CpuSet::MAX_CPU).filter(|&cpu| allowed.is_set(cpu)) {
            let path = format!("/sys/devices/system/cpu/cpu{cpu}/topology/thread_siblings_list");
            let core = std::fs::read_to_string(&path).map_err(|e| format!("{path}: {e}"))?;
            match groups.iter_mut().find(|(known, _)| *known == core) {
                Some((_, cpus)) => cpus.push(cpu),
                None => groups.push((core, vec![cpu])),
            }
        }
        let half = groups.len() / 2;
        if cores == 0 || cores > half {
            return Err(format!(
                "--cores {cores}: this host has {} cores, of which the server can have 1 to {half}",
                groups.len()
            ));
        }
        let cpus = |groups: &[(String, Vec<usize>)]| -> Vec<usize> {
            groups.iter().flat_map(|(_, cpus)| cpus.clone()).collect()
        };
        let (first, second) = groups.split_at(groups.len() - half);
        Ok(Self {
            server: cpus(first.get(..cores).unwrap_or_default()),
            generator: cpus(second),
        })
    }
}

/// `0,12,1,13`, as the generator is told and the report says.
pub fn list(cpus: &[usize]) -> String {
    let cpus: Vec<_> = cpus.iter().map(ToString::to_string).collect();
    cpus.join(",")
}

pub fn parse(list: &str) -> Result<Vec<usize>, Failure> {
    list.split(',')
        .map(|cpu| cpu.parse().map_err(|e| format!("CPU {cpu:?}: {e}")))
        .collect()
}

/// For this thread and every one it starts from here on.
pub fn to(cpus: &[usize]) -> Result<(), Failure> {
    let mut set = CpuSet::new();
    cpus.iter().for_each(|&cpu| set.set(cpu));
    sched_setaffinity(None, &set).map_err(|e| format!("setting the CPU affinity: {e}"))
}
