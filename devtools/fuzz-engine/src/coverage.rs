//! The counters that the compiler puts into every instrumented module. All that touches them is here.

// These are whole-build edges. The caller crate can instantiate a
// generic reader from another crate. Filtering out harness crates at
// compilation would lose those edges too, along with the oracle edges.
use std::{
    ptr,
    sync::{Mutex, PoisonError},
};

/// The counters of each module, as start and length.
static MODULES: Mutex<Vec<(usize, usize)>> = Mutex::new(Vec::new());

#[unsafe(no_mangle)]
extern "C" fn __sanitizer_cov_8bit_counters_init(start: *mut u8, end: *mut u8) {
    let module = (start as usize, end as usize - start as usize);
    let mut modules = MODULES.lock().unwrap();
    if module.1 > 0 && !modules.contains(&module) {
        modules.push(module);
    }
}

// The coverage CLI runs alone in its process. Registration's mutex cannot
// stop instrumentation in a detached thread. Refuse counter access if a
// target or its executor has left another task running.
// No target starts threads today. On Linux a join can return before
// /proc/self/task drops the exiting thread, so even a target that joins
// every thread could occasionally trip this check.
fn quiescent() {
    #[cfg(all(target_os = "linux", not(test)))]
    {
        let mut threads = std::fs::read_dir("/proc/self/task").expect("read coverage tasks");
        threads
            .next()
            .expect("coverage thread")
            .expect("read coverage thread");
        assert!(
            threads.next().is_none(),
            "coverage requires all workers joined"
        );
    }
}

fn clear(modules: &[(usize, usize)]) {
    for &(start, len) in modules {
        // SAFETY: LLVM gave this range of writable, static counters. Its increments in this
        // thread come before or after the call, and there are none in others: targets
        // join their threads before they return.
        unsafe { ptr::write_bytes(start as *mut u8, 0, len) };
    }
}

/// Copies the counters of all modules into `copy`, one after the other. They are only ever
/// read from there, since this crate is instrumented too and counts while it reads.
fn snapshot(modules: &[(usize, usize)], copy: &mut [u8]) {
    let mut rest = copy;
    for &(start, len) in modules {
        let (part, after) = rest.split_at_mut(len);
        // SAFETY: as in `clear`, and `part` is `len` bytes of another allocation.
        unsafe { ptr::copy_nonoverlapping(start as *const u8, part.as_mut_ptr(), len) };
        rest = after;
    }
}

/// Every edge that was visited, and how often in orders of magnitude. Nearly all counters
/// are zero, so they are passed over eight at a time.
pub(crate) fn hits(counts: &[u8], mut each: impl FnMut(usize, u8)) {
    for (chunk, eight) in counts.chunks(8).enumerate() {
        if let Ok(eight) = eight.try_into()
            && u64::from_ne_bytes(eight) == 0
        {
            continue;
        }
        for (i, &count) in eight.iter().enumerate() {
            if count != 0 {
                each(chunk * 8 + i, bucket(count));
            }
        }
    }
}

/// Orders of magnitude of a count, one bit each.
fn bucket(count: u8) -> u8 {
    match count {
        0 => 0,
        1 => 1,
        2 => 2,
        3 => 4,
        4..=7 => 8,
        8..=15 => 16,
        16..=31 => 32,
        32..=127 => 64,
        _ => 128,
    }
}

/// The counters of this process. A build without any still runs what needs none: the seeds and
/// the replay of a file.
pub(crate) struct Counters {
    modules: Vec<(usize, usize)>,
    copy: Vec<u8>,
}

impl Counters {
    #[cfg(test)]
    pub(crate) fn empty() -> Self {
        Self {
            modules: vec![],
            copy: vec![],
        }
    }

    pub(crate) fn new() -> std::io::Result<Self> {
        let modules = MODULES
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if modules.is_empty() {
            return Err(std::io::Error::other(
                "coverage requires x86_64 Linux with glibc: start the run from the fuzz package's own directory",
            ));
        }
        let edges = modules.iter().map(|module| module.1).sum();
        Ok(Self {
            modules,
            copy: vec![0; edges],
        })
    }

    pub(crate) fn edges(&self) -> usize {
        self.copy.len()
    }

    /// Runs one input, and gives what it counted. After a failure there is nothing to look at: a
    /// target that has panicked may not have joined its threads, and they would count on. So
    /// the counters are not read then, and nothing may be run or cleared after it either.
    pub(crate) fn around<T, E>(
        &mut self,
        run: impl FnOnce() -> Result<T, E>,
    ) -> Result<(T, &[u8]), E> {
        quiescent();
        clear(&self.modules);
        let result = run()?;
        quiescent();
        snapshot(&self.modules, &mut self.copy);
        Ok((result, &self.copy))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Modules of any length, at any address, keep their edges in order, and those that are
    /// passed over eight at a time are the ones that nothing visited.
    #[test]
    fn a_snapshot_has_every_counter_of_every_module() {
        let mut memory: Vec<u8> = (0..=255).chain([0; 40]).chain([1, 0, 255]).collect();
        let start = memory.as_mut_ptr() as usize;
        let len = memory.len();
        for cut in [1, 3, 8, 13, 200, len - 1] {
            let modules = [(start, cut), (start + cut, len - cut)];
            let mut copy = vec![9; len];
            snapshot(&modules, &mut copy);
            assert_eq!(copy, memory, "{cut}");
            for from in 0..9 {
                let mut found = Vec::new();
                hits(&copy[from..], |edge, bit| found.push((edge, bit)));
                let one_by_one: Vec<_> = copy[from..]
                    .iter()
                    .enumerate()
                    .filter(|&(_, &count)| count != 0)
                    .map(|(edge, &count)| (edge, bucket(count)))
                    .collect();
                assert_eq!(found, one_by_one, "{from}");
            }
        }
        clear(&[(start, 5), (start + 5, len - 6)]);
        assert_eq!(memory.iter().filter(|&&count| count != 0).count(), 1);
        assert_eq!(memory.last(), Some(&255));
    }

    #[test]
    fn a_failure_leaves_the_counters_alone() {
        let mut memory = [1u8; 4];
        let mut counters = Counters {
            modules: vec![(memory.as_mut_ptr() as usize, memory.len())],
            copy: vec![9; 4],
        };
        assert_eq!(counters.around(|| Ok::<_, ()>(5)), Ok((5, &[0; 4][..])));
        counters.copy.fill(9);
        assert_eq!(counters.around(|| Err::<(), _>("failed")), Err("failed"));
        assert_eq!(counters.copy, [9; 4]);
    }
}
