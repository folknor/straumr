//! A small coverage-guided fuzzer: mutate an input from the corpus, run it,
//! and keep it when it reached an edge, or an order of magnitude of visits to
//! one, that no input did before. The counters are LLVM's (see a fuzz
//! package's `.cargo/config.toml`); every instrumented module hands its own
//! to `__sanitizer_cov_8bit_counters_init` before `main`.
//!
//! Shared by every fuzz package in the tree: libFuzzer and honggfuzz are
//! C and C++, so this does their part in Rust. [`main`] is the command line
//! each package's binary hands its targets to. Run `minimise TARGET` with
//! the same instrumented binary to prune redundant files in corpus/TARGET.
//! Leave that directory idle during the pass. Only the observed edge buckets
//! of disk inputs count, and all files are replayed before deletion starts.

use std::{
    collections::hash_map::RandomState,
    fs,
    hash::BuildHasher,
    panic::{AssertUnwindSafe, catch_unwind},
    path::Path,
    sync::{
        Mutex,
        atomic::{AtomicU8, Ordering},
    },
    time::{Duration, Instant},
};

/// Maximum byte length produced by mutation.
pub const MAX_INPUT: usize = 4096;
/// A target taking longer than this fails the run.
pub const INPUT_LIMIT: Duration = Duration::from_secs(5);
/// Longest CLI run per target, in seconds.
pub const MAX_SECONDS: u64 = 120;
const REPORT_INTERVAL: Duration = Duration::from_secs(60);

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

/// Every module's counters. Targets must join all instrumented
/// workers before returning. LLVM increments these bytes non-atomically, so
/// even atomic reads cannot race safely with a worker's increments.
fn counters(modules: &[(usize, usize)], mut each: impl FnMut(usize, &AtomicU8)) {
    let mut index = 0;
    for &(start, len) in modules {
        for offset in 0..len {
            // SAFETY: LLVM gave this range of writable, static counters, and
            // nothing else refers to it while this runs.
            each(index, unsafe {
                AtomicU8::from_ptr((start + offset) as *mut u8)
            });
            index += 1;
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

/// xorshift64*.
struct Rng(u64);

impl Rng {
    fn from_seed(seed: u64) -> Self {
        // Xorshift has one fewer usable state than there are seeds.
        Self(if seed == 0 { u64::MAX } else { seed })
    }

    fn next_word(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    pub fn below(&mut self, n: usize) -> usize {
        ((self.next_word() >> 33) as usize) % n.max(1)
    }
}

const BYTES: [u8; 16] = [
    0, 1, 2, 8, 9, 10, 125, 126, 127, 128, 0x81, 0x82, 0x88, 0x89, 0xFE, 0xFF,
];

fn mutate(input: &mut Vec<u8>, other: &[u8], words: &[&[u8]], rng: &mut Rng) {
    for _ in 0..1 + rng.below(6) {
        let at = rng.below(input.len() + 1);
        let here = input.get(at).copied();
        match (rng.below(9), here) {
            (0, Some(b)) => input[at] = b ^ (1 << rng.below(8)),
            (1, Some(_)) => input[at] = BYTES[rng.below(BYTES.len())],
            (2, Some(_)) => input[at] = rng.next_word().to_le_bytes()[0],
            (3, Some(b)) => {
                // `below(9)` is under 9, so the byte is the whole value.
                input[at] = b
                    .wrapping_add(rng.below(9).to_le_bytes()[0])
                    .wrapping_sub(4);
            }
            (4, Some(_)) => {
                let n = 1 + rng.below((input.len() - at).min(64));
                drop(input.drain(at..at + n));
            }
            (5, Some(_)) => {
                let n = 1 + rng.below((input.len() - at).min(64));
                let piece = input[at..at + n].to_vec();
                let to = rng.below(input.len() + 1);
                drop(input.splice(to..to, piece));
            }
            (6, _) if !words.is_empty() => {
                let word = words[rng.below(words.len())];
                drop(input.splice(at..at, word.iter().copied()));
            }
            (7, _) if !other.is_empty() => {
                let from = rng.below(other.len());
                let n = 1 + rng.below(other.len() - from);
                drop(input.splice(at..at, other[from..from + n].iter().copied()));
            }
            _ => {
                let byte = rng.next_word().to_le_bytes()[0];
                input.insert(at, byte);
            }
        }
    }
    input.truncate(MAX_INPUT);
}

fn save(directory: &Path, input: &[u8]) -> std::io::Result<String> {
    fs::create_dir_all(directory)?;
    let hash = input.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, &b| {
        (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
    });
    let path = directory.join(format!("{hash:016x}"));
    fs::write(&path, input)?;
    Ok(path.display().to_string())
}

fn coverage() -> Vec<(usize, usize)> {
    let modules = MODULES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    assert!(
        !modules.is_empty(),
        "coverage requires x86_64 Linux with glibc: start the run from the fuzz package's own directory"
    );
    modules
}

// Drop larger files first when all their edge buckets still have witnesses.
// This yields an inclusion-minimal cover. Finding a minimum cover is exponential.
fn redundant(features: &[Vec<(usize, u8)>], edges: usize) -> Vec<usize> {
    let mut counts = vec![[0usize; 8]; edges];
    for &(edge, bit) in features.iter().flatten() {
        counts[edge][bit.trailing_zeros() as usize] += 1;
    }
    let mut remove = Vec::new();
    for (index, hits) in features.iter().enumerate() {
        if hits
            .iter()
            .all(|&(edge, bit)| counts[edge][bit.trailing_zeros() as usize] > 1)
        {
            for &(edge, bit) in hits {
                counts[edge][bit.trailing_zeros() as usize] -= 1;
            }
            remove.push(index);
        }
    }
    remove
}

fn minimise(root: &Path, name: &str, target: fn(&[u8])) -> std::io::Result<()> {
    let modules = coverage();
    let files = inputs(&root.join("corpus").join(name))?;
    let mut features = Vec::new();
    let mut sizes = Vec::new();
    for file in &files {
        let input = fs::read(file.path())?;
        sizes.push(input.len());
        counters(&modules, |_, c| c.store(0, Ordering::Relaxed));
        let start = Instant::now();
        target(&input);
        if start.elapsed() > INPUT_LIMIT {
            return Err(std::io::Error::other(format!(
                "slow input: {:?}",
                file.path()
            )));
        }
        let mut hits = Vec::new();
        counters(&modules, |edge, c| {
            let bit = bucket(c.load(Ordering::Relaxed));
            if bit != 0 {
                hits.push((edge, bit));
            }
        });
        features.push(hits);
    }
    let edges = modules.iter().map(|m| m.1).sum();
    let mut order: Vec<_> = (0..files.len()).collect();
    order.sort_by_key(|&i| std::cmp::Reverse(sizes[i]));
    let sorted: Vec<_> = order
        .iter()
        .map(|&i| std::mem::take(&mut features[i]))
        .collect();
    let remove = redundant(&sorted, edges);
    for &i in &remove {
        fs::remove_file(files[order[i]].path())?;
    }
    println!("{name}: removed {} of {} inputs", remove.len(), files.len());
    Ok(())
}

/// Runs `target` for `time`. The corpus is read from and added to
/// `corpus/NAME`; an input that panics goes to `artifacts/NAME`. Returns
/// whether none did.
fn fuzz(
    root: &Path,
    name: &str,
    target: fn(&[u8]),
    seeds: &[Vec<u8>],
    words: &[&[u8]],
    time: Duration,
    seed: u64,
) -> std::io::Result<bool> {
    let modules = coverage();
    let edges: usize = modules.iter().map(|m| m.1).sum();
    let corpus_dir = root.join("corpus").join(name);
    let mut queue: Vec<Vec<u8>> = vec![Vec::new()];
    queue.extend(seeds.iter().cloned());
    for entry in inputs(&corpus_dir)? {
        queue.push(fs::read(entry.path())?);
    }
    let initial = queue.len();
    let mut rng = Rng::from_seed(seed);
    let mut corpus: Vec<Vec<u8>> = Vec::new();
    let mut seen = vec![0u8; edges];
    let start = Instant::now();
    let mut report = start;
    let mut runs = 0u64;
    while start.elapsed() < time {
        let fresh = queue.pop();
        let given = fresh.is_some();
        let input = fresh.unwrap_or_else(|| {
            // The newer half gets more of the turns.
            let pick = |rng: &mut Rng| {
                let from = if rng.below(2) == 0 {
                    corpus.len() / 2
                } else {
                    0
                };
                from + rng.below(corpus.len() - from)
            };
            let mut input = corpus[pick(&mut rng)].clone();
            let other = pick(&mut rng);
            mutate(&mut input, &corpus[other], words, &mut rng);
            input
        });
        counters(&modules, |_, c| c.store(0, Ordering::Relaxed));
        let began = Instant::now();
        let result = catch_unwind(AssertUnwindSafe(|| target(&input)));
        let took = began.elapsed();
        runs += 1;
        if result.is_err() || took > INPUT_LIMIT {
            let path = save(&root.join("artifacts").join(name), &input)?;
            println!("{name}: FAILED after {runs} runs ({took:?}), input in {path}");
            return Ok(false);
        }
        let mut new = false;
        counters(&modules, |i, c| {
            let b = bucket(c.load(Ordering::Relaxed));
            if b & !seen[i] != 0 {
                seen[i] |= b;
                new = true;
            }
        });
        if new {
            if !given {
                let _ = save(&corpus_dir, &input)?;
            }
            corpus.push(input);
        } else if corpus.is_empty() {
            corpus.push(input);
        }
        if report.elapsed() > REPORT_INTERVAL {
            report = Instant::now();
            let reached = seen.iter().filter(|&&b| b != 0).count();
            println!(
                "{name}: {runs} runs, {} inputs, {reached} edges",
                corpus.len()
            );
        }
    }
    let reached = seen.iter().filter(|&&b| b != 0).count();
    let status = run_status(initial, queue.len(), runs);
    println!(
        "{name}: {status}, {runs} runs in {:?}, {} inputs, {reached} of {edges} edges",
        start.elapsed(),
        corpus.len()
    );
    Ok(true)
}

/// The empty input and built-in seeds follow the disk corpus in replay order.
fn run_status(initial: usize, left: usize, runs: u64) -> String {
    if runs <= initial as u64 {
        format!("time expired, {left} of {initial} initial inputs left, no mutations")
    } else {
        "passed".to_owned()
    }
}

/// A target: its name, the function that must not panic on any input, the
/// words mutation splices in, and one seed input.
pub type Target = (
    &'static str,
    fn(&[u8]),
    &'static [&'static [u8]],
    &'static [u8],
);

fn inputs(directory: &Path) -> std::io::Result<Vec<fs::DirEntry>> {
    let entries = match fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut files = entries.collect::<std::io::Result<Vec<_>>>()?;
    files.sort_by_key(fs::DirEntry::file_name);
    Ok(files)
}

/// Replay each built-in seed and committed regression without coverage or mutation.
/// Save a reproducer as raw bytes in the package's `regressions/TARGET/`.
pub fn smoke(targets: &[Target], root: &Path) -> std::io::Result<()> {
    for &(name, target, _, seed) in targets {
        eprintln!("{name}: built-in seed");
        target(seed);
    }
    for directory in inputs(&root.join("regressions"))? {
        let name = directory.file_name();
        let Some(&(_, target, _, _)) = targets.iter().find(|entry| name == entry.0) else {
            return Err(std::io::Error::other(format!("unknown target {name:?}")));
        };
        for file in inputs(&directory.path())? {
            let path = file.path();
            eprintln!("replaying {}", path.display());
            target(&fs::read(path)?);
        }
    }
    Ok(())
}

/// Runs from the package root supplied by the caller for corpus and artifact paths.
/// `BINARY TARGET SECONDS [SEED]`, `BINARY minimise TARGET`, or
/// `BINARY replay TARGET FILE`.
pub fn main(targets: &[Target], root: &Path) -> std::io::Result<()> {
    use std::io;
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let find = |name: &str| {
        targets
            .iter()
            .find(|t| t.0 == name)
            .ok_or_else(|| io::Error::other(format!("no target {name}")))
    };
    let number = |s: &str| s.parse::<u64>().map_err(io::Error::other);
    match args[..] {
        ["--list"] => {
            for target in targets {
                println!("target:{}", target.0);
            }
            Ok(())
        }
        ["minimise", name] => minimise(root, name, find(name)?.1),
        ["replay", name, file] => {
            find(name)?.1(&fs::read(file)?);
            println!("{name}: passed");
            Ok(())
        }
        [name, seconds] | [name, seconds, _] => {
            let &(name, target, words, seed) = find(name)?;
            let seconds = number(seconds)?;
            if !(1..=MAX_SECONDS).contains(&seconds) {
                return Err(io::Error::other(format!(
                    "SECONDS must be between 1 and {MAX_SECONDS}"
                )));
            }
            let time = Duration::from_secs(seconds);
            let random = match args.get(2) {
                Some(value) => number(value)?,
                None => RandomState::new().hash_one(name),
            };
            eprintln!("{name}: seed={random}");
            if !fuzz(root, name, target, &[seed.to_vec()], words, time, random)? {
                std::process::exit(1);
            }
            Ok(())
        }
        _ => {
            println!("targets:");
            for t in targets {
                println!("  {}", t.0);
            }
            Err(io::Error::other(
                "usage: TARGET SECONDS [SEED] | minimise TARGET | replay TARGET FILE | --list",
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Rng, redundant, run_status};
    use std::collections::HashSet;

    #[test]
    fn keeps_one_witness_per_edge_and_bucket() {
        let hits = [
            vec![(0, 1), (1, 2)],
            vec![(0, 1)],
            vec![(1, 2)],
            vec![(1, 4)],
            vec![],
            vec![(0, 1)],
        ];
        assert_eq!(redundant(&hits, 2), [0, 1, 4]);
    }

    #[test]
    fn expiry_during_replay_or_on_its_last_input() {
        assert_eq!(
            run_status(4, 3, 1),
            "time expired, 3 of 4 initial inputs left, no mutations"
        );
        assert_eq!(
            run_status(4, 0, 4),
            "time expired, 0 of 4 initial inputs left, no mutations"
        );
        assert_eq!(run_status(4, 0, 5), "passed");
    }

    #[test]
    fn consecutive_seeds_give_distinct_nonzero_words() {
        let mut words = HashSet::new();
        for seed in 0..=100 {
            let word = Rng::from_seed(seed).next_word();
            assert_ne!(word, 0);
            assert!(words.insert(word), "duplicate at seed {seed}");
        }
    }
}
