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
//!
//! A target that refuses every input at the door passes as well as one that reads them, and
//! edges do not tell the two apart. So a target says by [`Marks`] how far an input got, and
//! each [`Seed`] states the marks that it reaches. They are checked before every run and,
//! by [`smoke`], in the tests.

use std::{
    collections::{BTreeMap, BTreeSet, hash_map::RandomState},
    fs,
    hash::BuildHasher,
    panic::{AssertUnwindSafe, catch_unwind},
    path::Path,
    ptr,
    sync::Mutex,
    time::{Duration, Instant},
};

pub mod wire;

/// Maximum byte length produced by mutation.
pub const MAX_INPUT: usize = 4096;
/// A target taking longer than this fails the run.
pub const INPUT_LIMIT: Duration = Duration::from_secs(5);
/// Longest CLI run per target, in seconds.
pub const MAX_SECONDS: u64 = 120;
const REPORT_INTERVAL: Duration = Duration::from_secs(60);

/// What one input arrived at. A target reports a mark after it has checked what the mark
/// stands for, and only for something that a target reading nothing could not say.
#[derive(Debug, Default)]
pub struct Marks(BTreeSet<&'static str>);

impl Marks {
    /// The input got as far as `mark`. Twice is the same as once.
    pub fn reached(&mut self, mark: &'static str) {
        let _new = self.0.insert(mark);
    }
}

/// An input that a target is known to read, built in and the same in every run.
pub struct Seed {
    name: &'static str,
    input: Vec<u8>,
    reaches: &'static [&'static str],
}

impl Seed {
    /// `input` reaches the marks in `reaches`, all of them and no others. There can be none,
    /// for an input that is refused on purpose.
    pub fn new(
        name: &'static str,
        input: impl Into<Vec<u8>>,
        reaches: &'static [&'static str],
    ) -> Self {
        Self {
            name,
            input: input.into(),
            reaches,
        }
    }

    /// The marks it states.
    pub fn reaches(&self) -> &'static [&'static str] {
        self.reaches
    }
}

/// Changes an input in place. The second one is from the same corpus, to take pieces from.
pub type Mutate = fn(&mut Vec<u8>, &[u8], &mut Rng);

/// One property to run inputs against.
#[derive(Clone, Copy)]
pub struct Target {
    pub name: &'static str,
    /// Must not panic, whatever the input.
    pub run: fn(&[u8], &mut Marks),
    /// What mutation splices in.
    pub words: &'static [&'static [u8]],
    /// Every mark of the target is one that a seed states. An input that reaches another
    /// fails the run, so nobody adds a mark without an input that shows it.
    pub seeds: fn() -> Vec<Seed>,
    /// Makes about half of the inputs, for a format that changes to single bytes hardly ever
    /// leave readable.
    pub mutate: Option<Mutate>,
}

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
fn hits(counts: &[u8], mut each: impl FnMut(usize, u8)) {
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

/// xorshift64*.
pub struct Rng(u64);

impl Rng {
    pub fn from_seed(seed: u64) -> Self {
        // Xorshift has one fewer usable state than there are seeds.
        Self(if seed == 0 { u64::MAX } else { seed })
    }

    fn next_word(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    /// A number under `n`, or 0 if there is none.
    pub fn below(&mut self, n: usize) -> usize {
        ((self.next_word() >> 33) as usize) % n.max(1)
    }

    pub fn byte(&mut self) -> u8 {
        self.next_word().to_le_bytes()[0]
    }
}

const BYTES: [u8; 16] = [
    0, 1, 2, 8, 9, 10, 125, 126, 127, 128, 0x81, 0x82, 0x88, 0x89, 0xFE, 0xFF,
];

/// Changes `input` byte by byte, without a notion of what it is.
pub fn edit(input: &mut Vec<u8>, other: &[u8], words: &[&[u8]], rng: &mut Rng) {
    for _ in 0..1 + rng.below(6) {
        let at = rng.below(input.len() + 1);
        let here = input.get(at).copied();
        match (rng.below(9), here) {
            (0, Some(b)) => input[at] = b ^ (1 << rng.below(8)),
            (1, Some(_)) => input[at] = BYTES[rng.below(BYTES.len())],
            (2, Some(_)) => input[at] = rng.byte(),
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
                let byte = rng.byte();
                input.insert(at, byte);
            }
        }
    }
    input.truncate(MAX_INPUT);
}

/// One of the corpus, which is not empty. The newer half gets more of the turns.
fn pick<'a>(corpus: &'a [Vec<u8>], rng: &mut Rng) -> &'a [u8] {
    let from = if rng.below(2) == 0 {
        corpus.len() / 2
    } else {
        0
    };
    &corpus[from + rng.below(corpus.len() - from)]
}

/// A new input for `target` out of `input`.
fn mutated(target: &Target, input: &[u8], other: &[u8], rng: &mut Rng) -> Vec<u8> {
    let mut new = input.to_vec();
    if let Some(mutate) = target.mutate
        && rng.below(2) == 0
    {
        mutate(&mut new, other, rng);
        // Cut off it would be no better than what comes below.
        if new.len() <= MAX_INPUT && new != input {
            return new;
        }
        new = input.to_vec();
    }
    edit(&mut new, other, target.words, rng);
    // Edits can cancel one another or disappear when the result is truncated.
    // Even a run with time for only one mutation has to change its input.
    if new == input {
        if new.is_empty() {
            new.push(rng.byte());
        } else {
            let at = rng.below(new.len());
            new[at] ^= 1 << rng.below(8);
        }
    }
    new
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

fn marks_of(target: &Target, input: &[u8]) -> Result<BTreeSet<&'static str>, String> {
    let start = Instant::now();
    let mut marks = Marks::default();
    (target.run)(input, &mut marks);
    check_time(start.elapsed())?;
    Ok(marks.0)
}

fn check_time(took: Duration) -> Result<(), String> {
    if took > INPUT_LIMIT {
        return Err(format!("was too slow ({took:?})"));
    }
    Ok(())
}

/// Runs an input that is not a seed. Every mark of the target is one that a seed states, or
/// the target reports something that nobody has seen it do.
fn run_other(
    target: &Target,
    stated: &BTreeSet<&'static str>,
    input: &[u8],
) -> Result<BTreeSet<&'static str>, String> {
    let marks = marks_of(target, input)?;
    match marks.difference(stated).next() {
        Some(mark) => Err(format!("reached {mark:?}, which no seed states")),
        None => Ok(marks),
    }
}

/// Runs every seed of `target`, which has to reach what it states, and returns all the marks
/// that they state together.
fn check_seeds(target: &Target, seeds: &[Seed]) -> std::io::Result<BTreeSet<&'static str>> {
    let mut stated = BTreeSet::new();
    for seed in seeds {
        eprintln!("{}: seed {}", target.name, seed.name);
        let expected: BTreeSet<_> = seed.reaches.iter().copied().collect();
        let reached = marks_of(target, &seed.input).map_err(|failure| {
            std::io::Error::other(format!("{}: seed {} {failure}", target.name, seed.name))
        })?;
        if reached != expected {
            return Err(std::io::Error::other(format!(
                "{}: seed {} misses {:?} and reaches {:?} unexpectedly",
                target.name,
                seed.name,
                expected.difference(&reached).collect::<Vec<_>>(),
                reached.difference(&expected).collect::<Vec<_>>(),
            )));
        }
        stated.extend(expected);
    }
    if stated.is_empty() {
        return Err(std::io::Error::other(format!(
            "{}: no seed reaches anything",
            target.name
        )));
    }
    Ok(stated)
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

fn minimise(root: &Path, target: &Target) -> std::io::Result<()> {
    let name = target.name;
    let modules = coverage();
    let edges = modules.iter().map(|m| m.1).sum();
    let mut counts = vec![0; edges];
    let stated = check_seeds(target, &(target.seeds)())?;
    let files = inputs(&root.join("corpus").join(name))?;
    let mut features = Vec::new();
    let mut sizes = Vec::new();
    for file in &files {
        let input = fs::read(file.path())?;
        sizes.push(input.len());
        clear(&modules);
        let start = Instant::now();
        let result = run_other(target, &stated, &input);
        let took = start.elapsed();
        snapshot(&modules, &mut counts);
        if took > INPUT_LIMIT {
            return Err(std::io::Error::other(format!(
                "slow input: {:?}",
                file.path()
            )));
        }
        if let Err(failure) = result {
            let input = file.path();
            return Err(std::io::Error::other(format!("{input:?} {failure}")));
        }
        let mut seen = Vec::new();
        hits(&counts, |edge, bit| seen.push((edge, bit)));
        features.push(seen);
    }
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

/// Runs `target` for `time`, after its seeds. The corpus is read from and added to
/// `corpus/NAME`; an input that panics goes to `artifacts/NAME`. Returns
/// whether the run completed with at least one mutation and no failures.
fn fuzz(root: &Path, target: &Target, time: Duration, seed: u64) -> std::io::Result<bool> {
    let name = target.name;
    let modules = coverage();
    let edges: usize = modules.iter().map(|m| m.1).sum();
    let seeds = (target.seeds)();
    let stated = check_seeds(target, &seeds)?;
    let corpus_dir = root.join("corpus").join(name);
    let mut queue: Vec<Vec<u8>> = vec![Vec::new()];
    queue.extend(seeds.iter().map(|seed| seed.input.clone()));
    for entry in inputs(&corpus_dir)? {
        queue.push(fs::read(entry.path())?);
    }
    let initial = queue.len();
    let mut rng = Rng::from_seed(seed);
    let mut corpus: Vec<Vec<u8>> = Vec::new();
    let mut seen = vec![0u8; edges];
    let mut counts = vec![0u8; edges];
    // How many inputs that were made here, other than the seeds, reached each mark.
    let mut made: BTreeMap<&str, u64> = stated.iter().map(|&mark| (mark, 0)).collect();
    let start = Instant::now();
    let mut report = start;
    let mut runs = 0u64;
    while start.elapsed() < time {
        let fresh = queue.pop();
        let given = fresh.is_some();
        let input = fresh.unwrap_or_else(|| {
            // Every fourth one is made from a seed. What the corpus collects is new to the
            // counters and mostly broken in some way, and gets away from what is read whole.
            let seed = (!seeds.is_empty() && rng.below(4) == 0).then(|| rng.below(seeds.len()));
            let input = match seed {
                Some(seed) => &seeds[seed].input[..],
                None => pick(&corpus, &mut rng),
            };
            let other = pick(&corpus, &mut rng);
            mutated(target, input, other, &mut rng)
        });
        clear(&modules);
        let began = Instant::now();
        let result = catch_unwind(AssertUnwindSafe(|| run_other(target, &stated, &input)));
        let took = began.elapsed();
        snapshot(&modules, &mut counts);
        runs += 1;
        let failure = match &result {
            Err(_) => Some("panicked".to_owned()),
            Ok(_) if took > INPUT_LIMIT => Some("was too slow".to_owned()),
            Ok(result) => result.as_ref().err().cloned(),
        };
        if let Some(failure) = failure {
            let path = save(&root.join("artifacts").join(name), &input)?;
            println!(
                "{name}: FAILED after {runs} runs, the last {failure} ({took:?}), input in {path}"
            );
            return Ok(false);
        }
        if !given && !seeds.iter().any(|seed| seed.input == input) {
            for mark in result.into_iter().flatten().flatten() {
                *made.entry(mark).or_default() += 1;
            }
        }
        let mut new = false;
        hits(&counts, |edge, bit| {
            new |= bit & !seen[edge] != 0;
            seen[edge] |= bit;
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
    let outcome = run_status(initial, queue.len(), runs);
    let status = match &outcome {
        Ok(status) => *status,
        Err(expired) => expired.as_str(),
    };
    println!(
        "{name}: {status}, {runs} runs in {:?}, {} inputs, {reached} of {edges} edges",
        start.elapsed(),
        corpus.len()
    );
    let made: Vec<_> = made
        .iter()
        .map(|(mark, count)| format!("{mark} {count}"))
        .collect();
    println!("{name}: new inputs that reached {}", made.join(", "));
    Ok(outcome.is_ok())
}

/// The empty input and built-in seeds follow the disk corpus in replay order.
fn run_status(initial: usize, left: usize, runs: u64) -> Result<&'static str, String> {
    if runs <= initial as u64 {
        Err(format!(
            "time expired, {left} of {initial} initial inputs left, no mutations"
        ))
    } else {
        Ok("passed")
    }
}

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

// The CLI and the regression directories both identify a target by name alone.
fn check_targets(targets: &[Target]) -> std::io::Result<()> {
    if targets.is_empty() {
        return Err(std::io::Error::other("no fuzz targets"));
    }
    let mut names = BTreeSet::new();
    for target in targets {
        if !names.insert(target.name) {
            let name = target.name;
            return Err(std::io::Error::other(format!("duplicate target {name}")));
        }
    }
    Ok(())
}

/// Run the seeds of every target and replay each committed regression, without coverage or
/// mutation. Save a reproducer as raw bytes in the package's `regressions/TARGET/`. It states
/// no marks: what an object has to give is for a test of the crate that reads it.
pub fn smoke(targets: &[Target], root: &Path) -> std::io::Result<()> {
    check_targets(targets)?;
    let mut stated = BTreeMap::new();
    for target in targets {
        let _other = stated.insert(target.name, check_seeds(target, &(target.seeds)())?);
    }
    for directory in inputs(&root.join("regressions"))? {
        let name = directory.file_name();
        let Some(target) = targets.iter().find(|target| name == target.name) else {
            return Err(std::io::Error::other(format!("unknown target {name:?}")));
        };
        for file in inputs(&directory.path())? {
            let path = file.path();
            eprintln!("replaying {}", path.display());
            let _marks = run_other(target, &stated[target.name], &fs::read(path)?)
                .map_err(std::io::Error::other)?;
        }
    }
    Ok(())
}

/// Runs from the package root supplied by the caller for corpus and artifact paths.
/// `BINARY TARGET SECONDS [SEED]`, `BINARY minimise TARGET`, or
/// `BINARY replay TARGET FILE`.
pub fn main(targets: &[Target], root: &Path) -> std::io::Result<()> {
    use std::io;
    check_targets(targets)?;
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let find = |name: &str| {
        targets
            .iter()
            .find(|t| t.name == name)
            .ok_or_else(|| io::Error::other(format!("no target {name}")))
    };
    let number = |s: &str| s.parse::<u64>().map_err(io::Error::other);
    match args[..] {
        ["--list"] => {
            for target in targets {
                println!("target:{}", target.name);
            }
            Ok(())
        }
        ["minimise", name] => minimise(root, find(name)?),
        ["replay", name, file] => {
            let target = find(name)?;
            let stated = check_seeds(target, &(target.seeds)())?;
            let marks = run_other(target, &stated, &fs::read(file)?).map_err(io::Error::other)?;
            println!("{name}: passed, reached {marks:?}");
            Ok(())
        }
        [name, seconds] | [name, seconds, _] => {
            let target = find(name)?;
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
            if !fuzz(root, target, time, random)? {
                std::process::exit(1);
            }
            Ok(())
        }
        _ => {
            println!("targets:");
            for t in targets {
                println!("  {}", t.name);
            }
            Err(io::Error::other(
                "usage: TARGET SECONDS [SEED] | minimise TARGET | replay TARGET FILE | --list",
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
            run_status(4, 3, 1).unwrap_err(),
            "time expired, 3 of 4 initial inputs left, no mutations"
        );
        assert_eq!(
            run_status(4, 0, 4).unwrap_err(),
            "time expired, 0 of 4 initial inputs left, no mutations"
        );
        assert_eq!(run_status(4, 0, 5), Ok("passed"));
    }

    #[test]
    fn the_input_limit_includes_the_last_instant() {
        assert!(check_time(INPUT_LIMIT).is_ok());
        assert!(check_time(INPUT_LIMIT + Duration::from_nanos(1)).is_err());
    }

    #[test]
    fn smoke_requires_a_target_and_unambiguous_names() {
        let target = Target {
            name: "one",
            run: |_, marks| marks.reached("read"),
            words: &[],
            seeds: || vec![Seed::new("a", [1], &["read"])],
            mutate: None,
        };
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        assert!(smoke(&[], root).is_err());
        assert!(smoke(&[target], root).is_ok());
        assert!(smoke(&[target, target], root).is_err());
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

    /// A target that turns its input away does not pass for one that reads it, and
    /// neither does a mark that no seed stands for.
    #[test]
    fn a_seed_reaches_what_it_states_and_nothing_else() {
        const fn target(seeds: fn() -> Vec<Seed>) -> Target {
            Target {
                name: "t",
                run: |input, marks| {
                    if let [first, rest @ ..] = input {
                        marks.reached("read");
                        if *first == 1 && rest.is_empty() {
                            marks.reached("one");
                        }
                    }
                },
                words: &[],
                seeds,
                mutate: None,
            }
        }
        let check = |seeds| {
            let target = target(seeds);
            check_seeds(&target, &seeds()).map_err(|error| error.to_string())
        };
        let good = check(|| {
            vec![
                Seed::new("a", [1], &["one", "read"]),
                Seed::new("b", [], &[]),
            ]
        });
        assert_eq!(good.unwrap(), BTreeSet::from(["one", "read"]));
        for (seeds, said) in [
            (
                (|| vec![Seed::new("a", [], &["read"])]) as fn() -> Vec<Seed>,
                "t: seed a misses [\"read\"] and reaches [] unexpectedly",
            ),
            (
                || vec![Seed::new("a", [1], &["read"])],
                "t: seed a misses [] and reaches [\"one\"] unexpectedly",
            ),
            (
                || vec![Seed::new("a", [], &[])],
                "t: no seed reaches anything",
            ),
            (Vec::new, "t: no seed reaches anything"),
        ] {
            assert_eq!(check(seeds).unwrap_err(), said);
        }
    }

    #[test]
    fn even_a_no_op_mutator_changes_the_input() {
        let target = Target {
            name: "t",
            run: |_, _| {},
            words: &[],
            seeds: Vec::new,
            mutate: Some(|_, _, _| {}),
        };
        let mut rng = Rng::from_seed(1);
        for input in [vec![], vec![0], vec![0; MAX_INPUT]] {
            for _ in 0..100 {
                let new = mutated(&target, &input, &input, &mut rng);
                assert_ne!(new, input);
                assert!(new.len() <= MAX_INPUT);
            }
        }
    }

    /// What a mutator of a target makes too long is made by bytes instead, never cut off.
    #[test]
    fn a_mutator_does_not_get_past_the_length_limit() {
        let target = Target {
            name: "t",
            run: |_, _| {},
            words: &[],
            seeds: Vec::new,
            mutate: Some(|input, _, _| input.resize(MAX_INPUT + 1, 7)),
        };
        let mut rng = Rng::from_seed(1);
        for _ in 0..100 {
            let new = mutated(&target, b"input", b"", &mut rng);
            assert!(new.len() < 1000, "{}", new.len());
        }
    }
}
