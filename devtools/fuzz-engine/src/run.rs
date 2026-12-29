//! Inputs one after the other: the timed run, and the replay in the tests.

use std::{
    collections::BTreeMap,
    io,
    path::Path,
    time::{Duration, Instant},
};

use crate::{
    corpus::{BYTE_LIMIT, charge, inputs, read, save},
    coverage::{Counters, hits},
    execution::{Failed, check_seeds, run_other},
    mutation::{Rng, mutated, pick},
    target::{Target, check_targets},
};

const REPORT_INTERVAL: Duration = Duration::from_secs(60);

/// How far a run is.
#[derive(Clone, Copy)]
pub(crate) struct Progress {
    pub(crate) runs: u64,
    pub(crate) inputs: usize,
    /// Edges visited so far.
    pub(crate) reached: usize,
}

/// How a run ended.
pub(crate) enum End {
    Passed,
    /// The time was over before the first mutation, with so many of the initial inputs left.
    Expired {
        left: usize,
        initial: usize,
    },
    Failed {
        failed: Failed,
        /// The path of the input or the error that prevented saving it.
        saved: io::Result<String>,
    },
}

pub(crate) struct Report {
    pub(crate) end: End,
    pub(crate) progress: Progress,
    pub(crate) edges: usize,
    pub(crate) took: Duration,
    /// How many inputs that were made here, other than the seeds, reached each mark.
    pub(crate) made: BTreeMap<&'static str, u64>,
}

/// Runs `target` for `time`, after its seeds. The corpus is read from and added to
/// `corpus/NAME`; an input that fails goes to `artifacts/NAME`. The run passes if it had time
/// for at least one mutation and nothing failed.
pub(crate) fn fuzz(
    root: &Path,
    target: &Target,
    time: Duration,
    seed: u64,
    mut progress: impl FnMut(Progress),
) -> io::Result<Report> {
    let mut counters = Counters::new()?;
    let edges = counters.edges();
    let seeds = (target.seeds)();
    let stated =
        check_seeds(target, &seeds).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    let corpus_dir = root.join("corpus").join(target.name);
    // Preserve the original stack order without loading every file up front.
    let mut disk = inputs(&corpus_dir)?.into_iter().rev();
    let mut built_in = seeds
        .iter()
        .rev()
        .map(|seed| &seed.input[..])
        .chain([&[][..]]);
    let mut slots = crate::corpus::ENTRY_LIMIT - disk.len();
    let initial = disk.len() + seeds.len() + 1;
    let mut remaining = BYTE_LIMIT;
    let mut rng = Rng::from_seed(seed);
    let mut corpus: Vec<Vec<u8>> = Vec::new();
    let mut seen = vec![0u8; edges];
    let mut made: BTreeMap<_, u64> = stated.iter().map(|&mark| (mark, 0)).collect();
    let reached = |seen: &[u8]| seen.iter().filter(|&&bits| bits != 0).count();
    let start = Instant::now();
    let mut report = start;
    let mut runs = 0u64;
    let mut failure = None;
    while failure.is_none() && start.elapsed() < time {
        let fresh = if let Some(entry) = disk.next() {
            let path = entry.path();
            let input = read(&path)?;
            charge(&mut remaining, input.len(), &path)?;
            Some(input)
        } else {
            built_in.next().map(<[u8]>::to_vec)
        };
        let given = fresh.is_some();
        let input = fresh.unwrap_or_else(|| {
            // Every fourth one is made from a seed. What the corpus collects is new to the
            // counters and mostly broken in some way, and gets away from what is read whole.
            let seed = (rng.below(4) == 0).then(|| rng.below(seeds.len()));
            let input = match seed {
                Some(seed) => &seeds[seed].input[..],
                None => pick(&corpus, &mut rng),
            };
            let other = pick(&corpus, &mut rng);
            mutated(target, input, other, &mut rng)
        });
        let result = counters.around(|| run_other(target, &stated, &input));
        runs += 1;
        let (ran, counts) = match result {
            Ok(ran) => ran,
            Err(failed) => {
                let saved = save(&root.join("artifacts").join(target.name), &input);
                failure = Some(End::Failed { failed, saved });
                continue;
            }
        };
        if !given && !seeds.iter().any(|seed| seed.input == input) {
            for mark in ran.marks {
                *made.entry(mark).or_default() += 1;
            }
        }
        let mut new = false;
        hits(counts, |edge, bit| {
            new |= bit & !seen[edge] != 0;
            seen[edge] |= bit;
        });
        if new {
            if !given {
                charge(&mut remaining, input.len(), &corpus_dir)?;
                charge(&mut slots, 1, &corpus_dir)?;
                let _ = save(&corpus_dir, &input)?;
            }
            corpus.push(input);
        } else if corpus.is_empty() {
            corpus.push(input);
        }
        if report.elapsed() > REPORT_INTERVAL {
            report = Instant::now();
            progress(Progress {
                runs,
                inputs: corpus.len(),
                reached: reached(&seen),
            });
        }
    }
    Ok(Report {
        end: failure.unwrap_or_else(|| end(initial, disk.len() + built_in.size_hint().0, runs)),
        progress: Progress {
            runs,
            inputs: corpus.len(),
            reached: reached(&seen),
        },
        edges,
        took: start.elapsed(),
        made,
    })
}

/// Of a run without a failure. The empty input and the seeds follow the corpus from the disk, and
/// what is new comes after all of them.
fn end(initial: usize, left: usize, runs: u64) -> End {
    if runs <= initial as u64 {
        End::Expired { left, initial }
    } else {
        End::Passed
    }
}

/// Run the seeds of every target and replay each committed regression, without coverage or
/// mutation. Save a reproducer as raw bytes in the package's `regressions/TARGET/`. It states
/// no marks: what an object has to give is for a test of the crate that reads it.
/// `milestones` lists each target followed by its required marks, sorted and
/// separated by ` | `. Change the list only when the coverage goal changes.
pub fn smoke(targets: &[Target], root: &Path, milestones: &str) -> io::Result<()> {
    check_targets(targets)?;
    let mut stated = BTreeMap::new();
    for target in targets {
        let _other = stated.insert(target.name, check_seeds(target, &(target.seeds)())?);
    }
    // Keep the declared vocabulary independent of both the run and the
    // seed expectations. Deleting a witness and its mark together must fail.
    let mut declarations = milestones.lines();
    for (name, marks) in &stated {
        let actual = format!(
            "{name} | {}",
            marks.iter().copied().collect::<Vec<_>>().join(" | ")
        );
        let expected = declarations.next();
        if expected != Some(&actual) {
            return Err(io::Error::other(format!(
                "milestones.txt declared {expected:?}, seeds witnessed {actual:?}"
            )));
        }
    }
    if let Some(extra) = declarations.next() {
        return Err(io::Error::other(format!("missing target for {extra:?}")));
    }
    for directory in inputs(&root.join("regressions"))? {
        if !directory.file_type()?.is_dir() {
            return Err(io::Error::other(format!(
                "expected target directory: {:?}",
                directory.path()
            )));
        }
        let name = directory.file_name();
        let Some(target) = targets.iter().find(|target| name == target.name) else {
            return Err(io::Error::other(format!("unknown target {name:?}")));
        };
        let mut remaining = BYTE_LIMIT;
        for file in inputs(&directory.path())? {
            let path = file.path();
            eprintln!("replaying {}", path.display());
            let input = read(&path)?;
            charge(&mut remaining, input.len(), &path)?;
            let _ran = run_other(target, &stated[target.name], &input)
                .map_err(|failed| io::Error::other(format!("{} {failed}", path.display())))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::target::Seed;

    #[test]
    fn expiry_during_replay_or_on_its_last_input() {
        for (left, runs) in [(3, 1), (0, 4)] {
            let end = end(4, left, runs);
            assert!(matches!(end, End::Expired { left: l, initial: 4 } if l == left));
        }
        assert!(matches!(end(4, 0, 5), End::Passed));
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
        assert!(smoke(&[], root, "one | read").is_err());
        assert!(smoke(&[target], root, "one | read").is_ok());
        assert!(smoke(&[target], root, "one | read | gone").is_err());
        for name in ["", ".", "../a", "a/b", "minimise", "replay", "--list"] {
            assert!(smoke(&[Target { name, ..target }], root, "one | read").is_err());
        }
        assert!(smoke(&[target, target], root, "one | read").is_err());
    }
}
