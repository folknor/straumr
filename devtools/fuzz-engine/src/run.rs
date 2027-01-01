//! Inputs one after the other: the timed run, and the replay in the tests.

use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    path::Path,
    time::Duration,
};

use crate::{
    corpus::{BYTE_LIMIT, charge, inputs, read, save},
    coverage::{Counters, hits},
    execution::{Failed, RunError, check_seeds, measured, replay_input},
    mutation::{Rng, mutated, pick},
    target::{Target, check_targets},
    watchdog::{self, Watch},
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
    watch: &mut Watch,
    root: &Path,
    target: &Target,
    time: Duration,
    seed: u64,
    mut counters: Counters,
    mut progress: impl FnMut(Progress),
) -> Result<Report, RunError> {
    let now = watch.now;
    let edges = counters.edges();
    let seeds = target.checked_seeds()?;
    let stated = check_seeds(watch, target, &seeds)?;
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
    let start = now();
    let mut report = start;
    let mut runs = 0u64;
    let mut failure = None;
    while failure.is_none() && now().duration_since(start) < time {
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
        let result = measured(watch, &mut counters, target, &stated, &input)?;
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
        if now().duration_since(report) > REPORT_INTERVAL {
            report = now();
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
        took: now().duration_since(start),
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
/// mutation. Each raw input under `regressions/TARGET/NAME` has one line in
/// `regressions.txt` with that TARGET/NAME and its exact marks (possibly none).
/// `milestones.txt` lists each target followed by its required marks, sorted and
/// separated by ` | `. Change the list only when the coverage goal changes.
/// The caller supplies the exact libtest name so the worker runs this test alone.
#[expect(clippy::print_stderr, reason = "surface smoke test failures")]
pub fn smoke(test: &str, targets: &[Target], root: &Path) -> io::Result<()> {
    watchdog::supervise(
        root,
        &["--exact", test, "--nocapture"],
        &[],
        None,
        |watch| {
            // Libtest uses Debug for a returned error, escaping the diff's newlines.
            replay(
                watch,
                targets,
                root,
                &std::fs::read_to_string(root.join("milestones.txt"))?,
                &std::fs::read_to_string(root.join("regressions.txt"))?,
            )
            .inspect_err(|error| eprintln!("{error}"))
        },
    )
}

#[expect(clippy::print_stderr, reason = "identify the input before replay")]
fn replay(
    watch: &mut Watch,
    targets: &[Target],
    root: &Path,
    milestones: &str,
    regressions: &str,
) -> io::Result<()> {
    let mut stated = BTreeMap::new();
    for (target, seeds) in check_targets(targets)? {
        let _other = stated.insert(target.name, check_seeds(watch, target, &seeds)?);
    }
    // Keep the declared vocabulary independent of both the run and the
    // seed expectations. Deleting a witness and its mark together must fail.
    let witnessed = stated
        .iter()
        .map(|(name, marks)| mark_line((*name).to_owned(), marks))
        .collect::<Vec<_>>();
    compare_marks("milestones.txt", milestones, &witnessed)?;
    let mut observed = Vec::new();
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
            let name = file.file_name();
            let name = name
                .to_str()
                .filter(|name| !name.contains(['|', '\r', '\n']))
                .ok_or_else(|| io::Error::other(format!("invalid regression name {name:?}")))?;
            let ran = replay_input(watch, target, &stated[target.name], &input)?
                .map_err(|failed| io::Error::other(format!("{} {failed}", path.display())))?;
            observed.push(mark_line(format!("{}/{name}", target.name), &ran.marks));
        }
    }
    observed.sort_unstable();
    compare_marks("regressions.txt", regressions, &observed)
}

fn mark_line(mut name: String, marks: &BTreeSet<&str>) -> String {
    for mark in marks {
        name.push_str(" | ");
        name.push_str(mark);
    }
    name
}

fn compare_marks(file: &str, declared: &str, witnessed: &[String]) -> io::Result<()> {
    if !declared.lines().eq(witnessed.iter().map(String::as_str)) {
        let mut diff = format!("{file} (- declared, + witnessed)");
        let mut actual = witnessed.iter().map(String::as_str).peekable();
        for line in declared.lines() {
            while let Some(added) = actual.next_if(|next| *next < line) {
                diff.push_str(&format!("\n+ {added}"));
            }
            if actual.next_if_eq(&line).is_none() {
                diff.push_str(&format!("\n- {line}"));
            }
        }
        for line in actual {
            diff.push_str(&format!("\n+ {line}"));
        }
        return Err(io::Error::other(diff));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::target::Seed;

    #[test]
    fn slow_seed_and_deadline_during_disk_replay() {
        use std::{cell::Cell, time::Instant};
        thread_local! { static NOW: Cell<Instant> = Cell::new(Instant::now()); }
        let mut watch = Watch::default();
        watch.now = || NOW.get();
        let scratch = straumr_test_base::Scratch::new("timed-replay");
        let root = scratch.path();
        let target = Target {
            name: "timed",
            run: |bytes, marks| {
                NOW.set(NOW.get() + Duration::from_secs(u64::from(bytes[0])));
                marks.reached("read");
            },
            words: &[],
            seeds: || vec![Seed::new("slow", [6], &["read"])],
            mutate: None,
        };
        let run = |watch: &mut Watch, target: &Target| {
            fuzz(
                watch,
                root,
                target,
                Duration::from_secs(1),
                1,
                Counters::empty(),
                |_| {},
            )
        };
        let error = run(&mut watch, &target).err().unwrap();
        assert!(matches!(error, RunError::Seeds(s) if s.contains("seed slow was too slow")));
        let target = Target {
            seeds: || vec![Seed::new("valid", [2], &["read"])],
            ..target
        };
        save(&root.join("corpus/timed"), &[1]).unwrap();
        let report = run(&mut watch, &target).unwrap();
        assert_eq!(report.progress.runs, 1);
        assert_eq!(report.took, Duration::from_secs(1));
        assert!(matches!(
            report.end,
            End::Expired {
                left: 2,
                initial: 3
            }
        ));
    }

    #[test]
    fn expiry_during_replay_or_on_its_last_input() {
        for (left, runs) in [(3, 1), (0, 4)] {
            let end = end(4, left, runs);
            assert!(matches!(end, End::Expired { left: l, initial: 4 } if l == left));
        }
        assert!(matches!(end(4, 0, 5), End::Passed));
    }

    #[test]
    fn regression_marks_and_inventory_are_exact() {
        let scratch = straumr_test_base::Scratch::new("regression-marks");
        let root = scratch.path();
        let directory = root.join("regressions/one");
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(directory.join("a"), [1]).unwrap();
        std::fs::write(directory.join("b"), []).unwrap();
        let target = Target {
            name: "one",
            run: |bytes, marks| {
                if !bytes.is_empty() {
                    marks.reached("read");
                }
            },
            words: &[],
            seeds: || vec![Seed::new("read", [1], &["read"])],
            mutate: None,
        };
        let check = |manifest| {
            replay(
                &mut Watch::default(),
                &[target],
                root,
                "one | read",
                manifest,
            )
        };
        let declared = "one/a | read\none/b";
        check(declared).unwrap();
        for wrong in [
            "one/a | read",
            "one/a | read\none/b\none/b",
            "one/a\none/b | read",
        ] {
            assert!(check(wrong).is_err());
        }
        std::fs::write(directory.join("a"), []).unwrap();
        let diff = check(declared).unwrap_err().to_string();
        assert!(diff.contains("- one/a | read"), "{diff}");
        assert!(diff.lines().any(|line| line == "+ one/a"), "{diff}");
        std::fs::remove_file(directory.join("b")).unwrap();
        assert!(check("one/a\none/b").is_err());
    }

    #[test]
    fn smoke_requires_a_target_and_unambiguous_names() {
        let smoke = |targets: &[Target], root: &Path, milestones: &str| {
            replay(&mut Watch::default(), targets, root, milestones, "")
        };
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
        let diff = smoke(
            &[
                target,
                Target {
                    name: "two",
                    ..target
                },
            ],
            root,
            "old | mark\none | missed",
        )
        .unwrap_err()
        .to_string();
        for change in [
            "- old | mark",
            "- one | missed",
            "+ one | read",
            "+ two | read",
        ] {
            assert!(diff.lines().any(|line| line == change), "{diff}");
        }
        for name in ["", ".", "../a", "a/b", "--list"] {
            assert!(smoke(&[Target { name, ..target }], root, "one | read").is_err());
        }
        for name in ["run", "minimise", "replay"] {
            smoke(
                &[Target { name, ..target }],
                root,
                &format!("{name} | read"),
            )
            .unwrap();
        }
        assert!(smoke(&[target, target], root, "one | read").is_err());
    }
}
