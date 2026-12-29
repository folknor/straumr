//! The command line of a fuzz package, and all that it says on stdout.
//! `devtools/fuzz-runner/fuzz_runner.py` reads the names of `--list` and the last word on a run.

use std::{
    collections::hash_map::RandomState, fs, hash::BuildHasher, io, path::Path, time::Duration,
};

use crate::{
    corpus::minimise,
    execution::{check_seeds, run_other},
    run::{End, Progress, Report, fuzz},
    target::{Target, check_targets},
};

/// Longest CLI run per target, in seconds.
pub const MAX_SECONDS: u64 = 120;

fn verdict(name: &str, report: &Report) -> String {
    let Report {
        end,
        progress: Progress {
            runs,
            inputs,
            reached,
        },
        edges,
        took,
        made,
    } = report;
    let status = match end {
        End::Failed { failed, saved } => {
            return format!(
                "{name}: FAILED after {runs} runs, the last {failed}, input in {saved}"
            );
        }
        End::Passed => "passed".to_owned(),
        End::Expired { left, initial } => {
            format!("time expired, {left} of {initial} initial inputs left, no mutations")
        }
    };
    let made: Vec<_> = made
        .iter()
        .map(|(mark, count)| format!("{mark} {count}"))
        .collect();
    let made = made.join(", ");
    format!(
        "{name}: {status}, {runs} runs in {took:?}, {inputs} inputs, {reached} of {edges} edges\n\
         {name}: new inputs that reached {made}"
    )
}

/// Runs from the package root supplied by the caller for corpus and artifact paths.
/// `BINARY TARGET SECONDS [SEED]`, `BINARY minimise TARGET`, or
/// `BINARY replay TARGET FILE`.
pub fn main(targets: &[Target], root: &Path) -> io::Result<()> {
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
        ["minimise", name] => {
            let pass = minimise(root, find(name)?)?;
            println!("{name}: removed {} of {} inputs", pass.removed, pass.of);
            Ok(())
        }
        ["replay", name, file] => {
            let target = find(name)?;
            let stated = check_seeds(target, &(target.seeds)())?;
            let ran = run_other(target, &stated, &fs::read(file)?)
                .map_err(|failed| io::Error::other(format!("{name}: {file} {failed}")))?;
            println!("{name}: passed, reached {:?}", ran.marks);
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
            let report = fuzz(root, target, time, random, |progress| {
                let Progress {
                    runs,
                    inputs,
                    reached,
                } = progress;
                println!("{name}: {runs} runs, {inputs} inputs, {reached} edges");
            })?;
            println!("{}", verdict(name, &report));
            if !matches!(report.end, End::Passed) {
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
    use std::collections::BTreeMap;

    use super::*;
    use crate::execution::{Failed, Failure};

    /// The runner knows a verdict by these words.
    #[test]
    fn a_verdict_says_what_the_runner_reads() {
        let said = |end| {
            let report = Report {
                end,
                progress: Progress {
                    runs: 7,
                    inputs: 2,
                    reached: 3,
                },
                edges: 9,
                took: Duration::from_secs(1),
                made: BTreeMap::from([("a", 0), ("b", 4)]),
            };
            verdict("t", &report)
        };
        let rest = "7 runs in 1s, 2 inputs, 3 of 9 edges\nt: new inputs that reached a 0, b 4";
        assert_eq!(said(End::Passed), format!("t: passed, {rest}"));
        let expired = End::Expired {
            left: 3,
            initial: 4,
        };
        assert_eq!(
            said(expired),
            format!("t: time expired, 3 of 4 initial inputs left, no mutations, {rest}")
        );
        for (why, words) in [
            (Failure::Panicked, "panicked"),
            (Failure::TooSlow, "was too slow"),
            (
                Failure::Unstated("c"),
                "reached \"c\", which no seed states",
            ),
        ] {
            let failed = Failed {
                why,
                took: Duration::from_secs(6),
            };
            let saved = "artifacts/t/1".to_owned();
            assert_eq!(
                said(End::Failed { failed, saved }),
                format!("t: FAILED after 7 runs, the last {words} (6s), input in artifacts/t/1")
            );
        }
    }
}
