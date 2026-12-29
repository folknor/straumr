//! The command line of a fuzz package, and all that it says on stdout.
//! `devtools/fuzz-runner/fuzz_runner.py` reads the names of `--list` and the last word on a run.

use std::{collections::hash_map::RandomState, hash::BuildHasher, io, path::Path, time::Duration};

use crate::{
    corpus::{guard, minimise, read},
    execution::{check_seeds, replay_input},
    run::{End, Progress, Report, fuzz},
    target::{Target, check_targets},
    watchdog,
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
            let artifact = match saved {
                Ok(path) => format!("input in {path}"),
                Err(error) => format!("could not save input: {error}"),
            };
            return format!("{name}: FAILED after {runs} runs, the last {failed}, {artifact}");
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

// One bounded record for the runner. Human diagnostics can change independently of the tag.
pub(crate) fn terminal(name: &str, seed: u64, tag: &str, detail: &str) {
    let detail: String = detail
        .chars()
        .take(4096)
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    println!("@fuzz-v1\t{name}\t{seed}\t{tag}\t{detail}");
}

fn inventory(targets: &[Target]) {
    println!("max-seconds:{MAX_SECONDS}");
    for target in targets {
        println!("target:{}", target.name);
    }
}

fn finish(name: &str, random: u64, report: io::Result<Report>) -> io::Result<()> {
    let report = match report {
        Ok(report) => report,
        Err(error) => {
            terminal(
                name,
                random,
                if error.kind() == io::ErrorKind::InvalidData {
                    "seeds"
                } else {
                    "error"
                },
                &error.to_string(),
            );
            return Err(error);
        }
    };
    let description = verdict(name, &report);
    println!("{description}");
    let tag = match report.end {
        End::Passed => "passed",
        End::Expired { .. } => "expired",
        End::Failed { .. } => "failed",
    };
    terminal(name, random, tag, &description);
    if !matches!(report.end, End::Passed) {
        std::process::exit(1);
    }
    Ok(())
}

/// Runs from the package root supplied by the caller for corpus and artifact paths.
/// `BINARY TARGET SECONDS [SEED]`, `BINARY minimise TARGET`, or
/// `BINARY replay TARGET FILE`.
pub fn main(targets: &[Target], root: &Path) -> io::Result<()> {
    check_targets(targets)?;
    let args: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|arg| {
            arg.into_string()
                .map_err(|_| io::Error::other("arguments must be Unicode"))
        })
        .collect::<io::Result<_>>()?;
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
            inventory(targets);
            Ok(())
        }
        ["minimise", name] => {
            let target = find(name)?;
            watchdog::supervise(root, &args, None, |watch| {
                let _guard = guard(root)?;
                let pass = minimise(watch, root, target)?;
                println!("{name}: removed {} of {} inputs", pass.removed, pass.of);
                Ok(())
            })
        }
        ["replay", name, file] => {
            let target = find(name)?;
            watchdog::supervise(root, &args, None, |watch| {
                let stated = check_seeds(watch, target, &(target.seeds)())?;
                let input = read(Path::new(file))?;
                let ran = replay_input(watch, target, &stated, &input)?
                    .map_err(|failed| io::Error::other(format!("{name}: {file} {failed}")))?;
                println!("{name}: passed, reached {:?}", ran.marks);
                Ok(())
            })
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
            watchdog::supervise(
                root,
                &[name, &seconds.to_string(), &random.to_string()],
                Some((name, random)),
                |watch| {
                    eprintln!("{name}: seed={random}");
                    let report = guard(root).and_then(|_guard| {
                        fuzz(
                            watch,
                            root,
                            target,
                            time,
                            random,
                            crate::coverage::Counters::new()?,
                            |progress| {
                                let Progress {
                                    runs,
                                    inputs,
                                    reached,
                                } = progress;
                                println!("{name}: {runs} runs, {inputs} inputs, {reached} edges");
                            },
                        )
                    });
                    finish(name, random, report)
                },
            )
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

    // Exercise both sides of the protocol on the host that runs coverage.
    // Python re-enters this one test with a case and reads real stdout and exit status.
    #[cfg(target_os = "linux")]
    #[test]
    fn runner_protocol() {
        use std::{
            env,
            process::{self, Command},
        };
        let Ok(case) = env::var("STRAUMR_REPORT_CASE") else {
            let status = Command::new("python3")
                .args(["-IB", "../fuzz-runner/test_protocol.py"])
                .arg(env::current_exe().unwrap())
                .current_dir(env!("CARGO_MANIFEST_DIR"))
                .status()
                .unwrap();
            assert!(status.success());
            return;
        };
        println!();
        let name = "example_1";
        let seed = u64::MAX;
        let end = match case.as_str() {
            "inventory" => {
                inventory(&[Target {
                    name,
                    run: |_, _| {},
                    seeds: Vec::new,
                    words: &[],
                    mutate: None,
                }]);
                return;
            }
            "truncated" => {
                print!("@fuzz-v1\t{name}\t{seed}\tpassed\tpartial");
                process::exit(0);
            }
            "duplicate" => {
                terminal(name, seed, "passed", "first");
                End::Passed
            }
            "disagree" => {
                terminal(name, seed, "passed", "stopped");
                process::exit(1);
            }
            "seeds" | "error" => {
                let kind = if case == "seeds" {
                    io::ErrorKind::InvalidData
                } else {
                    io::ErrorKind::Other
                };
                assert!(finish(name, seed, Err(io::Error::new(kind, "a\nb\tc"))).is_err());
                process::exit(1);
            }
            "failed" => End::Failed {
                failed: Failed {
                    why: Failure::Panicked,
                    took: Duration::ZERO,
                },
                saved: Ok("file".into()),
            },
            "expired" => End::Expired {
                left: 1,
                initial: 3,
            },
            "passed" => End::Passed,
            _ => panic!("unexpected case"),
        };
        finish(
            name,
            seed,
            Ok(Report {
                end,
                progress: Progress {
                    runs: 2,
                    inputs: 1,
                    reached: 1,
                },
                edges: 3,
                took: Duration::from_secs(1),
                made: BTreeMap::new(),
            }),
        )
        .unwrap();
    }

    /// The human description is retained in the log.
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
                said(End::Failed {
                    failed,
                    saved: Ok(saved)
                }),
                format!("t: FAILED after 7 runs, the last {words} (6s), input in artifacts/t/1")
            );
        }
    }
}
