//! The command line of a fuzz package, and all that it says on stdout.
//! `devtools/fuzz-runner/fuzz_runner.py` reads the names of `--list` and the last word on a run.

use std::{collections::hash_map::RandomState, hash::BuildHasher, io, path::Path, time::Duration};

use crate::{
    corpus::{guard, minimise, read},
    execution::{RunError, check_seeds, replay_input},
    run::{End, Progress, Report, fuzz},
    target::{Target, check_names},
    watchdog::{self, CPUS, Part},
};

/// Longest CLI run per target, in seconds.
const MAX_SECONDS: u64 = 120;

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
        "{name}: {status}, {runs} runs in {took:?}, {inputs} inputs, {reached} of {edges} whole-build edges\n\
         {name}: new inputs that reached {made}"
    )
}

#[derive(Clone, Copy)]
pub(crate) enum Command {
    Run(u64),
    Replay,
    Minimise,
}

#[derive(Clone, Copy)]
pub(crate) enum Outcome {
    Passed,
    Expired,
    Failed,
    Seeds,
    Error,
}

impl Outcome {
    // The runner accepts a pass only after the supervisor exits successfully.
    // A missing, truncated or duplicated record gives no result. A separate
    // file would need the same protocol plus ownership and cleanup.
    #[expect(
        clippy::print_stdout,
        reason = "emit the terminal record for the fuzz runner"
    )]
    pub(crate) fn terminal(self, command: Command, name: &str, detail: &str) {
        let (action, seed) = match command {
            Command::Run(seed) => ("run", seed.to_string()),
            Command::Replay => ("replay", "-".to_owned()),
            Command::Minimise => ("minimise", "-".to_owned()),
        };
        let tag = match self {
            Self::Passed => "passed",
            Self::Expired => "expired",
            Self::Failed => "failed",
            Self::Seeds => "seeds",
            Self::Error => "error",
        };
        let detail: String = detail
            .chars()
            .take(4096)
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect();
        let record = format!("\n@fuzz-v2\t{action}\t{name}\t{seed}\t{tag}\t{detail}");
        println!("{record}");
    }

    fn finish(self, command: Command, name: &str, part: Part, detail: &str) {
        if matches!(self, Self::Passed) && !part.is_last() {
            return;
        }
        self.terminal(command, name, detail);
        match self {
            Self::Passed => (),
            Self::Failed | Self::Expired => std::process::exit(1),
            Self::Error | Self::Seeds => std::process::exit(watchdog::REPORTED_ERROR),
        }
    }
}

#[expect(clippy::print_stderr, reason = "report worker failure to the runner")]
fn complete(command: Command, name: &str, part: Part, result: Result<String, RunError>) {
    let (outcome, detail) = match result {
        Ok(detail) => (Outcome::Passed, detail),
        Err(RunError::Seeds(message)) => (Outcome::Seeds, message),
        Err(RunError::Harness(error)) => (Outcome::Error, error.to_string()),
        Err(RunError::Finding(message)) => (Outcome::Failed, message),
    };
    eprintln!("{detail}");
    outcome.finish(command, name, part, &detail);
}

#[expect(
    clippy::print_stdout,
    reason = "send target discovery records to the runner"
)]
fn inventory(targets: &[Target]) {
    println!("max-seconds:{MAX_SECONDS}");
    for target in targets {
        println!("target:{}", target.name);
    }
}

/// The run has passed only with its last part, which says so for all of them.
#[expect(clippy::print_stdout, reason = "emit the completed fuzz run report")]
fn finish(name: &str, random: u64, part: Part, report: Result<Report, RunError>) {
    let command = Command::Run(random);
    let report = match report {
        Ok(report) => report,
        Err(error) => return complete(command, name, part, Err(error)),
    };
    let description = format!("{}, cpu={}", verdict(name, &report), Part::cpu());
    println!("{description}");
    let outcome = match report.end {
        End::Passed => Outcome::Passed,
        End::Expired { .. } => Outcome::Expired,
        End::Failed { .. } => Outcome::Failed,
    };
    outcome.finish(command, name, part, &description);
}

/// Runs from the package root supplied by the caller for corpus and artifact paths.
/// `BINARY run TARGET SECONDS [SEED]`, `BINARY minimise TARGET`, or
/// `BINARY replay TARGET FILE`.
#[expect(
    clippy::print_stderr,
    clippy::print_stdout,
    reason = "emit CLI results and reproduction seeds"
)]
pub fn main(targets: &[Target], root: &Path) -> io::Result<()> {
    check_names(targets)?;
    // Validate before any supervisor or worker can start a target, including
    // ones which never ask the crypto dispatcher about the CPU.
    watchdog::cpu_mask()?;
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
            // Only the edges that this CPU has are counted.
            let command = Command::Minimise;
            watchdog::supervise(root, &args, &[], Some((name, command)), |watch| {
                let result = (|| {
                    let _guard = guard(root)?;
                    let pass = minimise(watch, root, target)?;
                    Ok(format!(
                        "{name}: removed {} of {} inputs",
                        pass.removed, pass.of
                    ))
                })();
                complete(command, name, watch.part, result);
                Ok(())
            })
        }
        ["replay", name, file] => {
            let target = find(name)?;
            let command = Command::Replay;
            watchdog::supervise(root, &args, CPUS, Some((name, command)), |watch| {
                let result = (|| {
                    let stated = check_seeds(watch, target, &target.checked_seeds()?)?;
                    let input = read(Path::new(file))?;
                    let ran = replay_input(watch, target, &stated, &input)?
                        .map_err(|failed| RunError::Finding(format!("{name}: {file} {failed}")))?;
                    let cpu = Part::cpu();
                    Ok(format!(
                        "{name}: passed, cpu={cpu}, reached {:?}",
                        ran.marks
                    ))
                })();
                complete(command, name, watch.part, result);
                Ok(())
            })
        }
        ["run", name, seconds] | ["run", name, seconds, _] => {
            let target = find(name)?;
            let seconds = number(seconds)?;
            if !(1..=MAX_SECONDS).contains(&seconds) {
                return Err(io::Error::other(format!(
                    "SECONDS must be between 1 and {MAX_SECONDS}"
                )));
            }
            let time = Duration::from_secs(seconds);
            let random = match args.get(3) {
                Some(value) => number(value)?,
                None => RandomState::new().hash_one(name),
            };
            watchdog::supervise(
                root,
                &["run", name, &seconds.to_string(), &random.to_string()],
                CPUS,
                Some((name, Command::Run(random))),
                |watch| {
                    let time = time / watch.part.count;
                    let part = watch.part;
                    eprintln!("{name}: seed={random} cpu={}", Part::cpu());
                    let report = guard(root).map_err(RunError::from).and_then(|_guard| {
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
                                println!("{name}: {runs} runs, {inputs} inputs, {reached} whole-build edges");
                            },
                        )
                    });
                    finish(name, random, part, report);
                    Ok(())
                },
            )
        }
        _ => {
            println!("targets:");
            for t in targets {
                println!("  {}", t.name);
            }
            Err(io::Error::other(
                "usage: run TARGET SECONDS [SEED] | minimise TARGET | replay TARGET FILE | --list",
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::execution::{Failed, Failure};

    // The runner script check consumes the same transcripts. Exercise the
    // actual exits, worker recovery and stdout without starting an interpreter.
    #[cfg(target_os = "linux")]
    #[test]
    #[expect(
        clippy::print_stdout,
        reason = "exercise the runner transcript protocol"
    )]
    fn runner_protocol() {
        use std::{
            env,
            process::{self, Command},
        };
        let Ok(case) = env::var("STRAUMR_REPORT_CASE") else {
            let cases = std::fs::read_to_string(
                Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/protocol.txt"),
            )
            .unwrap();
            for row in cases.lines() {
                let mut fields = row.splitn(3, ' ');
                let case = fields.next().unwrap();
                let status = fields.next().unwrap().parse::<i32>().unwrap();
                let expected = fields
                    .next()
                    .unwrap_or_default()
                    .replace("\\t", "\t")
                    .replace("\\n", "\n");
                let output = Command::new(env::current_exe().unwrap())
                    .args(["--exact", "cli::tests::runner_protocol", "--nocapture"])
                    .env("STRAUMR_REPORT_CASE", case)
                    .env_remove(watchdog::CPU)
                    .output()
                    .unwrap();
                let stdout = String::from_utf8(output.stdout).unwrap();
                assert_eq!(output.status.code(), Some(status), "{case}: {stdout}");
                if matches!(case, "dead-input" | "dead-seed" | "idle" | "reported") {
                    assert!(
                        stdout.contains("verified worker artifacts"),
                        "{case}: {stdout}"
                    );
                }
                let mut records = String::new();
                for line in stdout.split_inclusive('\n') {
                    if line.starts_with("@fuzz-")
                        || line.starts_with("target:")
                        || line.starts_with("max-seconds:")
                    {
                        if let Some((prefix, path)) = line.split_once(", input in ")
                            && prefix.contains("worker stopped")
                        {
                            assert!(path.ends_with('\n'));
                            records.push_str(prefix);
                            records.push_str(", input in FILE\n");
                        } else {
                            records.push_str(line);
                        }
                    }
                }
                assert_eq!(records, expected, "{case}: {stdout}");
            }
            return;
        };
        const ONLY: Part = Part { index: 0, count: 1 };
        const FIRST: Part = Part { index: 0, count: 2 };
        let report = |end| {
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
            })
        };
        println!();
        let name = "example_1";
        let seed = u64::MAX;
        let end = match case.as_str() {
            "replay" | "minimise" | "replay-failed" | "minimise-error" | "replay-first" => {
                let action = if case.starts_with("minimise") {
                    super::Command::Minimise
                } else {
                    super::Command::Replay
                };
                let part = if case == "replay-first" { FIRST } else { ONLY };
                let outcome = match case.as_str() {
                    "replay-failed" => Err(RunError::Finding("file failed".to_owned())),
                    "minimise-error" => Err(io::Error::other("cannot read").into()),
                    _ => Ok("done".to_owned()),
                };
                complete(action, name, part, outcome);
                return;
            }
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
            "dead-input" | "dead-seed" | "idle" | "reported" => {
                let parent = env::var_os(watchdog::WORKER).is_none();
                let scratch = parent.then(|| straumr_test_base::Scratch::new("worker-exit"));
                let root = scratch
                    .as_ref()
                    .map_or(Path::new("."), straumr_test_base::Scratch::path);
                let args = ["--exact", "cli::tests::runner_protocol", "--nocapture"];
                let result = watchdog::supervise(
                    root,
                    &args,
                    &[],
                    Some((name, super::Command::Run(seed))),
                    |watch| {
                        let target = Target {
                            name,
                            run: |_, _| {},
                            seeds: Vec::new,
                            words: &[],
                            mutate: None,
                        };
                        watch.input(&target, false, &[1; 512], || ())?;
                        if case == "idle" {
                            process::exit(17);
                        }
                        let part = watch.part;
                        watch.input(&target, case == "dead-seed", &[0, 42], || {
                            if case == "reported" {
                                let error = io::Error::other("checkpoint");
                                finish(name, seed, part, Err(error.into()));
                            }
                            process::exit(17);
                        })
                    },
                );
                assert!(result.is_err());
                let dir = root.join("artifacts").join(name);
                if matches!(case.as_str(), "idle" | "reported") {
                    assert!(!dir.exists());
                } else {
                    let files = crate::corpus::inputs(&dir).unwrap();
                    assert_eq!(files.len(), 1);
                    assert_eq!(read(&files[0].path()).unwrap(), [0, 42]);
                }
                drop(scratch);
                println!("verified worker artifacts");
                process::exit(1);
            }
            "truncated" => {
                print!("@fuzz-v2\trun\t{name}\t{seed}\tpassed\tpartial");
                process::exit(0);
            }
            "duplicate" => {
                Outcome::Passed.terminal(super::Command::Run(seed), name, "first");
                End::Passed
            }
            "disagree" => {
                Outcome::Passed.terminal(super::Command::Run(seed), name, "stopped");
                process::exit(1);
            }
            "seeds" | "error" => {
                let message = "a\nb\tc";
                let error = if case == "seeds" {
                    RunError::Seeds(message.into())
                } else {
                    io::Error::new(io::ErrorKind::InvalidData, message).into()
                };
                finish(name, seed, ONLY, Err(error));
                panic!("error returned as a pass");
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
            "first-part" => return finish(name, seed, FIRST, report(End::Passed)),
            "both-parts" => {
                finish(name, seed, FIRST, report(End::Passed));
                End::Passed
            }
            _ => panic!("unexpected case"),
        };
        finish(name, seed, ONLY, report(end));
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
        let rest =
            "7 runs in 1s, 2 inputs, 3 of 9 whole-build edges\nt: new inputs that reached a 0, b 4";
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
