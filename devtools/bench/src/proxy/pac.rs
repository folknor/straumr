//! `proxy-pac --work load|evaluate --script FILE --count N`: the engine for PAC
//! scripts, through `PacScript`.
//!
//! * `load`: load the script, drop it and wait for its thread to be done with
//!   it, so that there is one engine at a time. Dropping is part of what an
//!   engine costs and happens on a thread of its own, so the time until the
//!   script could be asked is reported by itself, as `load_us`.
//! * `evaluate`: ask one loaded script, over all its questions in rotation, each
//!   answer compared.
//!
//! How the end of that thread is known: the clock that a script was given is
//! kept by it, and says when the last one who had it lets go. An engine that
//! kept it longer than it needs would have that counted here, and one that lets
//! go earlier is done earlier.
//!
//! The questions and answers are in the script, on lines `// expect URL =>
//! ANSWER`. The scripts look no name up and ask for no address of this host.
//!
//! Memory is the resident set of the process, the instrument included, and its
//! peak, which the kernel starts over when asked to. `start_rss_kib` is before
//! the first script was loaded, `load_peak_kib` the peak of loading it, and
//! `loaded_rss_kib` what is resident with it loaded. `window_start_kib` and
//! `window_peak_kib` are of the window. The script stays loaded through that of
//! `evaluate`.

use super::isolate;
use super::support::told;
use crate::common::{Args, Failure, Markers, Outcome, Phases, Report, read_fixture, resident_kib};
use std::sync::Arc;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::time::{Duration, Instant};
use straumr_proxy::{Clock, PacScript, PacScriptTuning, Sleep, SystemClock, Target};

/// For a load, for an answer and for a thread to end.
const LIMIT: Duration = Duration::from_secs(30);

/// The system clock, which says when nobody has it any more.
struct Watched(Sender<()>);
impl Clock for Watched {
    fn now(&self) -> Instant {
        SystemClock.now()
    }
    fn sleep_until(&self, deadline: Instant) -> Sleep {
        SystemClock.sleep_until(deadline)
    }
}
impl Drop for Watched {
    fn drop(&mut self) {
        let _nobody_waits = self.0.send(()).is_err();
    }
}

struct Loaded {
    script: PacScript,
    over: Receiver<()>,
}

impl Loaded {
    fn new(text: &str) -> Result<Self, Failure> {
        let (tx, over) = channel();
        let script = PacScript::with_runtime(
            text,
            LIMIT,
            Arc::new(Watched(tx)),
            PacScriptTuning::default(),
        )
        .map_err(|e| format!("loading the script: {}", told(&e)))?;
        Ok(Self { script, over })
    }

    fn finish(self) -> Outcome {
        drop(self.script);
        self.over
            .recv_timeout(LIMIT)
            .map_err(|_| "the thread of a script did not end".to_owned())
    }

    fn ask(&self, question: &Question) -> Outcome {
        let answer = self
            .script
            .find_proxy(&question.target)
            .map_err(|e| format!("asking the script: {}", told(&e)))?;
        if answer != question.answer {
            return Err(format!(
                "for {:?} the script said {answer:?}, not {:?}",
                question.target, question.answer
            ));
        }
        Ok(())
    }
}

struct Question {
    target: Target,
    answer: String,
}

fn questions(text: &str) -> Result<Vec<Question>, Failure> {
    let found: Vec<_> = text
        .lines()
        .filter_map(|line| line.strip_prefix("// expect "))
        .map(|line| {
            let (url, answer) = line
                .split_once(" => ")
                .ok_or("a question without an answer")?;
            Ok(Question {
                target: Target::parse(url).map_err(|e| format!("{url}: {e}"))?,
                answer: answer.to_owned(),
            })
        })
        .collect::<Result<_, Failure>>()?;
    if found.is_empty() {
        return Err("the script has no `// expect` line".to_owned());
    }
    Ok(found)
}

/// Has the kernel start the peak over from what is resident now.
fn reset_peak() -> Outcome {
    std::fs::write("/proc/self/clear_refs", "5").map_err(|e| format!("clear_refs: {e}"))
}

fn peak_kib() -> Result<u64, Failure> {
    let status = std::fs::read_to_string("/proc/self/status").map_err(|e| e.to_string())?;
    status
        .lines()
        .find_map(|line| line.strip_prefix("VmHWM:"))
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|value| value.parse().ok())
        .ok_or_else(|| "no VmHWM".to_owned())
}

pub fn run(args: &mut Args, report: &mut Report, markers: &Markers) -> Outcome {
    isolate::enter(args, None)?;
    let work = args.choice("work", &["load", "evaluate"])?;
    let file = args.path("script")?;
    let count = args.u64("count")?;
    if count == 0 {
        return Err("--count must be positive".to_owned());
    }

    let mut phases = Phases::start(markers);
    let text = String::from_utf8(read_fixture(&file)?).map_err(|e| e.to_string())?;
    let questions = questions(&text)?;
    // First of all, before any other script has left memory behind.
    let start_rss = resident_kib()?;
    reset_peak()?;
    let started = Instant::now();
    let first = Loaded::new(&text)?;
    let first_load = started.elapsed();
    let load_peak = peak_kib()?;
    let loaded_rss = resident_kib()?;
    for question in &questions {
        first.ask(question)?;
    }
    first.finish()?;
    let micros = |time: Duration, n: u64| format!("{:.3}", time.as_secs_f64() * 1e6 / n as f64);

    let mut loading = Duration::ZERO;
    let window;
    let window_start;
    let window_peak;
    if work == "load" {
        window_start = resident_kib()?;
        reset_peak()?;
        phases.open_window();
        for _ in 0..count {
            let started = Instant::now();
            let loaded = Loaded::new(&text)?;
            loading += started.elapsed();
            loaded.finish()?;
        }
        window = phases.close_window();
        window_peak = peak_kib()?;
    } else {
        let loaded = Loaded::new(&text)?;
        window_start = resident_kib()?;
        reset_peak()?;
        phases.open_window();
        let mut left = count;
        for question in questions.iter().cycle() {
            loaded.ask(question)?;
            left -= 1;
            if left == 0 {
                break;
            }
        }
        window = phases.close_window();
        window_peak = peak_kib()?;
        loaded.finish()?;
    }

    phases.finish(report);
    report.put("work", &work);
    report.put("count", count);
    report.put("script_bytes", text.len());
    report.put("questions", questions.len());
    report.put("us_per_operation", micros(window, count));
    if work == "load" {
        report.put("load_us", micros(loading, count));
    }
    report.put("first_load_us", micros(first_load, 1));
    report.put("start_rss_kib", start_rss);
    report.put("load_peak_kib", load_peak);
    report.put("loaded_rss_kib", loaded_rss);
    report.put("window_start_kib", window_start);
    report.put("window_peak_kib", window_peak);
    Ok(())
}
