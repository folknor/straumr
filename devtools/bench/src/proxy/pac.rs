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

use crate::common::{Args, Failure, Outcome, Report};
use std::sync::Arc;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::time::{Duration, Instant};
use straumr_bench::figure::field;
use straumr_bench::procfs::resident_kib;
use straumr_proxy::{Clock, PacScript, PacScriptTuning, Sleep, SystemClock, Target, WithCauses};

/// The system clock, which says when nobody has it any more.
struct Watched(Sender<()>);
impl Clock for Watched {
    fn base(&self) -> straumr_base::time::TimeBase {
        straumr_base::time::TimeBase::System
    }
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
            straumr_base::time::Timeout::After(crate::process::Step::Reply.limit()),
            straumr_base::Shared::new(Arc::new(Watched(tx))),
            PacScriptTuning::default(),
        )
        .map_err(|e| format!("loading the script: {}", WithCauses(&e)))?;
        Ok(Self { script, over })
    }

    fn finish(self) -> Outcome {
        drop(self.script);
        self.over
            .recv_timeout(crate::process::Step::Reply.limit())
            .map_err(|_| "the thread of a script did not end".to_owned().into())
    }

    fn ask(&self, question: &Question) -> Outcome {
        let answer = self
            .script
            .find_proxy(&question.target)
            .map_err(|e| format!("asking the script: {}", WithCauses(&e)))?;
        if answer != question.answer {
            return Err(format!(
                "for {:?} the script said {answer:?}, not {:?}",
                question.target, question.answer
            )
            .into());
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
        return Err("the script has no `// expect` line".to_owned().into());
    }
    Ok(found)
}

use straumr_bench::procfs::{peak_kib, reset_peak};

pub fn run(
    args: &mut Args,
    report: &mut Report,
    setup: straumr_bench::window::Setup,
) -> straumr_bench::window::Completed {
    let work = args.string("work")?;
    let file = args.path("script")?;
    let count = args.u64("count")?;

    args.finish()?;

    let text = String::from_utf8(straumr_bench::fixture::Fixture::Object.read(&file)?)
        .map_err(|e| e.to_string())?;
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
    let micros = |time: Duration, n: u64| time.as_secs_f64() * 1e6 / n as f64;

    let mut loading = Duration::ZERO;
    let measured;
    let window_start;
    let window_peak;
    if work == "load" {
        window_start = resident_kib()?;
        reset_peak()?;
        let measuring = setup.open();
        for _ in 0..count {
            let started = Instant::now();
            let loaded = Loaded::new(&text)?;
            loading += started.elapsed();
            loaded.finish()?;
        }
        measured = measuring.close();
        window_peak = peak_kib()?;
    } else {
        let loaded = Loaded::new(&text)?;
        window_start = resident_kib()?;
        reset_peak()?;
        let measuring = setup.open();
        let mut left = count;
        for question in questions.iter().cycle() {
            loaded.ask(question)?;
            left -= 1;
            if left == 0 {
                break;
            }
        }
        measured = measuring.close();
        window_peak = peak_kib()?;
        loaded.finish()?;
    }

    let window = measured.duration();
    let finished = measured.finish(report);
    report.describe(field::WORK, &work);
    report.measure(field::COUNT, count);
    report.measure(field::SCRIPT_BYTES, text.len());
    report.measure(field::QUESTIONS, questions.len());
    report.measure(field::US_PER_OPERATION, micros(window, count));
    if work == "load" {
        report.measure(field::LOAD_US, micros(loading, count));
    }
    report.measure(field::FIRST_LOAD_US, micros(first_load, 1));
    report.measure(field::START_RSS_KIB, start_rss);
    report.measure(field::LOAD_PEAK_KIB, load_peak);
    report.measure(field::LOADED_RSS_KIB, loaded_rss);
    report.measure(field::WINDOW_START_KIB, window_start);
    report.measure(field::WINDOW_PEAK_KIB, window_peak);
    Ok(finished)
}
