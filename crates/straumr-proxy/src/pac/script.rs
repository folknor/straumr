//! PAC scripts on the Boa engine. Each script has its own thread, so one that
//! does not finish is left behind and its caller goes on.
// CFNetwork runs even inline scripts on macOS.
#[cfg(any(test, not(target_os = "macos")))]
pub(super) mod cache;

#[cfg(any(test, not(target_os = "macos")))]
use crate::work::Allowance;
use crate::{
    Error, Result, Target,
    bypass::{Meter, contains, glob_within},
    work::{Runner, Turn},
};
use boa_engine::{
    Context, JsArgs, JsError, JsResult, JsString, JsValue, NativeFunction, Source as Code,
    error::EngineError, object::builtins::JsFunction,
};
use std::{
    cell::RefCell,
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, ToSocketAddrs, UdpSocket},
    sync::{
        Arc,
        mpsc::{self, Receiver, Sender},
    },
    time::{Duration, Instant},
};

use crate::ScriptFailure;
use crate::aside::{Unanswered, aside};
use crate::tuning::{NoAnswer, answer, pac as limits};
use straumr_http::Cutoff;

/// The date and time functions, which follow Chromium.
const PRELUDE: &str = include_str!("prelude.js");
/// The function that every script defines.
const ENTRY_POINT: &str = "FindProxyForURL";
// A timed-out lookup retains its permit until the system resolver returns.
static DNS_LOOKUPS: async_lock::Semaphore = async_lock::Semaphore::new(limits::DNS_WORKERS);
static SCRIPT_WORKERS: async_lock::Semaphore = async_lock::Semaphore::new(limits::SCRIPT_WORKERS);

#[derive(Clone)]
struct Runtime {
    dates: Option<Arc<DateSources>>,
    clock: Arc<dyn straumr_http::Clock>,
    tuning: crate::PacTuning,
}

impl Default for Runtime {
    fn default() -> Self {
        Self {
            dates: None,
            clock: Arc::new(straumr_http::SystemClock),
            tuning: crate::PacTuning::default(),
        }
    }
}

struct DateSources {
    millis: Box<dyn Fn() -> i64 + Send + Sync>,
    offset: Box<dyn Fn(i64) -> i32 + Send + Sync>,
}

struct ScriptClock {
    monotonic: boa_engine::context::time::StdClock,
    dates: Arc<DateSources>,
}

impl boa_engine::context::Clock for ScriptClock {
    fn now(&self) -> boa_engine::context::time::JsInstant {
        self.monotonic.now()
    }

    fn system_time_millis(&self) -> i64 {
        (self.dates.millis)()
    }
}

impl boa_engine::context::HostHooks for ScriptClock {
    fn local_timezone_offset_seconds(&self, seconds: i64) -> i32 {
        (self.dates.offset)(seconds)
    }
}

struct Question {
    url: String,
    host: String,
    reply: async_channel::Sender<Result<String>>,
    budget: Cutoff,
}
enum Worker {
    Running(Sender<Question>),
    /// Refused until then, so that a looping script costs one thread.
    Stuck(Cutoff),
}

/// A loaded script. Calls run one at a time.
///
/// Loops, recursion and the time of each call are bounded. Memory is not:
/// Boa offers no limit, so a hostile script can exhaust it.
pub struct PacScript {
    text: Arc<str>,
    timeout: Duration,
    worker: slot::Slot,
    /// Held by a call, so that the next one waits for the script no longer than
    /// it has time, and one of the resolver without a thread.
    turn: Turn,
    runtime: Runtime,
}
impl std::fmt::Debug for PacScript {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PacScript(..)")
    }
}
impl PacScript {
    /// Load a script that defines `FindProxyForURL`. The timeout holds for
    /// loading and for each call.
    pub fn new(text: &str, timeout: Duration) -> Result<Self> {
        Self::load_inline(text, timeout, Runtime::default())
    }

    /// Supplies a clock and cache lifetimes for a standalone PAC script. The
    /// clock has to wake a thread that is blocked by the call.
    pub fn with_runtime(
        text: &str,
        timeout: Duration,
        clock: Arc<dyn straumr_http::Clock>,
        tuning: crate::PacTuning,
    ) -> Result<Self> {
        Self::load_inline(
            text,
            timeout,
            Runtime {
                clock,
                tuning,
                dates: None,
            },
        )
    }

    /// Like [`Self::with_runtime`], with explicit sources for JavaScript
    /// `Date` and the PAC date functions. Otherwise Boa uses system time
    /// and the system zone, falling back to UTC for an unavailable offset.
    ///
    /// The worker calls `unix_millis` for milliseconds since the Unix epoch
    /// and `offset_seconds` with Unix seconds for the offset east of UTC in
    /// seconds. Boa also uses that hook on local civil timestamps, so local
    /// constructors and setters can disagree with getters at DST transitions.
    /// These sources apply at load and on restart. Deadlines still use `clock`.
    pub fn with_date_sources(
        text: &str,
        timeout: Duration,
        clock: Arc<dyn straumr_http::Clock>,
        tuning: crate::PacTuning,
        unix_millis: impl Fn() -> i64 + Send + Sync + 'static,
        offset_seconds: impl Fn(i64) -> i32 + Send + Sync + 'static,
    ) -> Result<Self> {
        let dates = Arc::new(DateSources {
            millis: Box::new(unix_millis),
            offset: Box::new(offset_seconds),
        });
        Self::load_inline(
            text,
            timeout,
            Runtime {
                clock,
                tuning,
                dates: Some(dates),
            },
        )
    }

    fn load_inline(text: &str, timeout: Duration, runtime: Runtime) -> Result<Self> {
        if text.len() > limits::SCRIPT_BYTES {
            return Err(Error::Script(crate::ScriptFailure::TooLong));
        }
        let budget = Cutoff::after(Arc::clone(&runtime.clock), timeout);
        Self::load(text, timeout, &budget, runtime)
    }

    // Callers bound the input in bytes before any character decoding.
    fn load(text: &str, timeout: Duration, budget: &Cutoff, runtime: Runtime) -> Result<Self> {
        let text: Arc<str> = text.into();
        let worker = slot::Slot::new(Worker::Running(start(
            Arc::clone(&text),
            budget,
            runtime.clone(),
        )?));
        Ok(Self {
            text,
            timeout,
            worker,
            turn: Turn::default(),
            runtime,
        })
    }
    /// What the script answers, such as `PROXY a:1; DIRECT`. It sees no
    /// query or login, and only the origin of a secure URL.
    ///
    /// Waiting for the calls before this one takes of its time too.
    pub fn find_proxy(&self, target: &Target) -> Result<String> {
        let budget = Cutoff::after(Arc::clone(&self.runtime.clock), self.timeout);
        // Those calls have as much time each, and more can get in between.
        let turn = async { Ok(Runner::Caller.claim_turn(&self.turn).await) };
        let late = Error::Script(crate::ScriptFailure::BudgetSpent);
        let _turn = futures_lite::future::block_on(budget.race(turn, late))?;
        self.find_with_budget(target, budget)
    }

    #[cfg(any(test, not(target_os = "macos")))]
    async fn find_on(
        self: &Arc<Self>,
        target: &Target,
        runner: &Runner,
        time: &mut Allowance,
    ) -> Result<String> {
        let claim = runner.claim_turn(&self.turn).await;
        let (this, target) = (Arc::clone(self), target.clone());
        claim
            .run(time, move |budget| {
                this.find_with_budget(&target, budget.clone())
            })
            .await
    }

    fn find_with_budget(&self, target: &Target, budget: Cutoff) -> Result<String> {
        let Some(worker) = self.worker.enter() else {
            unreachable!("the admitted call owns the PAC worker");
        };
        worker.evaluate(self, target, budget)
    }
}

// Turn coordinates pool places with callers on their own threads. A second
// wait here would escape that admission protocol and the caller's deadline.
mod slot {
    use super::*;
    use std::sync::{Mutex, MutexGuard, TryLockError};

    pub(super) struct Slot(Mutex<Worker>);
    pub(super) struct Guard<'a>(MutexGuard<'a, Worker>);

    impl Slot {
        pub(super) fn new(worker: Worker) -> Self {
            Self(Mutex::new(worker))
        }

        pub(super) fn enter(&self) -> Option<Guard<'_>> {
            Some(Guard(match self.0.try_lock() {
                Ok(guard) => guard,
                Err(TryLockError::Poisoned(error)) => error.into_inner(),
                Err(TryLockError::WouldBlock) => return None,
            }))
        }

        #[cfg(test)]
        pub(super) fn replace(&mut self, worker: Worker) {
            self.0 = Mutex::new(worker);
        }
    }

    impl Guard<'_> {
        // Serialize send through answer so a timeout quarantines that exact context.
        pub(super) fn evaluate(
            mut self,
            script: &PacScript,
            target: &Target,
            budget: Cutoff,
        ) -> Result<String> {
            if budget.expired() {
                return Err(Error::Script(crate::ScriptFailure::BudgetSpent));
            }
            let tx = match &*self.0 {
                Worker::Running(tx) => tx.clone(),
                Worker::Stuck(until) => {
                    if !until.expired() {
                        return Err(Error::Script(crate::ScriptFailure::Quarantined));
                    }
                    let tx = start(
                        std::sync::Arc::<_>::clone(&script.text),
                        &budget,
                        script.runtime.clone(),
                    )?;
                    *self.0 = Worker::Running(tx.clone());
                    tx
                }
            };
            let (reply, rx) = async_channel::bounded(1);
            let wait_budget = budget.clone();
            let question = Question {
                url: target.pac_url(),
                host: target.host(),
                reply,
                budget,
            };
            let asked = tx.send(question).ok();
            match asked.map(|()| answer(&wait_budget, &rx)) {
                Some(Ok(answer)) => answer,
                _ => {
                    let clock = Arc::clone(&script.runtime.clock);
                    *self.0 = Worker::Stuck(Cutoff::after(clock, script.runtime.tuning.quarantine));
                    drop(self);
                    straumr_diagnostics::report!(
                        straumr_diagnostics::Event::ProxyPacWorkerQuarantined
                    );
                    Err(Error::Script(crate::ScriptFailure::NoAnswer))
                }
            }
        }
    }
}

fn start(text: Arc<str>, budget: &Cutoff, runtime: Runtime) -> Result<Sender<Question>> {
    if budget.expired() {
        return Err(Error::Script(crate::ScriptFailure::LoadTimeout));
    }
    let slot = SCRIPT_WORKERS
        .try_acquire()
        .ok_or(Error::Script(crate::ScriptFailure::WorkerCapacity))?;
    let (tx, rx) = mpsc::channel();
    let (ready_tx, ready) = async_channel::bounded(1);
    let worker_budget = budget.clone();
    straumr_diagnostics::NamedThread::new("pac")
        .with_stack_size(limits::SCRIPT_STACK)
        .spawn(move || {
            let _slot = slot;
            RUNTIME.set(runtime);
            work(&text, worker_budget, &ready_tx, &rx);
        })
        .map_err(|_| Error::Script(ScriptFailure::WorkerStart))?;
    answer(budget, &ready).map_err(|why| {
        Error::Script(match why {
            NoAnswer::Expired => ScriptFailure::LoadTimeout,
            NoAnswer::Gone => ScriptFailure::Engine,
        })
    })??;
    Ok(tx)
}
fn work(
    text: &str,
    budget: Cutoff,
    ready: &async_channel::Sender<Result<()>>,
    questions: &Receiver<Question>,
) {
    // Top-level code may call the host functions too.
    arm(budget);
    let mut context = match load(text) {
        Ok(context) => context,
        Err(why) => {
            drop(ready.try_send(Err(Error::Script(why))));
            return;
        }
    };
    drop(ready.try_send(Ok(())));
    while let Ok(q) = questions.recv() {
        arm(q.budget);
        // What a script throws can quote the URL, so it is not passed on.
        let answer = ask(&mut context, &q.url, &q.host)
            .map_err(|_| Error::Script(crate::ScriptFailure::Threw))
            .and_then(|a| a.ok_or(Error::Script(crate::ScriptFailure::NotText)));
        drop(q.reply.try_send(answer));
    }
}
fn entry(context: &mut Context) -> JsResult<JsFunction> {
    context
        .global_object()
        .get(JsString::from(ENTRY_POINT), context)?
        .as_object()
        .and_then(JsFunction::from_object)
        .ok_or_else(|| JsError::from_opaque(JsValue::undefined()))
}
/// Keep engine execution limits distinct from shortages reported by host functions.
fn load(text: &str) -> std::result::Result<Context, ScriptFailure> {
    let mut context = engine().map_err(|_| ScriptFailure::Engine)?;
    let loaded = context
        .eval(Code::from_bytes(text))
        .and_then(|_| entry(&mut context));
    let Err(error) = loaded else {
        return Ok(context);
    };
    // First: what a host function throws can be caught, and lead to another
    // failure further on.
    let shortage = BUDGET.with_borrow(|budget| budget.as_ref().and_then(|b| b.shortage));
    Err(shortage.unwrap_or_else(|| match error.as_engine() {
        Some(EngineError::RuntimeLimit(_)) => ScriptFailure::ExecutionLimit,
        Some(_) => ScriptFailure::Engine,
        None => ScriptFailure::DoesNotLoad,
    }))
}
/// All that a script finds there.
fn engine() -> JsResult<Context> {
    let dates = RUNTIME.with_borrow(|runtime| runtime.dates.as_ref().map(Arc::clone));
    let mut builder = Context::builder();
    if let Some(dates) = dates {
        let clock = std::rc::Rc::new(ScriptClock {
            monotonic: Default::default(),
            dates,
        });
        builder = builder.clock(std::rc::Rc::clone(&clock)).host_hooks(clock);
    }
    let mut context = builder.build()?;
    let vm_limits = context.runtime_limits_mut();
    vm_limits.set_loop_iteration_limit(limits::LOOP_ITERATIONS);
    vm_limits.set_recursion_limit(limits::RECURSION);
    for &(name, args, function) in FUNCTIONS {
        context.register_global_builtin_callable(
            JsString::from(name),
            args,
            // Every host function passes here. The budget is let go before the
            // function runs, which can use it and call another one.
            NativeFunction::from_copy_closure(move |this, args, context| {
                spend(|_| Some(()))?;
                function(this, args, context)
            }),
        )?;
    }
    context.eval(Code::from_bytes(PRELUDE))?;
    Ok(context)
}
/// None is a value that is not a string, which browsers count as a failure.
fn ask(context: &mut Context, url: &str, host: &str) -> JsResult<Option<String>> {
    let args = [url, host].map(|s| JsValue::from(JsString::from(s)));
    let answer = entry(context)?.call(&JsValue::undefined(), &args, context)?;
    Ok(answer.as_string().map(|s| s.to_std_string_lossy()))
}

type Function = fn(&JsValue, &[JsValue], &mut Context) -> JsResult<JsValue>;
fn arg(args: &[JsValue], i: usize, context: &mut Context) -> JsResult<String> {
    Ok(args
        .get_or_undefined(i)
        .to_string(context)?
        .to_std_string_lossy())
}
fn string(text: &str) -> JsResult<JsValue> {
    Ok(JsString::from(text).into())
}
fn joined(list: &[IpAddr]) -> JsResult<JsValue> {
    let list: Vec<_> = list.iter().map(ToString::to_string).collect();
    string(&list.join(";"))
}
const FUNCTIONS: &[(&str, usize, Function)] = &[
    ("dnsResolve", 1, |_, a, c| {
        match resolve(&arg(a, 0, c)?)?.iter().find(|a| a.is_ipv4()) {
            Some(ip) => string(&ip.to_string()),
            None => Ok(JsValue::null()),
        }
    }),
    ("dnsResolveEx", 1, |_, a, c| {
        joined(&resolve(&arg(a, 0, c)?)?)
    }),
    ("isResolvable", 1, |_, a, c| {
        Ok(resolve(&arg(a, 0, c)?)?.iter().any(IpAddr::is_ipv4).into())
    }),
    ("isResolvableEx", 1, |_, a, c| {
        Ok((!resolve(&arg(a, 0, c)?)?.is_empty()).into())
    }),
    ("myIpAddress", 0, |_, _, _| {
        string(
            &own_address(false)
                .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST))
                .to_string(),
        )
    }),
    ("myIpAddressEx", 0, |_, _, _| {
        let own: Vec<_> = [true, false].into_iter().filter_map(own_address).collect();
        joined(&own)
    }),
    ("isInNet", 3, |_, a, c| {
        let (host, net, mask) = (arg(a, 0, c)?, arg(a, 1, c)?, arg(a, 2, c)?);
        let (Some(net), Some(mask)) = (reference_ipv4(&net), reference_ipv4(&mask)) else {
            return Ok(false.into());
        };
        let within = |ip: &IpAddr| match ip {
            IpAddr::V4(ip) => (ip.to_bits() ^ net.to_bits()) & mask.to_bits() == 0,
            IpAddr::V6(_) => false,
        };
        let host = match reference_ipv4(&host) {
            Some(ip) => vec![IpAddr::V4(ip)],
            None => resolve(&host)?,
        };
        Ok(host.iter().find(|a| a.is_ipv4()).is_some_and(within).into())
    }),
    ("isInNetEx", 2, |_, a, c| {
        let (ip, prefix) = (arg(a, 0, c)?, arg(a, 1, c)?);
        let parsed = prefix.split_once('/').and_then(|(net, bits)| {
            let (net, bits) = (net.parse::<IpAddr>().ok()?, bits.parse::<u8>().ok()?);
            let max = if net.is_ipv4() { 32 } else { 128 };
            (bits <= max).then_some((ip.parse().ok()?, net, bits))
        });
        // As browsers, an address and a prefix of the other family compare
        // through the IPv4-mapped form.
        let within = |ip: IpAddr, net: IpAddr, bits: u8| match (ip, net) {
            (IpAddr::V4(v4), IpAddr::V6(_)) => contains(net, bits, v4.to_ipv6_mapped().into()),
            (IpAddr::V6(_), IpAddr::V4(_)) => contains(net, bits, ip.to_canonical()),
            _ => contains(net, bits, ip),
        };
        Ok(parsed
            .is_some_and(|(ip, net, bits)| within(ip, net, bits))
            .into())
    }),
    ("sortIpAddressList", 1, |_, a, c| {
        let list = arg(a, 0, c)?;
        let parsed: Option<Vec<IpAddr>> = list
            .split(';')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.parse().ok())
            .collect();
        let Some(mut list) = parsed else {
            return Ok(false.into());
        };
        // Version 6 first, as the extension that defines this asks for.
        list.sort_by_key(|ip| (ip.is_ipv4(), *ip));
        joined(&list)
    }),
    ("getClientVersion", 0, |_, _, _| string("1.0")),
    // Every character but `*` and `?` is literal, where browsers turn the
    // pattern into a regex and leave the other metacharacters live. That is
    // on purpose: an unparenthesised `|` there anchors only one branch, so a
    // client can pick its own URL into a rule.
    ("shExpMatch", 2, |_, a, c| {
        let (text, pattern) = (arg(a, 0, c)?, arg(a, 1, c)?);
        Ok(spend(|b| glob_within(&pattern, &text, &mut b.meter()))?.into())
    }),
    ("isPlainHostName", 1, |_, a, c| {
        // As Chromium: an address literal is not plain, but `[::1]` is.
        let host = arg(a, 0, c)?;
        Ok((!host.contains('.') && host.parse::<IpAddr>().is_err()).into())
    }),
    // The argument is a literal suffix, including any dot supplied by the script.
    ("dnsDomainIs", 2, |_, a, c| {
        let (host, domain) = (arg(a, 0, c)?, arg(a, 1, c)?);
        Ok(host
            .to_ascii_lowercase()
            .ends_with(&domain.to_ascii_lowercase())
            .into())
    }),
    // The reference is `host == hostdom || hostdom.startsWith(host + ".")`, so
    // a partly qualified host matches too.
    ("localHostOrDomainIs", 2, |_, a, c| {
        let (host, full) = (arg(a, 0, c)?, arg(a, 1, c)?);
        let (h, f) = (host.as_bytes(), full.as_bytes());
        Ok((h.eq_ignore_ascii_case(f)
            || f.len() > h.len() && f[h.len()] == b'.' && f[..h.len()].eq_ignore_ascii_case(h))
        .into())
    }),
    ("isValidIpAddress", 1, |_, a, c| {
        Ok(reference_ipv4(&arg(a, 0, c)?).is_some().into())
    }),
    ("dnsDomainLevels", 1, |_, a, c| {
        Ok((arg(a, 0, c)?.matches('.').count() as f64).into())
    }),
    ("convert_addr", 1, |_, a, c| {
        Ok(convert_addr(&arg(a, 0, c)?).into())
    }),
    ("alert", 1, |_, _, _| Ok(JsValue::undefined())),
];

/// What one call may spend in the host functions. Boa's loop and recursion
/// limits count bytecode, and the caller's timeout only stops waiting, so
/// native work has to bound itself or it keeps the worker thread busy after
/// the caller has gone on. Running out throws instead of answering false: a
/// false would let a client pad its own URL until a rule stops matching.
/// Adapted from rama-pac's per-evaluation budget under MIT. See NOTICE.
struct WorkBudget {
    /// Glob work, bytes scanned and characters compared, across every
    /// `shExpMatch` of the call. Far above what a real rule set spends.
    steps: u64,
    /// Names sent to the resolver. Repeats are answered from `NAMES`.
    lookups: u32,
    /// Every host function checks this on entry, and throws once it has
    /// passed. Besides that only a glob checks it while it matches, and a DNS
    /// lookup before and after. The others end their work first.
    deadline: Cutoff,
    /// Why a host function could not do its work, if one could not. The script
    /// is not to blame for what it makes of that.
    shortage: Option<ScriptFailure>,
}
thread_local! {
    /// Of the one script that runs on this thread.
    static NAMES: RefCell<HashMap<String, (Instant, Vec<IpAddr>)>> = RefCell::default();
    static RUNTIME: RefCell<Runtime> = RefCell::default();
    static BUDGET: RefCell<Option<WorkBudget>> = const { RefCell::new(None) };
}
impl WorkBudget {
    /// The glob meter: its steps, and the deadline, which it also checks
    /// while a match runs.
    fn meter(&mut self) -> Meter<'_, impl Fn() -> bool + '_> {
        let Self {
            steps, deadline, ..
        } = self;
        let deadline: &Cutoff = deadline;
        Meter::new(steps, move || deadline.expired())
    }
}
/// A fresh budget for the call about to run.
fn arm(deadline: Cutoff) {
    BUDGET.set(Some(WorkBudget {
        steps: limits::GLOB_STEPS,
        lookups: limits::LOOKUPS_PER_CALL,
        deadline,
        shortage: None,
    }));
}
/// Note that a host function had to do without something.
fn fell_short() {
    BUDGET.with_borrow_mut(|budget| {
        if let Some(budget) = budget {
            budget.shortage.get_or_insert(ScriptFailure::Limit);
        }
    });
}
/// Run `work` against this call's budget; None from it means spent.
fn spend<T>(work: impl FnOnce(&mut WorkBudget) -> Option<T>) -> JsResult<T> {
    let exhausted = || -> JsError {
        boa_engine::JsNativeError::range()
            .with_message("the host function budget of this call is spent")
            .into()
    };
    BUDGET.with_borrow_mut(|budget| {
        let budget = budget.as_mut().ok_or_else(exhausted)?;
        let done = if budget.deadline.expired() {
            None
        } else {
            work(budget)
        };
        done.ok_or_else(|| {
            let why = if budget.deadline.expired() {
                ScriptFailure::LoadTimeout
            } else {
                ScriptFailure::Limit
            };
            budget.shortage = Some(why);
            exhausted()
        })
    })
}
/// The PAC reference's dotted quad: four groups of one to three digits, each
/// at most 255. Leading zeros are decimal, which `Ipv4Addr` refuses.
fn reference_ipv4(text: &str) -> Option<Ipv4Addr> {
    let mut octets = [0u8; 4];
    let mut groups = text.split('.');
    for octet in &mut octets {
        let group = groups.next()?;
        if group.is_empty() || group.len() > 3 || !group.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        *octet = group.parse().ok()?;
    }
    groups.next().is_none().then_some(Ipv4Addr::from(octets))
}
/// The reference computes this with JS bitwise operators: each group is
/// coerced to a number (one that is not contributes 0) and the result is a
/// signed int32, so `255.255.255.255` is -1. Adapted from rama-pac under MIT.
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "the operand is finite and reduced to 0..2^32 first, as JS ToUint32 does"
)]
fn convert_addr(text: &str) -> f64 {
    let mut groups = text.split('.');
    let mut bits = 0u32;
    for shift in [24u32, 16, 8, 0] {
        let octet = groups
            .next()
            .and_then(js_number)
            .filter(|n| n.is_finite())
            .map_or(0, |n| (n.trunc().rem_euclid(4_294_967_296.0) as u32) & 0xff);
        bits |= octet << shift;
    }
    f64::from(bits.cast_signed())
}
/// A group as JS `Number()` reads it, or None for NaN.
fn js_number(group: &str) -> Option<f64> {
    let group = group.trim_matches(|c: char| c.is_whitespace() || c == '\u{feff}');
    if group.is_empty() {
        return Some(0.0);
    }
    let radix = |prefix: &str, radix: u32| {
        group
            .strip_prefix(prefix)
            .or_else(|| group.strip_prefix(&prefix.to_ascii_uppercase()))
            .map(|digits| u64::from_str_radix(digits, radix).ok().map(|v| v as f64))
    };
    if let Some(n) = radix("0x", 16)
        .or_else(|| radix("0o", 8))
        .or_else(|| radix("0b", 2))
    {
        return n;
    }
    // Rust accepts spellings JS does not, such as "inf" and "nan".
    if group
        .bytes()
        .any(|b| b.is_ascii_alphabetic() && !matches!(b, b'e' | b'E'))
        && !group.trim_start_matches(['+', '-']).starts_with("Infinity")
    {
        return None;
    }
    group.parse().ok()
}
/// The system resolver has no time limit, so it runs on a thread that may be
/// left behind.
fn resolve(host: &str) -> JsResult<Vec<IpAddr>> {
    if let Ok(ip) = host.parse() {
        return Ok(vec![ip]);
    }
    let (now, ttl, timeout) = RUNTIME.with_borrow(|runtime| {
        (
            runtime.clock.now(),
            runtime.tuning.dns_ttl,
            runtime.tuning.dns_timeout,
        )
    });
    let cached = NAMES.with_borrow_mut(|names| {
        names.retain(|_, (at, _)| now.saturating_duration_since(*at) < ttl);
        names.get(host).map(|(_, list)| list.clone())
    });
    if let Some(list) = cached {
        return Ok(list);
    }
    let wait = spend(|b| {
        b.lookups = b.lookups.checked_sub(1)?;
        Some(b.deadline.within(timeout))
    })?;
    let unable = || {
        fell_short();
        JsError::from_opaque(JsValue::undefined())
    };
    let name = host.to_string();
    let answer = aside(&wait, &DNS_LOOKUPS, move |_slot| {
        (name.as_str(), 0)
            .to_socket_addrs()
            .map(|l| l.map(|a| a.ip()).collect())
    });
    // To the script, a name that is not found in time does not exist.
    let list: Vec<_> = match answer {
        Ok(Ok(list)) => list,
        Ok(Err(e)) if !lookup_broke(&e) => Vec::new(),
        Err(Unanswered::Capacity) => return Err(unable()),
        // Bound, so that the error counts as read where no other code reads it.
        Err(Unanswered::Start(_error)) => return Err(unable()),
        _ => {
            fell_short();
            Vec::new()
        }
    };
    // An exhausted evaluation deadline must never produce a false DNS predicate.
    spend(|_| Some(()))?;
    let at = RUNTIME.with_borrow(|runtime| runtime.clock.now());
    NAMES.with_borrow_mut(|names| {
        // Capacity bounds what we remember. It must never turn a new
        // lookup into a negative answer for the rest of the TTL.
        if names.len() >= limits::CACHED_NAMES
            && let Some(oldest) = names
                .iter()
                .min_by_key(|(_, (at, _))| *at)
                .map(|(name, _)| name.clone())
        {
            names.remove(&oldest);
        }
        names.insert(host.into(), (at, list.clone()));
        Ok(list)
    })
}
/// The source address of the default route. Connecting a UDP socket only
/// asks the routing table and sends nothing.
fn own_address(v6: bool) -> Option<IpAddr> {
    let (bind, peer) = if v6 {
        ("[::]:0", "[2001:db8::1]:9")
    } else {
        ("0.0.0.0:0", "192.0.2.1:9")
    };
    let ask = || {
        let socket = UdpSocket::bind(bind)?;
        socket.connect(peer)?;
        socket.local_addr()
    };
    use std::io::ErrorKind::{AddrNotAvailable, HostUnreachable, NetworkDown, NetworkUnreachable};
    match ask() {
        Ok(address) => Some(address.ip()),
        // There is no route, and so no address.
        Err(e)
            if matches!(
                e.kind(),
                AddrNotAvailable | HostUnreachable | NetworkDown | NetworkUnreachable
            ) =>
        {
            None
        }
        // It is not known. A host without IPv6 can end here as well, which
        // matters only to a script that then does not load.
        Err(_) => {
            fell_short();
            None
        }
    }
}
/// Unix reserves raw resolver errors for system failures. Winsock also
/// assigns codes to missing names, so only count known resource failures there.
fn lookup_broke(e: &std::io::Error) -> bool {
    straumr_time::tcp::exhausted(e) || (cfg!(unix) && e.raw_os_error().is_some())
}
