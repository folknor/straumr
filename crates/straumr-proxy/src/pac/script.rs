//! PAC scripts on the Boa engine. Each script has its own thread, so one that
//! does not finish is left behind and its caller goes on.
#[cfg(any(test, not(any(windows, target_os = "macos"))))]
use super::wpad::{self, Candidate};
#[cfg(any(test, not(target_os = "macos")))]
use super::{Pac, Source, parse_pac_result};
#[cfg(any(test, not(target_os = "macos")))]
use crate::work::{Allowance, Flight};
use crate::{
    Error, Result, Target,
    bypass::{Meter, contains, glob_within},
    work::{Runner, Turn},
};
use boa_engine::{
    Context, JsArgs, JsError, JsResult, JsString, JsValue, NativeFunction, Source as Code,
    error::EngineError, object::builtins::JsFunction,
};
#[cfg(any(test, not(any(windows, target_os = "macos"))))]
use futures_lite::{AsyncRead, AsyncWrite};
use std::{
    cell::RefCell,
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, ToSocketAddrs, UdpSocket},
    sync::{
        Arc, Mutex,
        mpsc::{self, Receiver, Sender},
    },
    thread,
    time::{Duration, Instant},
};

#[cfg(any(test, not(target_os = "macos")))]
use crate::PacFailureCause as Cause;
use crate::ScriptFailure;
use crate::aside::{Unanswered, aside};
#[cfg(any(test, not(any(windows, target_os = "macos"))))]
use crate::aside::{Unread, read_within};
use crate::tuning::{NoAnswer, answer, pac as limits};
use straumr_http::Cutoff;

#[cfg(any(test, not(any(windows, target_os = "macos"))))]
use std::{
    pin::Pin,
    sync::atomic::{AtomicU8, Ordering::SeqCst},
    task::{Context as TaskContext, Poll, ready},
};

/// The date and time functions, which follow Chromium.
const PRELUDE: &str = include_str!("prelude.js");
/// The function that every script defines.
const ENTRY_POINT: &str = "FindProxyForURL";
// A timed-out lookup retains its permit until the system resolver returns.
static DNS_LOOKUPS: async_lock::Semaphore = async_lock::Semaphore::new(limits::DNS_WORKERS);
static SCRIPT_WORKERS: async_lock::Semaphore = async_lock::Semaphore::new(limits::SCRIPT_WORKERS);
// So does a read of a file that does not end.
#[cfg(any(test, not(any(windows, target_os = "macos"))))]
static FILE_READS: async_lock::Semaphore = async_lock::Semaphore::new(limits::SCRIPT_READERS);

#[derive(Clone)]
struct Runtime {
    clock: Arc<dyn straumr_http::Clock>,
    tuning: crate::PacTuning,
}

impl Default for Runtime {
    fn default() -> Self {
        Self {
            clock: Arc::new(straumr_http::SystemClock),
            tuning: crate::PacTuning::default(),
        }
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
    worker: Mutex<Worker>,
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
        Self::load_inline(text, timeout, Runtime { clock, tuning })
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
        let worker = Mutex::new(Worker::Running(start(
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
        // One mutable JavaScript context lives on the worker. Serialize
        // sending and receiving so a timeout quarantines that exact context.
        // The caller has the turn, so this waits for nobody.
        let mut worker = crate::util::lock(&self.worker);
        if budget.expired() {
            return Err(Error::Script(crate::ScriptFailure::BudgetSpent));
        }
        let tx = match &*worker {
            Worker::Running(tx) => tx.clone(),
            Worker::Stuck(until) => {
                if !until.expired() {
                    return Err(Error::Script(crate::ScriptFailure::Quarantined));
                }
                let tx = start(
                    std::sync::Arc::<_>::clone(&self.text),
                    &budget,
                    self.runtime.clone(),
                )?;
                *worker = Worker::Running(tx.clone());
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
                let clock = Arc::clone(&self.runtime.clock);
                *worker = Worker::Stuck(Cutoff::after(clock, self.runtime.tuning.quarantine));
                drop(worker);
                straumr_diagnostics::report!(straumr_diagnostics::Event::ProxyPacWorkerQuarantined);
                Err(Error::Script(crate::ScriptFailure::NoAnswer))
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
    thread::Builder::new()
        .name("straumr-pac".into())
        .stack_size(limits::SCRIPT_STACK)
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
    let mut context = Context::default();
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
    NAMES.with_borrow_mut(|names| {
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
/// Whether the system could not look up a name, where it says so. Unix has a code
/// only for a failure of its own and not for a name that does not exist. Windows
/// has one for everything: these are WSAEMFILE and WSAENOBUFS.
fn lookup_broke(e: &std::io::Error) -> bool {
    e.kind() == std::io::ErrorKind::OutOfMemory
        || e.raw_os_error()
            .is_some_and(|code| !cfg!(windows) || matches!(code, 10024 | 10055))
}

// CFNetwork runs every script of a resolver on macOS.
#[cfg(any(test, not(target_os = "macos")))]
enum Loaded {
    Script(Arc<PacScript>),
    #[cfg(any(test, not(any(windows, target_os = "macos"))))]
    /// No way to the script, or none on this network.
    Unreachable,
    Failed(Cause),
    /// A local resource limit or a shortened deadline says nothing about
    /// the script, so whoever asks next tries again.
    Hurried(Cause),
}
#[cfg(any(test, not(target_os = "macos")))]
impl Cause {
    fn is_about_source(&self, whole: bool) -> bool {
        use crate::{PacFetchFailure as Fetch, WpadFailure as Discovery};
        match self {
            Self::Fetch(Fetch::ReaderCapacity | Fetch::ReaderStart)
            | Self::Discovery(Discovery::ReaderCapacity | Discovery::ReaderStart)
            | Self::Evaluate(
                ScriptFailure::WorkerCapacity
                | ScriptFailure::WorkerStart
                | ScriptFailure::Limit
                | ScriptFailure::BudgetSpent
                | ScriptFailure::CacheCapacity,
            ) => false,
            Self::Fetch(Fetch::Deadline)
            | Self::Discovery(Discovery::LeaseDeadline | Discovery::DomainDeadline)
            | Self::Evaluate(ScriptFailure::LoadTimeout) => whole,
            Self::Fetch(
                Fetch::Location
                | Fetch::FileUnreadable
                | Fetch::TooLong
                | Fetch::Redirect
                | Fetch::Failed
                | Fetch::Refused,
            )
            | Self::Discovery(Discovery::Lease | Discovery::Domain)
            | Self::Evaluate(
                ScriptFailure::TooLong
                | ScriptFailure::Quarantined
                | ScriptFailure::NoAnswer
                | ScriptFailure::Engine
                | ScriptFailure::ExecutionLimit
                | ScriptFailure::DoesNotLoad
                | ScriptFailure::Threw
                | ScriptFailure::NotText
                | ScriptFailure::UnusableAnswer,
            )
            | Self::Native(_)
            | Self::Unreachable => true,
        }
    }
}

#[cfg(any(test, not(target_os = "macos")))]
impl Loaded {
    fn on(self, whole: bool) -> Self {
        match self {
            Self::Failed(why) if !why.is_about_source(whole) => Self::Hurried(why),
            loaded => loaded,
        }
    }
}
#[cfg(any(test, not(target_os = "macos")))]
type CachedScript = Arc<Flight<Loaded>>;
#[cfg(any(test, not(target_os = "macos")))]
pub(super) struct Cache {
    entries: Mutex<HashMap<Source, CachedScript>>,
    runtime: Runtime,
}
#[cfg(any(test, not(target_os = "macos")))]
impl Cache {
    pub fn new(clock: Arc<dyn straumr_http::Clock>, tuning: crate::PacTuning) -> Self {
        Self {
            entries: Mutex::default(),
            runtime: Runtime { clock, tuning },
        }
    }

    fn entry(&self, source: &Source) -> Result<CachedScript> {
        // The application supplies the clock and can re-enter the resolver.
        let now = self.runtime.clock.now();
        let mut cache = crate::util::lock(&self.entries);
        cache.retain(|_, entry| {
            // Asked first: a load can end, and let go, in between.
            let held = Arc::get_mut(entry).is_none();
            match entry.done() {
                Some((at, loaded)) => {
                    now.saturating_duration_since(at)
                        < match loaded {
                            Loaded::Script(_) => self.runtime.tuning.script_ttl,
                            Loaded::Hurried(_) => Duration::ZERO,
                            _ => self.runtime.tuning.failure_ttl,
                        }
                }
                // Every caller gave up before the script was asked for.
                None => held,
            }
        });
        if let Some(entry) = cache.get(source) {
            return Ok(Arc::clone(entry));
        }
        if cache.len() >= limits::CACHED_SCRIPTS {
            let oldest = cache
                .iter()
                .filter(|(_, entry)| Arc::strong_count(entry) == 1)
                .filter_map(|(key, entry)| entry.done().map(|(at, _)| (at, key)))
                .min_by_key(|(at, _)| *at)
                .map(|(_, key)| key.clone())
                .ok_or_else(|| {
                    source.failure(crate::PacFailureCause::Evaluate(
                        crate::ScriptFailure::CacheCapacity,
                    ))
                })?;
            cache.remove(&oldest);
        }
        let entry = CachedScript::default();
        cache.insert(source.clone(), Arc::clone(&entry));
        Ok(entry)
    }

    /// As if a search had ended this way: with this failure, or with nothing.
    #[cfg(all(test, not(any(windows, target_os = "macos"))))]
    pub fn searched(&self, failure: Option<Cause>) {
        let entry = self.entry(&Source::Detect).unwrap();
        let mut time = Allowance::new(Arc::clone(&self.runtime.clock), Duration::MAX);
        let loaded = move |_: &Cutoff| failure.map_or(Loaded::Unreachable, Loaded::Failed);
        futures_lite::future::block_on(entry.join(&Runner::Caller, &mut time, loaded));
    }

    pub async fn evaluate(
        &self,
        source: &Source,
        target: &Target,
        runner: &Runner,
        time: &mut Allowance,
    ) -> Result<Pac> {
        if matches!(source, Source::Text(text) if text.len() > limits::SCRIPT_BYTES) {
            return Err(source.failure(crate::PacFailureCause::Evaluate(
                crate::ScriptFailure::TooLong,
            )));
        }
        let entry = self.entry(source)?;
        // Time that was spent before the load says nothing about the script,
        // so it is no failure to keep, nor a network without one.
        if entry.done().is_none() && time.is_spent() {
            return Err(source.failure(crate::PacFailureCause::Evaluate(
                crate::ScriptFailure::BudgetSpent,
            )));
        }
        let (named, runtime) = (source.clone(), self.runtime.clone());
        let whole = time.is_whole();
        let load = move |budget: &Cutoff| load_source(&named, budget, &runtime).on(whole);
        match entry.join(runner, time, load).await {
            Loaded::Script(script) => script
                .find_on(target, runner, time)
                .await
                .and_then(|answer| parse_pac_result(&answer))
                .map(Pac::Routes)
                .map_err(|error| match error {
                    Error::Script(why) => source.failure(crate::PacFailureCause::Evaluate(why)),
                    other => other,
                }),
            #[cfg(any(test, not(any(windows, target_os = "macos"))))]
            Loaded::Unreachable => Ok(Pac::Unreachable),
            Loaded::Failed(why) | Loaded::Hurried(why) => Err(source.failure(*why)),
        }
    }
}
#[cfg(any(test, not(target_os = "macos")))]
fn load_source(source: &Source, budget: &Cutoff, runtime: &Runtime) -> Loaded {
    match source {
        Source::Text(text) => load_text(text, budget, runtime),
        #[cfg(any(test, not(any(windows, target_os = "macos"))))]
        Source::Location(url) => load_named(url, budget, runtime),
        #[cfg(any(test, not(any(windows, target_os = "macos"))))]
        Source::Detect => search(wpad::discover(budget), budget, runtime),
        #[cfg(all(not(test), windows))]
        Source::Location(_) | Source::Detect => unreachable!("native PAC handles remote sources"),
    }
}
#[cfg(any(test, not(target_os = "macos")))]
fn load_text(text: &str, budget: &Cutoff, runtime: &Runtime) -> Loaded {
    match PacScript::load(text, budget.left(), budget, runtime.clone()) {
        Ok(script) => Loaded::Script(Arc::new(script)),
        Err(Error::Script(why)) => Loaded::Failed(Cause::Evaluate(why)),
        Err(_) => Loaded::Failed(Cause::Evaluate(ScriptFailure::Engine)),
    }
}
/// Somebody said that the script is there: the settings, the application or
/// the lease of this network.
#[cfg(any(test, not(any(windows, target_os = "macos"))))]
fn load_named(url: &str, budget: &Cutoff, runtime: &Runtime) -> Loaded {
    match fetch(url, budget) {
        Ok(document) => load_text(&decode(document.bytes), budget, runtime),
        Err(failure) => failure.into(),
    }
}
/// The first candidate that is not known to be absent decides, as script or as
/// error. A nearer one that could not be judged may have the script that this
/// machine is meant to use, and one behind it may say `DIRECT` instead.
///
/// So a guessed host that swallows what it is sent fails the lookup. It looks
/// the same whether it is the script's server behind a broken path or an
/// address of the office asked for from home.
#[cfg(any(test, not(any(windows, target_os = "macos"))))]
fn search(
    candidates: impl IntoIterator<Item = wpad::Found>,
    budget: &Cutoff,
    runtime: &Runtime,
) -> Loaded {
    for candidate in candidates {
        let loaded = match candidate {
            Err(why) => Loaded::Failed(Cause::Discovery(why)),
            Ok(Candidate::Lease(url)) if !wpad::fetchable(&url) => {
                Loaded::Failed(Cause::Fetch(crate::PacFetchFailure::Location))
            }
            Ok(Candidate::Lease(url)) => load_named(&url, budget, runtime),
            Ok(Candidate::Guess(url)) => load_guessed(&url, budget, runtime),
        };
        if matches!(loaded, Loaded::Failed(_) | Loaded::Hurried(_)) {
            straumr_diagnostics::report!(straumr_diagnostics::Event::ProxyWpadCandidateFailed);
        }
        if !matches!(loaded, Loaded::Unreachable) {
            return loaded;
        }
    }
    // Every candidate is judged, so the time does not matter any more.
    Loaded::Unreachable
}
/// Nobody said that there is a script at this address, so its host can have
/// nothing to do with one. `Unreachable` if it says so, or gives something
/// else, also at the end of a redirect: a host that takes every name sends
/// everybody to its front page.
#[cfg(any(test, not(any(windows, target_os = "macos"))))]
fn load_guessed(url: &str, budget: &Cutoff, runtime: &Runtime) -> Loaded {
    use straumr_http::StatusCode;
    let document = match fetch(url, budget) {
        Ok(document) => document,
        // Every other status says no, not now or not to you, and not that
        // there is nothing.
        Err(FetchFailure::Status(
            StatusCode::NOT_FOUND | StatusCode::GONE | StatusCode::MISDIRECTED_REQUEST,
        )) => return Loaded::Unreachable,
        Err(failure) => return failure.into(),
    };
    let text = decode(document.bytes);
    match load_text(&text, budget, runtime) {
        // `OK` runs and throws, and a typo makes a script no JavaScript, so
        // neither says which one is a script. The name of its function does.
        // What is missed is a broken script that nowhere spells that name.
        Loaded::Failed(Cause::Evaluate(ScriptFailure::DoesNotLoad))
            if !document.declared && !text.contains(ENTRY_POINT) =>
        {
            Loaded::Unreachable
        }
        loaded => loaded,
    }
}
/// UTF-8, or else Latin-1.
#[cfg(any(test, not(any(windows, target_os = "macos"))))]
fn decode(bytes: Vec<u8>) -> String {
    match String::from_utf8(bytes) {
        Ok(text) => text.trim_start_matches('\u{feff}').into(),
        Err(e) => e.into_bytes().into_iter().map(char::from).collect(),
    }
}
#[cfg(any(test, not(any(windows, target_os = "macos"))))]
struct Document {
    bytes: Vec<u8>,
    /// Whether the server says that it is a PAC script.
    declared: bool,
}
#[cfg(any(test, not(any(windows, target_os = "macos"))))]
enum FetchFailure {
    /// There was no way to a server, or it hung up without a word.
    Unreachable,
    /// The server answered with this status.
    Status(straumr_http::StatusCode),
    Failed(crate::PacFetchFailure),
}
#[cfg(any(test, not(any(windows, target_os = "macos"))))]
impl From<FetchFailure> for Loaded {
    fn from(failure: FetchFailure) -> Self {
        Self::Failed(Cause::Fetch(match failure {
            FetchFailure::Unreachable => return Self::Unreachable,
            FetchFailure::Status(_) => crate::PacFetchFailure::Refused,
            FetchFailure::Failed(why) => why,
        }))
    }
}

/// What became of the connections of a fetch. The errors of HTTP do not say it:
/// half a head and none at all are one kind, and a request that was not handed
/// over yet does not learn why its connection ended.
#[cfg(any(test, not(any(windows, target_os = "macos"))))]
#[derive(Clone, Default)]
struct Line(Arc<AtomicU8>);
#[cfg(any(test, not(any(windows, target_os = "macos"))))]
impl Line {
    const HUNG_UP: u8 = 1;
    /// The peer sent something, or the connection failed in a way that is not
    /// the peer's hanging up. It stays that way.
    const OTHER: u8 = 2;

    fn note<T>(&self, result: &std::io::Result<T>) {
        use std::io::ErrorKind::*;
        // An error with a cause of its own is that of TLS, where somebody spoke.
        let hung_up = result.as_ref().err().is_some_and(|e| {
            e.get_ref().is_none()
                && matches!(
                    e.kind(),
                    ConnectionReset
                        | ConnectionAborted
                        | BrokenPipe
                        | UnexpectedEof
                        | NotConnected
                        | WriteZero
                )
        });
        match result {
            Ok(_) => {}
            Err(e) if e.kind() == Interrupted => {}
            Err(_) if hung_up => self.mark(Self::HUNG_UP),
            Err(_) => self.mark(Self::OTHER),
        }
    }
    fn mark(&self, what: u8) {
        self.0.fetch_max(what, SeqCst);
    }
    /// Without a word, and seen to be so.
    fn hung_up(&self) -> bool {
        self.0.load(SeqCst) == Self::HUNG_UP
    }
}
#[cfg(any(test, not(any(windows, target_os = "macos"))))]
struct Listening {
    connector: crate::http::HttpConnector,
    line: Line,
}
#[cfg(any(test, not(any(windows, target_os = "macos"))))]
struct Heard {
    io: Box<dyn straumr_http::Duplex>,
    line: Line,
}
#[cfg(any(test, not(any(windows, target_os = "macos"))))]
impl straumr_http::Connector for Listening {
    fn connect(&self, target: straumr_http::Target) -> straumr_http::Connect {
        let (connect, line) = (self.connector.connect(target), self.line.clone());
        Box::pin(async move {
            let transport = connect.await?;
            let io = transport.io;
            Ok(straumr_http::Transport {
                io: Box::new(Heard { io, line }),
                ..transport
            })
        })
    }
    /// The connector ends at the deadline by itself.
    fn connect_until<'a>(
        &'a self,
        target: straumr_http::Target,
        _: Option<&'a dyn straumr_http::Resolver>,
        _: &'a straumr_http::ClientLimits,
    ) -> straumr_http::ConnectUntil<'a> {
        self.connect(target)
    }
}
#[cfg(any(test, not(any(windows, target_os = "macos"))))]
impl AsyncRead for Heard {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut [u8],
    ) -> Poll<std::io::Result<usize>> {
        let result = ready!(Pin::new(&mut self.io).poll_read(cx, buf));
        match result {
            Ok(0) if buf.is_empty() => {}
            Ok(0) => self.line.mark(Line::HUNG_UP),
            Ok(_) => self.line.mark(Line::OTHER),
            Err(_) => self.line.note(&result),
        }
        Poll::Ready(result)
    }
}
#[cfg(any(test, not(any(windows, target_os = "macos"))))]
impl AsyncWrite for Heard {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let result = ready!(Pin::new(&mut self.io).poll_write(cx, buf));
        self.line.note(&result);
        Poll::Ready(result)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        let result = ready!(Pin::new(&mut self.io).poll_flush(cx));
        self.line.note(&result);
        Poll::Ready(result)
    }
    fn poll_close(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        let result = ready!(Pin::new(&mut self.io).poll_close(cx));
        self.line.note(&result);
        Poll::Ready(result)
    }
}

/// Only what is known to be no way to a script is `Unreachable`, since that
/// lets everyone who shares the cached result go past the script. The time is
/// not looked at again: a late wakeup could turn a server that refused into one
/// that was slow.
#[cfg(any(test, not(any(windows, target_os = "macos"))))]
fn judge(error: &straumr_http::Error, hung_up: bool) -> FetchFailure {
    use std::error::Error as _;
    use straumr_http::{ErrorKind, socket::DialError};
    let failed = FetchFailure::Failed;
    let own = error
        .source()
        .and_then(|source| source.downcast_ref::<crate::ConnectError>())
        .map(crate::ConnectError::error);
    let silent = match own {
        Some(Error::Timeout { .. }) => true,
        // The system gave up on an address that did not answer.
        Some(Error::Dial { source, .. }) => matches!(source, DialError::Silent(_)),
        _ => error.kind() == ErrorKind::TotalTimeout,
    };
    if silent {
        return failed(crate::PacFetchFailure::Deadline);
    }
    // A server that answered said where to go on.
    if error.redirected() {
        return failed(crate::PacFetchFailure::Redirect);
    }
    let ended = matches!(
        error.kind(),
        ErrorKind::Truncated | ErrorKind::Transport | ErrorKind::ConnectionClosed
    );
    if ended && hung_up || own.is_some_and(Error::unreachable) {
        return FetchFailure::Unreachable;
    }
    failed(crate::PacFetchFailure::Failed)
}

/// Nothing interrupts the read of a file whose server is gone, or of a pipe that
/// nobody writes to, so it runs on a thread that may be left behind.
#[cfg(any(test, not(any(windows, target_os = "macos"))))]
fn read_file(
    path: std::path::PathBuf,
    budget: &Cutoff,
) -> std::result::Result<Vec<u8>, crate::PacFetchFailure> {
    use crate::PacFetchFailure::{Deadline, FileUnreadable, ReaderCapacity, TooLong};
    let end = budget.clone();
    let read = aside(budget, &FILE_READS, move |_slot| {
        let file = std::fs::File::open(path).map_err(Unread::Failed)?;
        read_within(file, limits::SCRIPT_BYTES, &end)
    });
    match read {
        Ok(Ok(mut bytes)) => Ok(std::mem::take(&mut *bytes)),
        Ok(Err(Unread::TooLong)) => Err(TooLong),
        Err(Unanswered::Capacity) => Err(ReaderCapacity),
        Ok(Err(Unread::Expired)) | Err(Unanswered::Expired) => Err(Deadline),
        Ok(Err(Unread::Failed(_))) | Err(Unanswered::Gone) => Err(FileUnreadable),
        Err(Unanswered::Start(_)) => Err(crate::PacFetchFailure::ReaderStart),
    }
}

/// Fetch directly, without proxy credentials.
#[cfg(any(test, not(any(windows, target_os = "macos"))))]
fn fetch(location: &str, budget: &Cutoff) -> std::result::Result<Document, FetchFailure> {
    use FetchFailure::Failed;
    use straumr_http::{
        BlockingClient, Config, ErrorKind, LimitKind, Redirect, Request, http::header,
    };
    if budget.expired() {
        return Err(Failed(crate::PacFetchFailure::Deadline));
    }
    let url = url::Url::parse(location).map_err(|_| Failed(crate::PacFetchFailure::Location))?;
    if url.scheme() == "file" {
        let path = url
            .to_file_path()
            .map_err(|()| Failed(crate::PacFetchFailure::Location))?;
        let bytes = read_file(path, budget).map_err(Failed)?;
        return Ok(Document {
            bytes,
            declared: false,
        });
    }
    let connector =
        crate::ProxyConnector::new(crate::Resolver::direct()).with_timeout(Duration::MAX);
    let line = Line::default();
    // Give send_within the original cutoff and the client the same clock Arc.
    // Restarting the time left would add any delay before the request starts.
    let client = BlockingClient::new(Config {
        connector: Arc::new(Listening {
            connector: crate::http::HttpConnector::new(connector),
            line: line.clone(),
        }),
        clock: Some(Arc::clone(budget.clock())),
        // The budget is the only limit, also when it is long or off.
        connect_timeout: Duration::MAX,
        head_timeout: Duration::MAX,
        idle_timeout: Duration::MAX,
        total_timeout: Duration::MAX,
        redirects: Redirect::Follow(std::num::NonZeroUsize::new(limits::REDIRECTS).unwrap()),
        body_limit: limits::SCRIPT_BYTES as u64,
        idle_pool: None,
        ..Config::default()
    });
    let request = Request::get(location).map_err(|_| Failed(crate::PacFetchFailure::Location))?;
    let response = client
        .send_within(request, budget)
        .map_err(|error| judge(&error, line.hung_up()))?;
    // It says where to go on, and the client does not go there.
    if response.redirect_refused.is_some() {
        return Err(Failed(crate::PacFetchFailure::Redirect));
    }
    if response.status != straumr_http::StatusCode::OK {
        return Err(FetchFailure::Status(response.status));
    }
    // What the client decoded it does not list any more.
    let coded = response
        .headers
        .get_all(header::CONTENT_ENCODING)
        .iter()
        .flat_map(|value| value.as_bytes().split(|b| *b == b','))
        .map(<[u8]>::trim_ascii)
        .any(|coding| !coding.is_empty() && !coding.eq_ignore_ascii_case(b"identity"));
    if coded {
        return Err(Failed(crate::PacFetchFailure::Failed));
    }
    let declared = response
        .headers
        .get_all(header::CONTENT_TYPE)
        .iter()
        .filter_map(|value| value.as_bytes().split(|b| *b == b';').next())
        .any(|kind| {
            kind.trim_ascii()
                .eq_ignore_ascii_case(b"application/x-ns-proxy-autoconfig")
        });
    let bytes = response.bytes().map_err(|error| {
        Failed(match error.kind() {
            ErrorKind::TotalTimeout => crate::PacFetchFailure::Deadline,
            ErrorKind::Limit(LimitKind::DecodedBody) => crate::PacFetchFailure::TooLong,
            _ => crate::PacFetchFailure::Failed,
        })
    })?;
    Ok(Document { bytes, declared })
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_lite::future::{block_on, poll_once};

    fn run(body: &str, url: &str) -> Result<String> {
        let text = format!("function FindProxyForURL(url, host) {{ {body} }}");
        PacScript::new(&text, Duration::from_secs(5))?.find_proxy(&Target::parse(url)?)
    }
    #[test]
    fn discovery_clock_is_called_outside_the_script_cache_lock() {
        #[derive(Default)]
        struct Checking(std::sync::OnceLock<std::sync::Weak<Cache>>);
        impl straumr_http::Clock for Checking {
            fn now(&self) -> Instant {
                if let Some(cache) = self.0.get().and_then(std::sync::Weak::upgrade) {
                    assert!(cache.entries.try_lock().is_ok());
                }
                crate::tuning::monotonic_now()
            }
            fn sleep_until(&self, _: Instant) -> straumr_http::Sleep {
                Box::pin(std::future::pending())
            }
        }
        let clock = Arc::new(Checking::default());
        let cache = Arc::new(Cache::new(
            Arc::<Checking>::clone(&clock),
            crate::PacTuning::default(),
        ));
        clock.0.set(Arc::downgrade(&cache)).unwrap();
        let _entry = cache.entry(&Source::Detect).unwrap();
    }

    #[test]
    fn script_cache_distinguishes_sources_and_bounds_entries() {
        let cache = Cache::new(
            Arc::new(straumr_http::SystemClock),
            crate::PacTuning::default(),
        );
        let target = Target::parse("https://example.test/").unwrap();
        let timeout = LONG;
        let ask = |source: &Source| {
            let mut time = Allowance::new(Arc::clone(&cache.runtime.clock), timeout);
            block_on(cache.evaluate(source, &target, &Runner::Caller, &mut time))
        };
        for i in 0..2 * limits::CACHED_SCRIPTS {
            let location = Source::Location(format!("invalid URL {i}"));
            assert!(matches!(
                ask(&location),
                Err(Error::PacLookup {
                    cause: crate::PacFailureCause::Fetch(crate::PacFetchFailure::Location),
                    ..
                })
            ));
        }
        assert_eq!(cache.entries.lock().unwrap().len(), limits::CACHED_SCRIPTS);
        let text = Source::Text(format!("invalid URL {}", 2 * limits::CACHED_SCRIPTS - 1));
        assert!(matches!(
            ask(&text),
            Err(Error::PacLookup {
                cause: crate::PacFailureCause::Evaluate(crate::ScriptFailure::DoesNotLoad),
                ..
            })
        ));
    }

    /// Callers that give up before a place is free leave no entry that keeps
    /// other scripts out.
    #[test]
    fn abandoned_loads_do_not_fill_the_cache() {
        let clock: Arc<dyn straumr_http::Clock> = Arc::new(straumr_http::SystemClock);
        let cache = Cache::new(Arc::clone(&clock), crate::PacTuning::default());
        let target = Target::parse("https://example.test/").unwrap();
        let none = Runner::Pool(Arc::new(async_lock::Semaphore::new(0)));
        let time = || Allowance::new(Arc::clone(&clock), Duration::from_secs(5));
        let text = |i| {
            Source::Text(format!(
                "function FindProxyForURL(u, h) {{ return 'DIRECT'; }} // {i}"
            ))
        };
        block_on(async {
            for i in 0..=limits::CACHED_SCRIPTS {
                let (source, mut time) = (text(i), time());
                let ask = cache.evaluate(&source, &target, &none, &mut time);
                assert!(poll_once(ask).await.is_none());
            }
            let source = text(limits::CACHED_SCRIPTS + 1);
            let pool = Runner::pool();
            let answer = cache.evaluate(&source, &target, &pool, &mut time()).await;
            assert!(matches!(answer.unwrap(), Pac::Routes(_)));
        });
    }

    /// A caller that gives up while another one has the script is not asked
    /// for afterwards. The script counts its calls.
    #[test]
    fn an_abandoned_caller_leaves_the_queue() {
        let text = "var n = 0; function FindProxyForURL(u, h) { return '' + ++n; }";
        let script = Arc::new(PacScript::new(text, Duration::from_secs(5)).unwrap());
        let clock: Arc<dyn straumr_http::Clock> = Arc::new(straumr_http::SystemClock);
        let time = || Allowance::new(Arc::clone(&clock), Duration::from_secs(5));
        let target = Target::parse("https://example.test/").unwrap();
        let pool = Runner::pool();
        block_on(async {
            let turn = Runner::Caller.claim_turn(&script.turn).await;
            for _ in 0..3 {
                let mut time = time();
                assert!(
                    poll_once(script.find_on(&target, &pool, &mut time))
                        .await
                        .is_none()
                );
            }
            drop(turn);
            let answer = script.find_on(&target, &pool, &mut time()).await;
            assert_eq!(answer.unwrap(), "1");
        });
    }

    /// The same behind a caller that has the script on its own thread, held
    /// there by its clock.
    #[test]
    fn an_abandoned_caller_leaves_the_queue_behind_a_synchronous_one() {
        struct Held(Mutex<Option<(Sender<()>, Receiver<()>)>>);
        impl straumr_http::Clock for Held {
            fn now(&self) -> Instant {
                if let Some((entered, release)) = self.0.lock().unwrap().take() {
                    entered.send(()).unwrap();
                    release.recv().unwrap();
                }
                crate::tuning::monotonic_now()
            }
            fn sleep_until(&self, _: Instant) -> straumr_http::Sleep {
                Box::pin(std::future::pending())
            }
        }
        let text = "var n = 0; function FindProxyForURL(u, h) { return '' + ++n; }";
        let limit = Duration::from_secs(5);
        let script = Arc::new(PacScript::new(text, limit).unwrap());
        let clock: Arc<dyn straumr_http::Clock> = Arc::new(straumr_http::SystemClock);
        let time = || Allowance::new(Arc::clone(&clock), limit);
        let target = Target::parse("https://example.test/").unwrap();
        let pool = Runner::pool();
        let (entered_tx, entered) = mpsc::channel();
        let (release, hold) = mpsc::channel();
        let held = Arc::new(Held(Mutex::new(Some((entered_tx, hold)))));
        thread::scope(|scope| {
            let first = scope.spawn(|| {
                let mut time = Allowance::new(held, limit);
                block_on(script.find_on(&target, &Runner::Caller, &mut time))
            });
            entered.recv().unwrap();
            block_on(async {
                let mut own = time();
                let ask = script.find_on(&target, &pool, &mut own);
                assert!(poll_once(ask).await.is_none());
                release.send(()).unwrap();
                assert_eq!(first.join().unwrap().unwrap(), "1");
                let answer = script.find_on(&target, &pool, &mut time()).await;
                assert_eq!(answer.unwrap(), "2");
            });
        });
    }

    #[test]
    fn functions() {
        for (expression, expected) in [
            ("url + ' ' + host", "https://a.b.x/ a.b.x"),
            ("dnsDomainIs(host, '.B.x')", "true"),
            ("dnsDomainIs(host, '.c.x')", "false"),
            ("shExpMatch(host, '*.b.?')", "true"),
            ("shExpMatch(url, 'http:*')", "false"),
            ("isPlainHostName('intranet')", "true"),
            ("isPlainHostName(host)", "false"),
            ("localHostOrDomainIs('www', 'www.x')", "true"),
            ("localHostOrDomainIs('www.y', 'www.x')", "false"),
            ("dnsDomainLevels(host)", "2"),
            ("isInNet('10.1.2.3', '10.1.0.0', '255.255.0.0')", "true"),
            ("isInNet('10.2.2.3', '10.1.0.0', '255.255.0.0')", "false"),
            ("isInNet('10.1.2.3', 'x', '255.0.0.0')", "false"),
            ("isInNetEx('2001:db8::5', '2001:db8::/32')", "true"),
            ("isInNetEx('10.1.2.3', '11.0.0.0/8')", "false"),
            (
                "sortIpAddressList('10.0.0.9; 10.0.0.10;::1')",
                "::1;10.0.0.9;10.0.0.10",
            ),
            ("convert_addr('1.2.3.4')", "16909060"),
            // Signed int32, and a group that is not a number is 0.
            ("convert_addr('255.255.255.255')", "-1"),
            ("convert_addr('1.x.3.4')", "16777988"),
            ("convert_addr('0x10.0.0.1')", "268435457"),
            ("localHostOrDomainIs('www.x', 'www.x.y')", "true"),
            ("localHostOrDomainIs('ww', 'www.x')", "false"),
            ("localHostOrDomainIs('WWW', 'www.x')", "true"),
            ("isValidIpAddress('010.001.002.003')", "true"),
            ("isValidIpAddress('256.1.2.3')", "false"),
            ("isValidIpAddress('1.2.3')", "false"),
            ("isValidIpAddress('1.2.3.4.5')", "false"),
            ("isValidIpAddress('::1')", "false"),
            ("isInNet('010.1.2.3', '10.1.0.0', '255.255.0.0')", "true"),
            // `?` is one character, not one byte, and nothing else is special.
            ("shExpMatch('bücher.de', 'b?cher.de')", "true"),
            ("shExpMatch('bü', 'b??')", "false"),
            ("shExpMatch('vpn7.corp', 'vpn[0-9].corp')", "false"),
            ("shExpMatch('a.corp', 'a.corp|b.corp')", "false"),
            ("shExpMatch('foo5.jpg', '*o?.jpg')", "true"),
            ("shExpMatch('foo.jpg', '.jpg')", "false"),
            ("dnsResolve('192.0.2.7')", "192.0.2.7"),
            ("dnsResolve('name.invalid') === null", "true"),
            ("isResolvable('192.0.2.7')", "true"),
            ("myIpAddress().split('.').length", "4"),
            ("weekdayRange('SUN', 'SAT')", "true"),
            ("weekdayRange('XXX')", "false"),
            ("timeRange(0, 23)", "true"),
            ("dateRange('JAN', 'DEC', 'GMT')", "true"),
            ("dateRange(1999)", "false"),
        ] {
            let answer = run(
                &format!("return '' + ({expression});"),
                "https://a.b.x/secret?q",
            );
            assert_eq!(answer.unwrap(), expected, "{expression}");
        }
        assert_eq!(run("return '';", "http://a.x/").unwrap(), "");
        for bad in [
            "",
            "return null;",
            "return 5;",
            "throw url;",
            "return missing;",
            "return f(",
        ] {
            assert!(run(bad, "http://a.x/").is_err(), "{bad}");
        }
        assert!(PacScript::new("var x = 1;", Duration::from_secs(5)).is_err());
        assert!(
            PacScript::new(
                &" ".repeat(limits::SCRIPT_BYTES + 1),
                Duration::from_secs(5)
            )
            .is_err()
        );
    }
    #[test]
    fn file_size_is_checked_before_latin1_decoding() {
        let scratch = straumr_test_support::Scratch::new("pac-latin1");
        let path = scratch.path().join("proxy.pac");
        let source = Source::Location(url::Url::from_file_path(&path).unwrap().into());
        let timeout = LONG;
        let runtime = Runtime::default();
        let target = Target::parse("http://a.x/").unwrap();
        let mut bytes = b"function FindProxyForURL(u, h) { return 'DIRECT'; } //".to_vec();
        bytes.resize(limits::SCRIPT_BYTES, 0xe9);
        std::fs::write(&path, &bytes).unwrap();
        let Loaded::Script(script) = load_source(
            &source,
            &Cutoff::after(Arc::clone(&runtime.clock), timeout),
            &runtime,
        ) else {
            panic!("a Latin-1 PAC file at the byte limit should load");
        };
        assert_eq!(script.find_proxy(&target).unwrap(), "DIRECT");

        bytes.push(0xe9);
        std::fs::write(&path, &bytes).unwrap();
        assert!(matches!(
            load_source(
                &source,
                &Cutoff::after(Arc::clone(&runtime.clock), timeout),
                &runtime
            ),
            Loaded::Failed(crate::PacFailureCause::Fetch(
                crate::PacFetchFailure::TooLong
            ))
        ));
    }

    /// Nothing interrupts the opening of a pipe that nobody writes to.
    #[cfg(unix)]
    #[test]
    fn a_file_that_cannot_be_read_in_time_is_left_behind() {
        let scratch = straumr_test_support::Scratch::new("pac-pipe");
        let path = scratch.path().join("proxy.pac");
        assert!(
            straumr_test_support::require_peer("mkfifo")
                .arg(&path)
                .status()
                .unwrap()
                .success()
        );
        let source = Source::Location(url::Url::from_file_path(&path).unwrap().into());
        // Lets go of whoever still waits for a writer. For reading as well, or
        // it would wait for a reader itself.
        let (done, wait) = mpsc::channel::<()>();
        let writer = thread::spawn(move || {
            let _released = wait.recv_timeout(Duration::from_secs(10));
            let both = std::fs::File::options().read(true).write(true).open(path);
            drop(both.unwrap());
        });
        let (budget, runtime) = within(Duration::from_millis(50));
        let loaded = load_source(&source, &budget, &runtime);
        assert_eq!(verdict(&loaded), "Fetch(Deadline)");
        drop(done);
        writer.join().unwrap();
    }

    /// The time runs out behind each of the first readings of the clock in turn,
    /// as when the thread is held up there. The request begins among them. What
    /// a server does after that is no answer: one taken for unreachable would
    /// send everyone past the proxy for a while.
    #[test]
    fn a_fetch_held_up_past_its_end_is_out_of_time() {
        use std::io::{BufRead, BufReader, Write};
        struct Held {
            start: Instant,
            reads: Mutex<usize>,
            at: usize,
        }
        impl straumr_http::Clock for Held {
            fn now(&self) -> Instant {
                let mut reads = self.reads.lock().unwrap();
                *reads += 1;
                let held = if *reads > self.at { 10 } else { 0 };
                self.start + Duration::from_secs(held)
            }
            fn sleep_until(&self, _: Instant) -> straumr_http::Sleep {
                Box::pin(std::future::pending())
            }
        }
        let server = crate::testing::Server::new(|peer| {
            let mut peer = BufReader::new(peer);
            let body = "function FindProxyForURL(u, h) { return 'DIRECT'; }";
            // Empty if the client gave up before it asked.
            let head: Vec<_> = (&mut peer)
                .lines()
                .map_while(std::result::Result::ok)
                .take_while(|line| !line.is_empty())
                .collect();
            if !head
                .first()
                .is_some_and(|l| l.starts_with("GET /proxy.pac "))
            {
                return;
            }
            let _sent = write!(
                peer.get_mut(),
                "HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n{body}",
                body.len()
            );
        });
        let address = server.address();
        let load = |path: &str, at| {
            let clock = Arc::new(Held {
                start: crate::tuning::monotonic_now(),
                reads: Mutex::default(),
                at,
            });
            let runtime = Runtime {
                clock,
                tuning: crate::PacTuning::default(),
            };
            let budget = Cutoff::after(Arc::clone(&runtime.clock), Duration::from_secs(5));
            load_source(
                &Source::Location(format!("http://{address}/{path}")),
                &budget,
                &runtime,
            )
        };
        assert!(matches!(load("proxy.pac", usize::MAX), Loaded::Script(_)));
        assert!(matches!(load("closes", usize::MAX), Loaded::Unreachable));
        for path in ["proxy.pac", "closes"] {
            for at in 1..=8 {
                assert!(
                    matches!(
                        load(path, at),
                        Loaded::Failed(crate::PacFailureCause::Fetch(_))
                    ),
                    "{path} held at {at}"
                );
            }
        }
    }

    const PAC: &str = "function FindProxyForURL(u, h) { return 'DIRECT'; }";
    fn plain(status: &str, fields: &str, body: &str) -> Vec<u8> {
        let length = body.len();
        format!("HTTP/1.1 {status}\r\n{fields}Content-Length: {length}\r\n\r\n{body}").into()
    }
    /// Gives each path its reply and closes, or keeps quiet at `/silent`.
    fn answering(replies: Vec<(String, Vec<u8>)>) -> crate::testing::Server {
        answering_and(replies, || {})
    }
    /// `silent` runs once `/silent` was asked for.
    fn answering_and(
        replies: Vec<(String, Vec<u8>)>,
        silent: impl Fn() + Send + 'static,
    ) -> crate::testing::Server {
        use std::io::{BufRead, BufReader, Write};
        let mut quiet = Vec::new();
        crate::testing::Server::new(move |peer| {
            let mut peer = BufReader::new(peer);
            let head: Vec<_> = (&mut peer)
                .lines()
                .map_while(std::result::Result::ok)
                .take_while(|line| !line.is_empty())
                .collect();
            let path = head
                .first()
                .and_then(|line| line.split(' ').nth(1))
                .unwrap_or_default();
            if path == "/silent" {
                quiet.push(peer);
                silent();
            } else if let Some((_, reply)) = replies.iter().find(|(p, _)| p == path) {
                drop(peer.get_mut().write_all(reply));
            }
        })
    }
    fn verdict(loaded: &Loaded) -> String {
        match loaded {
            Loaded::Script(_) => "script".into(),
            Loaded::Unreachable => "absent".into(),
            Loaded::Failed(why) => format!("{why:?}"),
            Loaded::Hurried(why) => format!("hurried {why:?}"),
        }
    }
    fn within(time: Duration) -> (Cutoff, Runtime) {
        let runtime = Runtime::default();
        (Cutoff::after(Arc::clone(&runtime.clock), time), runtime)
    }
    const LONG: Duration = Duration::from_secs(20);

    /// What a server says is judged by who named the address. A guess may meet
    /// a server that has nothing to do with it, and only one that says so, or
    /// that gives something else than a script, lets the search go on.
    #[test]
    fn an_answer_is_judged_by_who_named_the_address() {
        const REFUSED: &str = "Fetch(Refused)";
        const FAILED: &str = "Fetch(Failed)";
        const REDIRECT: &str = "Fetch(Redirect)";
        const BROKEN: &str = "Evaluate(DoesNotLoad)";
        const LIMIT: &str = "Evaluate(Limit)";
        const PAC_TYPE: &str = "Content-Type: Application/x-ns-proxy-autoconfig; a=b\r\n";
        const GZIP: &[u8] = &[
            31, 139, 8, 0, 0, 0, 0, 0, 2, 255, 75, 43, 205, 75, 46, 201, 204, 207, 83, 112, 203,
            204, 75, 9, 40, 202, 175, 168, 116, 203, 47, 10, 13, 242, 209, 40, 213, 81, 200, 208,
            84, 168, 86, 40, 74, 45, 41, 45, 202, 83, 80, 119, 241, 12, 114, 117, 14, 81, 183, 86,
            168, 5, 0, 115, 161, 240, 85, 51, 0, 0, 0,
        ];
        let dead = straumr_test_support::ClosedPort::new();
        let ok = |body: &str| plain("200 OK", "", body);
        let to = |place: &str| plain("302 Found", &format!("Location: {place}\r\n"), "");
        let gzipped = [
            b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: ",
            GZIP.len().to_string().as_bytes(),
            b"\r\n\r\n",
            GZIP,
        ]
        .concat();
        let mut cases = vec![
            ("script", ok(PAC), "script", "script"),
            // It never spells the name, and works.
            (
                "computed",
                ok("this['FindProxyFor' + 'URL'] = function () { return 'DIRECT'; }"),
                "script",
                "script",
            ),
            ("gzip", gzipped, "script", "script"),
            (
                "identity",
                plain("200 OK", "Content-Encoding: identity\r\n", PAC),
                "script",
                "script",
            ),
            (
                "unknown-coding",
                plain("200 OK", "Content-Encoding: x\r\n", "x"),
                FAILED,
                FAILED,
            ),
            // Not a script, though the second parses and throws.
            ("page", ok("<html>welcome</html>"), "absent", BROKEN),
            ("word", ok("OK"), "absent", BROKEN),
            ("nothing", ok(""), "absent", BROKEN),
            // A script, and broken.
            ("syntax", ok("function FindProxyForURL( {"), BROKEN, BROKEN),
            ("throws", ok(&format!("{PAC} throw 1;")), BROKEN, BROKEN),
            ("declared", plain("200 OK", PAC_TYPE, "x"), BROKEN, BROKEN),
            (
                "declared-second",
                plain("200 OK", &format!("Content-Type: a/b\r\n{PAC_TYPE}"), "x"),
                BROKEN,
                BROKEN,
            ),
            // Stopped by a limit of this side, so nobody knows what it was.
            (
                "deep",
                ok("function f() { f(); } f();"),
                "Evaluate(ExecutionLimit)",
                "Evaluate(ExecutionLimit)",
            ),
            (
                "glob",
                ok("shExpMatch('a'.repeat(7000000), '*' + 'a'.repeat(900000) + '?b*');"),
                LIMIT,
                LIMIT,
            ),
            (
                "caught",
                ok(
                    "try { shExpMatch('a'.repeat(7000000), '*' + 'a'.repeat(900000) + '?b*'); }
                    catch (e) {} throw 1;",
                ),
                LIMIT,
                LIMIT,
            ),
            ("closes", Vec::new(), "absent", "absent"),
            (
                "half-a-head",
                b"HTTP/1.1 200 OK\r\nContent-Le".to_vec(),
                FAILED,
                FAILED,
            ),
            (
                "half-a-body",
                b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nx".to_vec(),
                FAILED,
                FAILED,
            ),
            (
                "too-long",
                ok(&" ".repeat(limits::SCRIPT_BYTES + 1)),
                "Fetch(TooLong)",
                "Fetch(TooLong)",
            ),
            ("not-http", b"SSH-2.0-x\r\n".to_vec(), FAILED, FAILED),
            ("to-script", to("/script"), "script", "script"),
            ("to-page", to("/page"), "absent", BROKEN),
            ("to-404", to("/404"), "absent", REFUSED),
            ("to-503", to("/503"), REFUSED, REFUSED),
            ("to-closes", to("/closes"), REDIRECT, REDIRECT),
            (
                "to-dead",
                to(&format!("http://{}/", dead.address())),
                REDIRECT,
                REDIRECT,
            ),
            ("to-itself", to("/to-itself"), REDIRECT, REDIRECT),
            ("to-nowhere", to("/%zz"), REDIRECT, REDIRECT),
        ];
        const STATUSES: [&str; 14] = [
            "404", "410", "421", "204", "206", "302", "400", "401", "403", "407", "408", "429",
            "500", "503",
        ];
        for (i, status) in STATUSES.into_iter().enumerate() {
            let guess = if i < 3 { "absent" } else { REFUSED };
            // A script in the body of a refusal is not taken.
            let reply = match status {
                "204" => b"HTTP/1.1 204 X\r\n\r\n".to_vec(),
                _ => plain(&format!("{status} X"), "", PAC),
            };
            cases.push((status, reply, guess, REFUSED));
        }
        let server = answering(
            cases
                .iter()
                .map(|(path, reply, ..)| (format!("/{path}"), reply.clone()))
                .collect(),
        );
        for (path, _, guess, lease) in &cases {
            let url = format!("http://{}/{path}", server.address());
            for (candidate, expected) in [
                (Candidate::Guess(url.clone()), guess),
                (Candidate::Lease(url.clone()), lease),
            ] {
                let (budget, runtime) = within(LONG);
                let loaded = search([Ok(candidate)], &budget, &runtime);
                assert_eq!(verdict(&loaded), *expected, "{path}, {guess} for a guess");
            }
            // A script that somebody named is judged as a leased one.
            let (budget, runtime) = within(LONG);
            let loaded = load_source(&Source::Location(url), &budget, &runtime);
            assert_eq!(verdict(&loaded), *lease, "{path}");
        }
    }

    /// A connection that ends without an answer is no way to a server only if
    /// that is all there was to it.
    #[test]
    fn only_a_bare_failure_without_an_answer_is_unreachable() {
        use std::{
            collections::VecDeque,
            io::{Error as Io, ErrorKind::*, Result},
        };
        use straumr_http::{Error as Http, ErrorKind, socket::DialError};
        struct Peer(VecDeque<Result<usize>>);
        impl AsyncRead for Peer {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _: &mut TaskContext<'_>,
                _: &mut [u8],
            ) -> Poll<Result<usize>> {
                Poll::Ready(self.0.pop_front().unwrap())
            }
        }
        impl AsyncWrite for Peer {
            fn poll_write(
                mut self: Pin<&mut Self>,
                _: &mut TaskContext<'_>,
                _: &[u8],
            ) -> Poll<Result<usize>> {
                Poll::Ready(self.0.pop_front().unwrap())
            }
            fn poll_flush(self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_close(self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        use futures_lite::{AsyncReadExt, AsyncWriteExt};
        let tls = || Io::new(UnexpectedEof, straumr_tls::tls::Error::Truncated);
        const FAILED: &str = "Fetch(Failed)";
        // What the connection does, and what a request makes of its end that
        // was already on its way or still waiting.
        for (events, expected) in [
            (vec![], FAILED),
            (vec![Ok(0)], "absent"),
            (vec![Err(ConnectionReset.into())], "absent"),
            (vec![Err(Interrupted.into()), Ok(0)], "absent"),
            (vec![Ok(1), Ok(0)], FAILED),
            (vec![Ok(1), Err(ConnectionReset.into())], FAILED),
            (vec![Err(tls())], FAILED),
            (vec![Err(tls()), Ok(0)], FAILED),
            (vec![Err(OutOfMemory.into())], FAILED),
        ] {
            let line = Line::default();
            let steps = events.len();
            let io = Box::new(Peer(events.into()));
            let mut heard = Heard {
                io,
                line: line.clone(),
            };
            for _ in 0..steps {
                drop(block_on(heard.read(&mut [0])));
            }
            for kind in [
                ErrorKind::ConnectionClosed,
                ErrorKind::Truncated,
                ErrorKind::Transport,
            ] {
                let failure = judge(&Http::new(kind), line.hung_up());
                assert_eq!(verdict(&failure.into()), expected, "{kind:?}");
            }
            assert_eq!(
                verdict(&judge(&Http::new(ErrorKind::Protocol), true).into()),
                FAILED
            );
        }
        // The reset can also be met by the request.
        let line = Line::default();
        let mut heard = Heard {
            io: Box::new(Peer([Err(BrokenPipe.into()), Ok(1)].into())),
            line: line.clone(),
        };
        assert!(block_on(heard.write(b"x")).is_err());
        assert!(line.hung_up());
        // But an answer that is there counts.
        assert_eq!(block_on(heard.read(&mut [0])).unwrap(), 1);
        assert!(!line.hung_up());

        let dial = |source| {
            let error = Error::Dial {
                target: crate::DialTarget::Origin,
                step: crate::DialStep::Connect,
                source,
            };
            // What an earlier route met does not count.
            let earlier = vec![crate::FailedRoute {
                route: crate::RouteTaken::Direct,
                error: Error::Closed,
            }];
            let error = crate::ConnectError::new(error, None, Arc::new(earlier));
            Http::with_source(ErrorKind::Connect, error)
        };
        for (error, expected) in [
            (
                dial(DialError::Unreachable(ConnectionRefused.into())),
                "absent",
            ),
            (dial(DialError::NoRoute(AddrNotAvailable.into())), "absent"),
            // By the system, in a lookup with more time than that has patience.
            (dial(DialError::Silent(TimedOut.into())), "Fetch(Deadline)"),
            // Also a local port that was taken, which says nothing about the
            // server.
            (dial(DialError::Local(AddrInUse.into())), FAILED),
            (Http::new(ErrorKind::TotalTimeout), "Fetch(Deadline)"),
        ] {
            assert_eq!(verdict(&judge(&error, false).into()), expected, "{error:?}");
        }
    }

    /// A lookup that had spent part of its time elsewhere says little about how
    /// long a server takes, so only those who shared it get its failure.
    #[test]
    fn a_failure_in_a_hurry_is_not_kept() {
        struct Manual(Mutex<Instant>);
        impl straumr_http::Clock for Manual {
            fn now(&self) -> Instant {
                *self.0.lock().unwrap()
            }
            fn sleep_until(&self, _: Instant) -> straumr_http::Sleep {
                Box::pin(std::future::pending())
            }
        }
        let server = answering(vec![("/script".into(), plain("200 OK", "", PAC))]);
        let clock = Arc::new(Manual(Mutex::new(crate::tuning::monotonic_now())));
        let cache = Cache::new(Arc::<Manual>::clone(&clock), crate::PacTuning::default());
        let target = Target::parse("https://example.test/").unwrap();
        let source = Source::Location(format!("http://{}/script", server.address()));
        let late = Cause::Fetch(crate::PacFetchFailure::Deadline);
        for (whole, kept) in [(false, false), (true, true)] {
            let entry = cache.entry(&source).unwrap();
            let mut time = Allowance::new(Arc::<Manual>::clone(&clock), LONG);
            let load = move |_: &Cutoff| Loaded::Failed(late).on(whole);
            block_on(entry.join(&Runner::Caller, &mut time, load));
            drop(entry);
            let mut time = Allowance::new(Arc::<Manual>::clone(&clock), LONG);
            assert!(time.is_whole());
            let ask = cache.evaluate(&source, &target, &Runner::Caller, &mut time);
            assert_eq!(block_on(ask).is_err(), kept);
            cache.entries.lock().unwrap().clear();
        }
        for why in [
            crate::WpadFailure::LeaseDeadline,
            crate::WpadFailure::DomainDeadline,
        ] {
            let late = || Loaded::Failed(Cause::Discovery(why));
            assert!(matches!(late().on(false), Loaded::Hurried(_)));
            assert!(matches!(late().on(true), Loaded::Failed(_)));
        }
        // A local limit says nothing about the source, even on a full budget.
        for why in [
            Cause::Fetch(crate::PacFetchFailure::ReaderCapacity),
            Cause::Discovery(crate::WpadFailure::ReaderCapacity),
            Cause::Discovery(crate::WpadFailure::ReaderStart),
            Cause::Fetch(crate::PacFetchFailure::ReaderStart),
            Cause::Evaluate(ScriptFailure::WorkerCapacity),
            Cause::Evaluate(ScriptFailure::WorkerStart),
            Cause::Evaluate(ScriptFailure::Limit),
        ] {
            assert!(matches!(Loaded::Failed(why).on(true), Loaded::Hurried(_)));
        }
        // What is no matter of time is kept in any case.
        let broken = Loaded::Failed(Cause::Evaluate(ScriptFailure::DoesNotLoad));
        assert!(matches!(broken.on(false), Loaded::Failed(_)));
    }

    #[test]
    fn a_name_that_does_not_exist_is_no_fault_of_the_system() {
        let missing = ("name.invalid", 0).to_socket_addrs().unwrap_err();
        assert!(!lookup_broke(&missing), "{missing:?}");
        let code = if cfg!(windows) { 10024 } else { 24 };
        assert!(lookup_broke(&std::io::Error::from_raw_os_error(code)));
    }

    /// The search ends at the first candidate that is not known to be absent,
    /// and never gets to a script behind it.
    #[test]
    fn the_first_candidate_that_is_not_absent_decides() {
        use crate::WpadFailure::{Domain, Lease};
        let server = answering(vec![
            ("/script".into(), plain("200 OK", "", PAC)),
            ("/404".into(), plain("404 X", "", "")),
            ("/503".into(), plain("503 X", "", "")),
        ]);
        let at = |path: &str| format!("http://{}/{path}", server.address());
        let guess = |path| Ok(Candidate::Guess(at(path)));
        let lease = |url: &str| Ok(Candidate::Lease(url.into()));
        let port = server.address().port();
        for (candidates, expected) in [
            (vec![], "absent"),
            (vec![guess("404"), guess("closes")], "absent"),
            (
                vec![guess("404"), guess("closes"), guess("script")],
                "script",
            ),
            (vec![guess("503"), guess("script")], "Fetch(Refused)"),
            (vec![lease(&at("404")), guess("script")], "Fetch(Refused)"),
            (vec![lease(&at("closes")), guess("script")], "script"),
            (vec![Err(Lease), guess("script")], "Discovery(Lease)"),
            (vec![guess("script"), Err(Domain)], "script"),
            (vec![guess("404"), Err(Domain)], "Discovery(Domain)"),
            (
                vec![lease("file:///etc/hosts"), guess("script")],
                "Fetch(Location)",
            ),
            (
                vec![lease("http:/x/p.pac"), guess("script")],
                "Fetch(Location)",
            ),
            (
                vec![lease(&format!("http:///127.0.0.1:{port}/script"))],
                "Fetch(Location)",
            ),
            (vec![lease(&at("script").replace("http", "HTTP"))], "script"),
        ] {
            let (budget, runtime) = within(LONG);
            assert_eq!(verdict(&search(candidates, &budget, &runtime)), expected);
        }
    }

    /// A host that swallows what it is sent may have the script, so the search
    /// ends in an error there, as for a script that is named.
    #[test]
    fn silence_is_not_absence() {
        let clock = straumr_test_support::HandClock::new();
        let runtime = Runtime {
            clock: clock.handle(),
            tuning: crate::PacTuning::default(),
        };
        let replies = vec![
            ("/script".into(), plain("200 OK", "", PAC)),
            (
                "/to-silent".into(),
                plain("302 Found", "Location: /silent\r\n", ""),
            ),
        ];
        // The time is up once the silent one was asked, and no sooner.
        let server = answering_and(replies, move || clock.advance(LONG));
        let at = |path| format!("http://{}/{path}", server.address());
        let within = || Cutoff::after(Arc::clone(&runtime.clock), LONG);
        let budget = within();
        let candidates = ["silent", "script"].map(|path| Ok(Candidate::Guess(at(path))));
        let loaded = search(candidates, &budget, &runtime);
        assert_eq!(verdict(&loaded), "Fetch(Deadline)");
        // Also at the end of a redirect.
        {
            let candidates = [Ok(Candidate::Guess(at("to-silent")))];
            let loaded = search(candidates, &within(), &runtime);
            assert_eq!(verdict(&loaded), "Fetch(Deadline)");
        }
        // Nor is it a verdict on an address that no time was left for.
        let next = || [Ok(Candidate::Guess(at("script")))];
        assert_eq!(
            verdict(&search(next(), &budget, &runtime)),
            "Fetch(Deadline)"
        );
    }

    /// Every candidate was judged in time, and the time ends after that.
    #[test]
    fn time_that_ends_after_the_last_candidate_changes_nothing() {
        struct Manual(Mutex<Instant>);
        impl straumr_http::Clock for Manual {
            fn now(&self) -> Instant {
                *self.0.lock().unwrap()
            }
            fn sleep_until(&self, _: Instant) -> straumr_http::Sleep {
                Box::pin(std::future::pending())
            }
        }
        let server = answering(vec![("/404".into(), plain("404 X", "", ""))]);
        let clock = Arc::new(Manual(Mutex::new(crate::tuning::monotonic_now())));
        let runtime = Runtime {
            clock: Arc::<Manual>::clone(&clock),
            tuning: crate::PacTuning::default(),
        };
        let budget = Cutoff::after(Arc::clone(&runtime.clock), LONG);
        let mut left = Some(format!("http://{}/404", server.address()));
        let candidates = std::iter::from_fn(|| {
            let next = left.take().map(|url| Ok(Candidate::Guess(url)));
            if next.is_none() {
                *clock.0.lock().unwrap() += LONG;
            }
            next
        });
        assert_eq!(verdict(&search(candidates, &budget, &runtime)), "absent");
        assert!(budget.expired());
    }

    #[test]
    fn runaway_scripts_are_left_behind() {
        let target = Target::parse("http://a.x/").unwrap();
        let text = "function FindProxyForURL(u, h) { while (true) {} }";
        let script = PacScript::new(text, Duration::from_millis(200)).unwrap();
        let start = crate::tuning::monotonic_now();
        assert!(script.find_proxy(&target).is_err());
        // The second call does not start another thread.
        assert!(script.find_proxy(&target).is_err());
        assert!(start.elapsed() < Duration::from_secs(3));
        let deep = "function f() { return f(); } return f();";
        assert!(run(deep, "http://a.x/").is_err());
    }
    /// The calls before it can each take as long as it has.
    #[test]
    fn a_call_waits_for_its_turn_no_longer_than_its_time() {
        let target = Target::parse("http://a.x/").unwrap();
        let text = "function FindProxyForURL(u, h) { return 'DIRECT'; }";
        let mut script = PacScript::new(text, LONG).unwrap();
        let held = block_on(Runner::Caller.claim_turn(&script.turn));
        script.timeout = Duration::from_millis(20);
        assert!(matches!(
            script.find_proxy(&target),
            Err(Error::Script(ScriptFailure::BudgetSpent))
        ));
        drop(held);
        script.timeout = LONG;
        assert_eq!(script.find_proxy(&target).unwrap(), "DIRECT");
    }
    #[test]
    fn script_limits_can_be_off_or_huge() {
        let target = Target::parse("http://a.x/").unwrap();
        for long in [Duration::MAX, Duration::MAX - Duration::from_nanos(1)] {
            let text = "function FindProxyForURL(u, h) { return 'DIRECT'; }";
            let script = PacScript::new(text, long).unwrap();
            assert_eq!(script.find_proxy(&target).unwrap(), "DIRECT");

            let tuning = crate::PacTuning {
                quarantine: long,
                ..Default::default()
            };
            let clock = Arc::new(straumr_http::SystemClock);
            let timeout = Duration::from_secs(1);
            let script = PacScript::with_runtime(text, timeout, clock, tuning).unwrap();
            // A worker that hangs. A script that loops can reach its iteration
            // limit first, and that is an answer.
            let (hung, _questions) = mpsc::channel();
            *script.worker.lock().unwrap() = Worker::Running(hung);
            for expected in ["NoAnswer", "Quarantined"] {
                let Err(Error::Script(why)) = script.find_proxy(&target) else {
                    panic!("a slow script answered");
                };
                assert_eq!(format!("{why:?}"), expected);
            }
        }
    }
    #[test]
    fn discovery_full_dns_cache_still_resolves_new_names() {
        let now = crate::tuning::monotonic_now();
        arm(Cutoff::after(Arc::new(straumr_http::SystemClock), LONG));
        NAMES.with_borrow_mut(|names| {
            for i in 0..limits::CACHED_NAMES {
                names.insert(format!("cached-{i}.test"), (now, Vec::new()));
            }
        });
        let resolved = resolve("localhost").unwrap();
        assert!(resolved.iter().any(IpAddr::is_loopback));
        NAMES.with_borrow(|names| {
            assert_eq!(names.len(), limits::CACHED_NAMES);
            assert_eq!(names["localhost"].1, resolved);
        });
    }

    #[test]
    fn host_function_budget() {
        arm(Cutoff::after(
            Arc::new(straumr_http::SystemClock),
            Duration::from_secs(5),
        ));
        // Address literals and cached names cost no lookup.
        BUDGET.with_borrow_mut(|b| b.as_mut().unwrap().lookups = 0);
        assert_eq!(
            resolve("192.0.2.1").unwrap(),
            [IpAddr::from([192, 0, 2, 1])]
        );
        NAMES.with_borrow_mut(|n| {
            n.insert(
                "cached.x".into(),
                (crate::tuning::monotonic_now(), Vec::new()),
            )
        });
        assert!(resolve("cached.x").unwrap().is_empty());
        // A spent budget throws before asking the resolver.
        assert!(resolve("never.asked.invalid").is_err());
        arm(Cutoff::after(
            Arc::new(straumr_http::SystemClock),
            Duration::from_secs(5),
        ));
        let ok = spend(|b| glob_within("*", &"a".repeat(1000), &mut b.meter())).unwrap();
        assert!(ok);
        // The pattern's one byte: a lone star scans nothing.
        assert_eq!(
            BUDGET.with_borrow(|b| b.as_ref().unwrap().steps),
            limits::GLOB_STEPS - 1
        );
        // Past the deadline nothing is spent.
        arm(Cutoff::after(
            Arc::new(straumr_http::SystemClock),
            Duration::ZERO,
        ));
        assert!(spend(|_| Some(())).is_err());
    }
    /// Also those that ask nobody, such as for a cached name, and before an
    /// argument is made into text, which can run more of the script.
    #[test]
    fn no_host_function_begins_past_the_deadline() {
        let clock: Arc<dyn straumr_http::Clock> = Arc::new(straumr_http::SystemClock);
        let time = |time| Cutoff::after(Arc::clone(&clock), time);
        let long = Duration::from_secs(60);
        RUNTIME.set(Runtime {
            clock: Arc::clone(&clock),
            tuning: crate::PacTuning::default(),
        });
        NAMES.with_borrow_mut(|names| {
            let list = vec![IpAddr::from([192, 0, 2, 1])];
            names.insert("cached.x".into(), (clock.now(), list))
        });
        arm(time(long));
        let mut context = load(
            "var seen = 0; var arg = { toString: function () { seen++; return 'cached.x'; } };
             function FindProxyForURL(u, h) { return ''; }",
        )
        .unwrap();
        for (name, _, _) in FUNCTIONS {
            let call = format!("seen = 0; {name}(arg, '192.0.2.0', '255.255.255.0'); seen");
            arm(time(long));
            assert!(context.eval(Code::from_bytes(&call)).is_ok(), "{name}");
            arm(time(Duration::ZERO));
            assert!(context.eval(Code::from_bytes(&call)).is_err(), "{name}");
            let seen = context.eval(Code::from_bytes("seen")).unwrap();
            assert_eq!(seen.as_number(), Some(0.0), "{name}");
        }
        // Nor for the top level of a script.
        let text = "getClientVersion(); function FindProxyForURL(u, h) { return ''; }";
        assert!(load(text).is_err());
    }
    #[test]
    fn a_pathological_glob_throws_promptly() {
        // A literal segment is a linear search: the exact answer, at once.
        let body = "var t = 'a'.repeat(7000000), p = '*' + 'a'.repeat(900000) + 'b*';
            return shExpMatch(t, p) ? 'PROXY a:1' : 'DIRECT';";
        let start = crate::tuning::monotonic_now();
        assert_eq!(run(body, "http://a.x/").unwrap(), "DIRECT");
        // One with `?` is hours of work unbounded. Running out is an error,
        // never false, so padding a URL cannot turn a rule off.
        let body = "var t = 'a'.repeat(7000000), p = '*' + 'a'.repeat(900000) + '?b*';
            return shExpMatch(t, p) ? 'PROXY a:1' : 'DIRECT';";
        assert!(run(body, "http://a.x/").is_err());
        assert!(start.elapsed() < Duration::from_secs(4));
    }
    #[test]
    fn a_loop_at_load_hits_a_cacheable_execution_limit() {
        arm(Cutoff::after(Arc::new(straumr_http::SystemClock), LONG));
        let Err(why) = load("while (true) {}") else {
            panic!("loop loaded");
        };
        assert_eq!(why, ScriptFailure::ExecutionLimit);
        assert!(Cause::Evaluate(why).is_about_source(false));
    }

    #[test]
    fn limits_are_per_call() {
        let text = "function FindProxyForURL(u, h) {
            for (var i = 0; i < 1000; i++) {} return 'DIRECT'; }";
        let script = PacScript::new(text, Duration::from_secs(5)).unwrap();
        let target = Target::parse("http://a.x/").unwrap();
        for _ in 0..200 {
            assert_eq!(script.find_proxy(&target).unwrap(), "DIRECT");
        }
    }
}
