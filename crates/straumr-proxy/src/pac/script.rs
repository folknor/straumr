//! PAC scripts on the Boa engine. Each script has its own thread, so one that
//! does not finish is left behind and its caller goes on.
#[cfg(any(test, not(any(windows, target_os = "macos"))))]
use super::wpad;
use super::{Pac, Source, parse_pac_result};
use crate::{
    Error, Result, Target,
    bypass::{Meter, contains, glob_within},
    work::{Allowance, Flight, Runner, Turn},
};
use boa_engine::{
    Context, JsArgs, JsError, JsResult, JsString, JsValue, NativeFunction, Source as Code,
    js_string, object::builtins::JsFunction,
};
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

use crate::tuning::{answer, pac as limits};
use straumr_http::Cutoff;

/// The date and time functions, which follow Chromium.
const PRELUDE: &str = include_str!("prelude.js");
// A timed-out lookup retains its permit until the system resolver returns.
static DNS_LOOKUPS: async_lock::Semaphore = async_lock::Semaphore::new(limits::DNS_WORKERS);
static SCRIPT_WORKERS: async_lock::Semaphore = async_lock::Semaphore::new(limits::SCRIPT_WORKERS);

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
    /// Held by a call of the resolver, so that the next one waits for the
    /// script without a thread, and leaves the queue when given up.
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
    pub fn find_proxy(&self, target: &Target) -> Result<String> {
        self.find_with_budget(
            target,
            Cutoff::after(Arc::clone(&self.runtime.clock), self.timeout),
        )
    }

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
        let mut worker = crate::util::lock(&self.worker);
        if budget.expired() {
            return Err(Error::Script(crate::ScriptFailure::BudgetSpent));
        }
        if let Worker::Stuck(until) = &*worker {
            if !until.expired() {
                return Err(Error::Script(crate::ScriptFailure::Quarantined));
            }
            *worker = Worker::Running(start(
                std::sync::Arc::<_>::clone(&self.text),
                &budget,
                self.runtime.clone(),
            )?);
        }
        let Worker::Running(tx) = &*worker else {
            return Err(Error::Script(crate::ScriptFailure::Stopped));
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
        .map_err(Error::Io)?;
    answer(budget, &ready).map_err(|_| Error::Script(crate::ScriptFailure::LoadTimeout))??;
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
        Err(_) => {
            drop(ready.try_send(Err(Error::Script(crate::ScriptFailure::DoesNotLoad))));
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
        .get(js_string!("FindProxyForURL"), context)?
        .as_object()
        .and_then(JsFunction::from_object)
        .ok_or_else(|| JsError::from_opaque(JsValue::undefined()))
}
fn load(text: &str) -> JsResult<Context> {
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
    context.eval(Code::from_bytes(text))?;
    entry(&mut context)?;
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
    // client can pick its own URL into a rule. See research/ledger.md.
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
    }));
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
        if budget.deadline.expired() {
            return Err(exhausted());
        }
        work(budget).ok_or_else(exhausted)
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
        if names.len() >= limits::CACHED_NAMES {
            return Ok(Vec::new());
        }
        let slot = DNS_LOOKUPS
            .try_acquire()
            .ok_or_else(|| JsError::from_opaque(JsValue::undefined()))?;
        let (tx, rx) = async_channel::bounded(1);
        let name = host.to_string();
        let spawned = thread::Builder::new().spawn(move || {
            let _slot = slot;
            let list = (name.as_str(), 0)
                .to_socket_addrs()
                .map_or_else(|_| Vec::new(), |l| l.map(|a| a.ip()).collect());
            drop(tx.try_send(list));
        });
        let list = spawned
            .ok()
            .and_then(|_| answer(&wait, &rx).ok())
            .unwrap_or_default();
        // An exhausted evaluation deadline must never produce a false DNS predicate.
        spend(|_| Some(()))?;
        let at = RUNTIME.with_borrow(|runtime| runtime.clock.now());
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
    let socket = UdpSocket::bind(bind).ok()?;
    socket.connect(peer).ok()?;
    Some(socket.local_addr().ok()?.ip())
}

enum Loaded {
    Script(Arc<PacScript>),
    #[cfg(any(test, not(any(windows, target_os = "macos"))))]
    Unreachable,
    Failed(crate::PacFailureCause),
}
type CachedScript = Arc<Flight<Loaded>>;
pub(super) struct Cache {
    entries: Mutex<HashMap<Source, CachedScript>>,
    runtime: Runtime,
}
impl Cache {
    pub fn new(clock: Arc<dyn straumr_http::Clock>, tuning: crate::PacTuning) -> Self {
        Self {
            entries: Mutex::default(),
            runtime: Runtime { clock, tuning },
        }
    }

    fn entry(&self, source: &Source) -> Result<CachedScript> {
        let mut cache = crate::util::lock(&self.entries);
        let now = self.runtime.clock.now();
        cache.retain(|_, entry| {
            // Asked first: a load can end, and let go, in between.
            let held = Arc::get_mut(entry).is_none();
            match entry.done() {
                Some((at, loaded)) => {
                    now.saturating_duration_since(at)
                        < match loaded {
                            Loaded::Script(_) => self.runtime.tuning.script_ttl,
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
        let load = move |budget: &Cutoff| load_source(&named, budget, &runtime);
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
            Loaded::Failed(why) => Err(source.failure(*why)),
        }
    }
}
fn load_source(source: &Source, budget: &Cutoff, runtime: &Runtime) -> Loaded {
    let loaded = |text: &str| match PacScript::load(text, budget.left(), budget, runtime.clone()) {
        Ok(script) => Loaded::Script(Arc::new(script)),
        Err(Error::Script(why)) => Loaded::Failed(crate::PacFailureCause::Evaluate(why)),
        Err(_) => Loaded::Failed(crate::PacFailureCause::Evaluate(
            crate::ScriptFailure::DoesNotLoad,
        )),
    };
    match source {
        Source::Text(text) => loaded(text),
        #[cfg(any(test, not(any(windows, target_os = "macos"))))]
        Source::Location(url) => match fetch(url, budget) {
            Ok(bytes) => loaded(&decode(bytes)),
            Err(FetchFailure::Unreachable) => Loaded::Unreachable,
            Err(FetchFailure::Failed(why)) => Loaded::Failed(crate::PacFailureCause::Fetch(why)),
        },
        // Nobody named this script, so whatever answers without one on a
        // guessed address is no failure.
        #[cfg(any(test, not(any(windows, target_os = "macos"))))]
        Source::Detect => wpad::discover(budget)
            .iter()
            .find_map(|url| {
                if let Ok(bytes) = fetch(url, budget)
                    && let script @ Loaded::Script(_) = loaded(&decode(bytes))
                {
                    return Some(script);
                }
                straumr_diagnostics::report!(straumr_diagnostics::Event::ProxyWpadCandidateFailed);
                None
            })
            .unwrap_or(Loaded::Unreachable),
        #[cfg(all(not(test), any(windows, target_os = "macos")))]
        Source::Location(_) | Source::Detect => unreachable!("native PAC handles remote sources"),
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
enum FetchFailure {
    Unreachable,
    Failed(crate::PacFetchFailure),
}

/// Fetch directly, without proxy credentials.
#[cfg(any(test, not(any(windows, target_os = "macos"))))]
fn fetch(location: &str, budget: &Cutoff) -> std::result::Result<Vec<u8>, FetchFailure> {
    use crate::http::HttpConnector;
    use FetchFailure::{Failed, Unreachable};
    use std::error::Error as _;
    use straumr_http::ErrorKind;
    use straumr_http::{BlockingClient, Config, Redirect, Request};
    if budget.expired() {
        return Err(Failed(crate::PacFetchFailure::Deadline));
    }
    let url = url::Url::parse(location).map_err(|_| Failed(crate::PacFetchFailure::Location))?;
    if url.scheme() == "file" {
        use std::io::Read;
        let path = url
            .to_file_path()
            .map_err(|()| Failed(crate::PacFetchFailure::Location))?;
        // A file PAC uses blocking filesystem IO, which has no cancellation hook.
        let file = std::fs::File::open(path)
            .map_err(|_| Failed(crate::PacFetchFailure::FileUnreadable))?;
        let mut bytes = Vec::new();
        file.take(limits::SCRIPT_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| Failed(crate::PacFetchFailure::FileUnreadable))?;
        if bytes.len() > limits::SCRIPT_BYTES {
            return Err(Failed(crate::PacFetchFailure::TooLong));
        }
        return Ok(bytes);
    }
    let connector =
        crate::ProxyConnector::new(crate::Resolver::direct()).with_timeout(Duration::MAX);
    // Give send_within the original cutoff and the client the same clock Arc.
    // Restarting the time left would add any delay before the request starts.
    let client = BlockingClient::new(Config {
        connector: Arc::new(HttpConnector::new(connector)),
        clock: Some(Arc::clone(budget.clock())),
        // The budget is the only limit, also when it is long or off.
        connect_timeout: Duration::MAX,
        head_timeout: Duration::MAX,
        idle_timeout: Duration::MAX,
        total_timeout: Duration::MAX,
        redirects: Redirect::Follow(std::num::NonZeroUsize::new(limits::REDIRECTS).unwrap()),
        decode: false,
        body_limit: limits::SCRIPT_BYTES as u64,
        idle_pool: None,
        ..Config::default()
    });
    let request = Request::get(location).map_err(|_| Failed(crate::PacFetchFailure::Location))?;
    let response = match client.send_within(request, budget) {
        Ok(response) => response,
        Err(error) => {
            // Classify the HTTP error without checking the time again. A late
            // wakeup could turn an unreachable server into a timeout and
            // prevent fallback for everyone who shares the cached result.
            let source = error.source();
            return Err(match error.kind() {
                ErrorKind::RedirectAfterDispatch => Failed(crate::PacFetchFailure::Redirect),
                ErrorKind::Truncated => Unreachable,
                ErrorKind::Transport
                    if source
                        .and_then(|source| source.downcast_ref::<std::io::Error>())
                        .is_some_and(|error| {
                            use std::io::ErrorKind::*;
                            matches!(
                                error.kind(),
                                ConnectionReset
                                    | ConnectionAborted
                                    | BrokenPipe
                                    | UnexpectedEof
                                    | NotConnected
                                    | WriteZero
                            )
                        }) =>
                {
                    Unreachable
                }
                _ if source
                    .and_then(|source| source.downcast_ref::<Error>())
                    .is_some_and(Error::unreachable) =>
                {
                    Unreachable
                }
                _ => Failed(crate::PacFetchFailure::Failed),
            });
        }
    };
    if response.status != straumr_http::StatusCode::OK {
        return Err(Failed(crate::PacFetchFailure::Refused));
    }
    response
        .bytes()
        .map_err(|_| Failed(crate::PacFetchFailure::Failed))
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
    fn script_cache_distinguishes_sources_and_bounds_entries() {
        let cache = Cache::new(
            Arc::new(straumr_http::SystemClock),
            crate::PacTuning::default(),
        );
        let target = Target::parse("https://example.test/").unwrap();
        let timeout = Duration::from_secs(1);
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
        let timeout = Duration::from_millis(850);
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
