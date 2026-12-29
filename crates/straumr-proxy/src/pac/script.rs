//! PAC scripts on the Boa engine. Each script has its own thread, so one that
//! does not finish is left behind and its caller goes on.
// CFNetwork runs even inline scripts on macOS.
#[cfg(any(test, not(target_os = "macos")))]
pub(super) mod cache;
mod names;
mod place;

#[cfg(any(test, not(target_os = "macos")))]
use crate::work::{Allowance, Runner};
use crate::{
    Error, Result, Target,
    bypass::Prefix,
    glob::{Meter, glob_within},
    work::{Turn, told_after},
};
use boa_engine::{
    Context, JsArgs, JsError, JsObject, JsResult, JsString, JsValue, NativeFunction,
    Source as Code, error::EngineError, object::builtins::JsFunction,
};
use std::{
    cell::{Cell, RefCell},
    collections::HashMap,
    marker::PhantomData,
    net::{IpAddr, Ipv4Addr, UdpSocket},
    sync::{
        Arc,
        mpsc::{self, Receiver, Sender},
    },
    time::Duration,
};

use crate::ScriptFailure;
use crate::answer::{NoAnswer, answer};
use crate::tuning::pac as limits;
use names::{NAMES, Names, Told, resolve, system::Found};
use straumr_diagnostics::{Event, ProxyPacShortage as Shortage, gather, report};
use straumr_time::Cutoff;

/// The date and time functions, which follow Chromium.
const PRELUDE: &str = include_str!("prelude.js");
/// The function that every script defines.
const ENTRY_POINT: &str = "FindProxyForURL";

/// How many threads there can be at once.
struct Capacity {
    /// Each script keeps its place until its thread ends, which is after it was dropped.
    scripts: async_lock::Semaphore,
    /// A timed-out lookup retains its permit until the system resolver returns.
    lookups: async_lock::Semaphore,
}
impl Capacity {
    const fn new(scripts: usize, lookups: usize) -> Self {
        Self {
            scripts: async_lock::Semaphore::new(scripts),
            lookups: async_lock::Semaphore::new(lookups),
        }
    }
    fn of_process() -> &'static Self {
        static ALL: Capacity = Capacity::new(limits::SCRIPT_WORKERS, limits::DNS_WORKERS);
        &ALL
    }
    /// Of its own for each runtime that a unit test makes, or the threads that one test
    /// leaves behind could take the places of another one.
    fn of_runtime() -> &'static Self {
        if cfg!(test) {
            let own = Self::new(limits::SCRIPT_WORKERS, limits::DNS_WORKERS);
            Box::leak(Box::new(own))
        } else {
            Self::of_process()
        }
    }
}

#[derive(Clone)]
struct Runtime {
    dates: Option<Arc<DateSources>>,
    clock: Arc<dyn straumr_time::Clock>,
    tuning: crate::PacScriptTuning,
    /// The system's, but in tests. It has no time limit.
    resolver: Arc<Resolve>,
    /// Also of the thread that a script gets after another one.
    capacity: &'static Capacity,
}
type Resolve = dyn Fn(&str) -> Found + Send + Sync;

impl Default for Runtime {
    fn default() -> Self {
        Self {
            dates: None,
            clock: Arc::new(straumr_time::SystemClock),
            tuning: crate::PacScriptTuning::default(),
            resolver: Arc::new(names::system::lookup),
            capacity: Capacity::of_runtime(),
        }
    }
}

pub use names::system::Unresolved as PacNameFailure;

type Probe = dyn Fn(std::net::SocketAddr) -> std::io::Result<Option<IpAddr>> + Send + Sync;
type HostName = dyn Fn(&Cutoff) -> std::io::Result<Option<String>> + Send + Sync;

/// External inputs of portable scripts. Defaults consult the host. Fetch
/// lookups are separate from the DNS answers visible to JavaScript.
#[derive(Clone, Default)]
pub struct PacInputs {
    dates: Option<Arc<DateSources>>,
    dns: Option<Arc<Resolve>>,
    probe: Option<Arc<Probe>>,
    host: Option<Arc<HostName>>,
    fetch: Option<Arc<dyn straumr_http::Resolver>>,
}
impl std::fmt::Debug for PacInputs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PacInputs")
            .field("dates", &self.dates.is_some())
            .field("dns", &self.dns.is_some())
            .field("probe", &self.probe.is_some())
            .field("host", &self.host.is_some())
            .field("fetch", &self.fetch.is_some())
            .finish()
    }
}
impl PacInputs {
    /// Unix milliseconds and offset east of UTC in seconds at Unix seconds.
    pub fn dates(
        mut self,
        millis: impl Fn() -> i64 + Send + Sync + 'static,
        offset: impl Fn(i64) -> i32 + Send + Sync + 'static,
    ) -> Self {
        self.dates = Some(Arc::new(DateSources {
            millis: Box::new(millis),
            offset: Box::new(offset),
        }));
        self
    }
    pub fn dns(
        mut self,
        lookup: impl Fn(&str) -> std::result::Result<Vec<IpAddr>, PacNameFailure>
        + Send
        + Sync
        + 'static,
    ) -> Self {
        self.dns = Some(Arc::new(lookup));
        self
    }
    /// Choose the source for the supplied probe destination, without sending traffic.
    pub fn probe(
        mut self,
        probe: impl Fn(std::net::SocketAddr) -> std::io::Result<Option<IpAddr>> + Send + Sync + 'static,
    ) -> Self {
        self.probe = Some(Arc::new(probe));
        self
    }
    /// Qualified local name for domain discovery after the lease search.
    pub fn hostname(
        mut self,
        host: impl Fn(&Cutoff) -> std::io::Result<Option<String>> + Send + Sync + 'static,
    ) -> Self {
        self.host = Some(Arc::new(host));
        self
    }
    pub fn fetch_resolver(mut self, resolver: Arc<dyn straumr_http::Resolver>) -> Self {
        self.fetch = Some(resolver);
        self
    }
}

impl Runtime {
    fn configured(clock: Arc<dyn straumr_time::Clock>, tuning: crate::PacScriptTuning) -> Self {
        Self {
            clock,
            dates: tuning.inputs.dates.clone(),
            resolver: tuning
                .inputs
                .dns
                .clone()
                .unwrap_or_else(|| Arc::new(names::system::lookup)),
            tuning,
            capacity: Capacity::of_runtime(),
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
    reply: async_channel::Sender<Reply<String>>,
    budget: Cutoff,
}

/// What the script's thread has to say, once.
struct Reply<T> {
    answer: Result<T>,
    /// What happened on that thread, for whoever gets the reply to report. Until then that
    /// one is waited for by others, and a logger that asks the script would be too.
    events: straumr_diagnostics::PendingEvents,
}
/// If nobody takes it any more the thread reports by itself: nobody waits for it either.
fn deliver<T>(
    to: &async_channel::Sender<Reply<T>>,
    answer: Result<T>,
    events: straumr_diagnostics::PendingEvents,
) {
    if let Err(unsent) = to.try_send(Reply { answer, events }) {
        unsent.into_inner().events.deliver();
    }
}
/// A reply that comes when the time is up is no answer, but its events are reported.
fn receive<T>(
    budget: &Cutoff,
    from: &async_channel::Receiver<Reply<T>>,
) -> std::result::Result<Result<T>, NoAnswer> {
    match answer(budget, from) {
        Ok(reply) => {
            reply.events.deliver();
            Ok(reply.answer)
        }
        Err(why) => {
            // From here on the thread keeps what it has.
            from.close();
            if let Ok(late) = from.try_recv() {
                late.events.deliver();
            }
            Err(why)
        }
    }
}
enum State {
    Running(Sender<Question>),
    /// Refused until then, so that a looping script costs one thread.
    Stuck(Cutoff),
    /// The thread is gone, so it costs nothing, and what ended it was one question. The next
    /// one gets another thread. It is also this while a question is under way: who asks can
    /// panic then, and the thread must not be given another one that it cannot get to.
    Lost,
}

/// The thread of a script, and all it takes to start another one. A script keeps it
/// in its [`Turn`], so whoever asks it has been admitted, and waits for nobody else
/// from then on.
struct Worker {
    text: Arc<str>,
    runtime: Runtime,
    state: State,
}

impl Worker {
    // Callers bound the input in bytes before any character decoding.
    fn load(text: &str, budget: &Cutoff, runtime: Runtime) -> Result<Self> {
        let text: Arc<str> = text.into();
        let started = start(Arc::clone(&text), budget, runtime.clone())?;
        Ok(Self {
            text,
            runtime,
            state: State::Running(started),
        })
    }

    /// Until the answer is there or the time is up, so that a timeout sets aside
    /// the very context that did not answer. Whoever calls this holds the turn, and gathers
    /// what is reported until that is over.
    fn ask(&mut self, target: &Target, budget: &Cutoff) -> Result<String> {
        if budget.expired() {
            return Err(Error::Script(ScriptFailure::BudgetSpent));
        }
        let tx = match &self.state {
            State::Running(tx) => tx.clone(),
            State::Stuck(until) if !until.expired() => {
                return Err(Error::Script(ScriptFailure::Quarantined));
            }
            State::Stuck(_) | State::Lost => {
                let tx = start(Arc::clone(&self.text), budget, self.runtime.clone())?;
                self.state = State::Running(tx.clone());
                tx
            }
        };
        // Starting it can have taken all of that. A thread that has not been asked is not
        // set aside for keeping silent.
        if budget.expired() {
            return Err(Error::Script(ScriptFailure::BudgetSpent));
        }
        let (reply, rx) = async_channel::bounded(1);
        let question = Question {
            url: target.pac_url(),
            host: target.host(),
            reply,
            budget: budget.clone(),
        };
        self.state = State::Lost;
        // A panic there, in the engine or in a clock of the application. That is no answer
        // of the script and no silence either, and says nothing about the next question.
        let gone = || Err(Error::Script(ScriptFailure::Engine));
        if tx.send(question).is_err() {
            return gone();
        }
        match receive(budget, &rx) {
            Ok(answer) => {
                self.state = State::Running(tx);
                answer
            }
            Err(NoAnswer::Gone) => gone(),
            Err(NoAnswer::Expired) => {
                let wait = self.runtime.tuning.quarantine;
                self.state = State::Stuck(Cutoff::after(Arc::clone(&self.runtime.clock), wait));
                report!(Event::ProxyPacWorkerQuarantined { wait });
                Err(Error::Script(ScriptFailure::NoAnswer))
            }
        }
    }
}

/// A loaded script. Calls run one at a time.
///
/// Loops, recursion and the time of each call are bounded. Memory is not:
/// Boa offers no limit, so a hostile script can exhaust it.
pub struct PacScript {
    callers: crate::work::Callers,
    timeout: Duration,
    clock: Arc<dyn straumr_time::Clock>,
    shared: Shared,
}
struct Shared {
    /// Held by a call, so that the next one waits for the script no longer than
    /// it has time, and one of the resolver without a thread.
    worker: Turn<Worker>,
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

    /// Like [`Self::new`], with a clock and with what holds for the script's name
    /// lookups and its quarantine. The clock has to wake a thread that is blocked by
    /// the call. How long a script is kept is up to whoever has this.
    pub fn with_runtime(
        text: &str,
        timeout: Duration,
        clock: Arc<dyn straumr_time::Clock>,
        tuning: crate::PacScriptTuning,
    ) -> Result<Self> {
        Self::load_inline(text, timeout, Runtime::configured(clock, tuning))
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
        clock: Arc<dyn straumr_time::Clock>,
        tuning: crate::PacScriptTuning,
        unix_millis: impl Fn() -> i64 + Send + Sync + 'static,
        offset_seconds: impl Fn(i64) -> i32 + Send + Sync + 'static,
    ) -> Result<Self> {
        let mut tuning = tuning;
        tuning.inputs = tuning.inputs.dates(unix_millis, offset_seconds);
        Self::with_runtime(text, timeout, clock, tuning)
    }

    fn load_inline(text: &str, timeout: Duration, runtime: Runtime) -> Result<Self> {
        if !crate::pac::inline_fits(text) {
            return Err(Error::Script(crate::ScriptFailure::TooLong));
        }
        let budget = Cutoff::after(Arc::clone(&runtime.clock), timeout);
        Ok(Self {
            clock: Arc::clone(&runtime.clock),
            callers: Default::default(),
            timeout,
            shared: Shared::load(text, &budget, runtime)?,
        })
    }
    /// What the script answers, such as `PROXY a:1; DIRECT`. It sees no
    /// query or login, and only the origin of a secure URL.
    ///
    /// Waiting for the calls before this one takes of its time too.
    pub fn find_proxy(&self, target: &Target) -> Result<String> {
        told_after(|| {
            let _caller = self.callers.enter()?;
            let budget = Cutoff::after(Arc::clone(&self.clock), self.timeout);
            // Those calls have as much time each, and more can get in between.
            let turn = async { Ok(self.shared.worker.enter().await) };
            let late = Error::Script(crate::ScriptFailure::BudgetSpent);
            let mut worker = futures_lite::future::block_on(budget.race(turn, late))?;
            worker.ask(target, &budget)
        })
    }
}
impl Shared {
    fn load(text: &str, budget: &Cutoff, runtime: Runtime) -> Result<Self> {
        Ok(Self {
            worker: Turn::new(Worker::load(text, budget, runtime)?),
        })
    }
    #[cfg(any(test, not(target_os = "macos")))]
    async fn find_on(
        &self,
        target: &Target,
        runner: &Runner,
        time: &mut Allowance,
    ) -> Result<String> {
        let claim = time
            .admit(runner, runner.claim_turn(&self.worker))
            .await
            .map_err(|_| Error::LookupCapacity)?;
        let target = target.clone();
        claim
            .run(time, move |worker, budget| worker.ask(&target, budget))
            .await
            .unwrap_or_else(|error| Err(Error::Script(ScriptFailure::WorkerStart(error))))
    }
}

fn start(text: Arc<str>, budget: &Cutoff, runtime: Runtime) -> Result<Sender<Question>> {
    let failed = |why| Err(Error::Script(why));
    if budget.expired() {
        return failed(ScriptFailure::LoadTimeout);
    }
    let Some(slot) = runtime.capacity.scripts.try_acquire() else {
        return failed(ScriptFailure::WorkerCapacity);
    };
    let (tx, rx) = mpsc::channel();
    let (ready_tx, ready) = async_channel::bounded(1);
    let worker_budget = budget.clone();
    let started = straumr_diagnostics::NamedThread::new(straumr_diagnostics::ThreadRole::Pac)
        .with_stack_size(limits::SCRIPT_STACK)
        .spawn(move || {
            let _slot = slot;
            RUNTIME.set(runtime);
            work(&text, worker_budget, &ready_tx, &rx);
        });
    if let Err(error) = started {
        return failed(ScriptFailure::WorkerStart(error));
    }
    let loaded = receive(budget, &ready).unwrap_or_else(|why| {
        Err(Error::Script(match why {
            NoAnswer::Expired => ScriptFailure::LoadTimeout,
            NoAnswer::Gone => ScriptFailure::Engine,
        }))
    });
    loaded.map(|()| tx)
}

fn work(
    text: &str,
    budget: Cutoff,
    ready: &async_channel::Sender<Reply<()>>,
    questions: &Receiver<Question>,
) {
    let (loaded, events) = gather(|| evaluate(budget, true, || load(text)));
    let mut program = match loaded {
        Ok(program) => {
            deliver(ready, Ok(()), events);
            Some(program)
        }
        Err(why) => return deliver(ready, Err(Error::Script(why)), events),
    };
    while let Ok(q) = questions.recv() {
        let Question {
            url,
            host,
            reply,
            budget,
        } = q;
        // All that is done for the question: whoever asked holds the turn of the script.
        let (answer, events) = gather(|| {
            // What a script keeps from its load can rest on a name that nobody knew then. By
            // now it is known, and the script goes on as if it were not. A script that does
            // not load with the answer has no routes, and those without it are not given.
            if names::contradict_the_load() {
                program = None;
            }
            let ready = match program.take() {
                Some(program) => program,
                None => evaluate(budget.clone(), true, || load(text))?,
            };
            let program = program.insert(ready);
            if budget.expired() {
                return Err(ScriptFailure::BudgetSpent);
            }
            evaluate(budget, false, || program.ask(&url, &host))
        });
        deliver(&reply, answer.map_err(Error::Script), events);
    }
}

/// Runs one load or one call with a budget of its own, and reports what it went without.
fn evaluate<T>(deadline: Cutoff, loading: bool, run: impl FnOnce() -> T) -> T {
    arm(deadline, loading);
    let result = run();
    for cause in BUDGET.take().map_or_else(Vec::new, |budget| budget.short) {
        report!(Event::ProxyPacShortage { loading, cause });
    }
    result
}

fn entry(context: &mut Context) -> JsResult<JsFunction> {
    context
        .global_object()
        .get(JsString::from(ENTRY_POINT), context)?
        .as_object()
        .and_then(JsFunction::from_object)
        .ok_or_else(|| JsError::from_opaque(JsValue::undefined()))
}

/// A loaded script.
struct Program {
    context: Context,
    places: place::Places,
}

/// Keep engine execution limits distinct from shortages reported by host functions.
fn load(text: &str) -> std::result::Result<Program, ScriptFailure> {
    NAMES.with_borrow_mut(Names::forget_doubts);
    let mut context = engine().map_err(|_| ScriptFailure::Engine)?;
    let places = place::Places::of(&context);
    let parsed = boa_engine::Script::parse(place::source(text), None, &mut context);
    let is_script = parsed.is_ok();
    let loaded = parsed
        .and_then(|script| script.evaluate(&mut context))
        .and_then(|_| entry(&mut context));
    let Err(error) = loaded else {
        return Ok(Program { context, places });
    };
    // First: what a host function throws can be caught, and lead to another
    // failure further on.
    let short = BUDGET.with_borrow(|budget| {
        let budget = budget.as_ref()?;
        if budget.late.get() {
            Some(ScriptFailure::LoadTimeout)
        } else {
            (!budget.short.is_empty()).then_some(ScriptFailure::Limit)
        }
    });
    Err(short
        .or_else(|| of_engine(&error))
        .unwrap_or_else(|| ScriptFailure::DoesNotLoad {
            at: if is_script {
                places.of_error(error, &mut context)
            } else {
                place::of_syntax(text)
            },
        }))
}

/// `None` if the script failed and the engine did not.
fn of_engine(error: &JsError) -> Option<ScriptFailure> {
    error.as_engine().map(|error| match error {
        EngineError::RuntimeLimit(_) => ScriptFailure::ExecutionLimit,
        _ => ScriptFailure::Engine,
    })
}

impl Program {
    /// Unlike a load, a call that fails is told apart by what ended it. It says nothing
    /// about later ones.
    fn ask(&mut self, url: &str, host: &str) -> std::result::Result<String, ScriptFailure> {
        let context = &mut self.context;
        let args = [url, host].map(|s| JsValue::from(JsString::from(s)));
        let answer =
            entry(context).and_then(|entry| entry.call(&JsValue::undefined(), &args, context));
        match answer {
            // Browsers count anything else as a failure.
            Ok(answer) => answer
                .as_string()
                .map(|s| s.to_std_string_lossy())
                .ok_or(ScriptFailure::NotText),
            Err(error) => Err(of_engine(&error)
                .or_else(|| {
                    Refused::of(&error).map(|refused| match refused.late {
                        true => ScriptFailure::NoAnswer,
                        false => ScriptFailure::Limit,
                    })
                })
                // What a script throws can quote the URL, so it is not passed on. Where
                // it did is two numbers.
                .unwrap_or_else(|| ScriptFailure::Threw {
                    at: self.places.of_error(error, context),
                })),
        }
    }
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
                spend(|_| Some(())).map_err(|refused| refused.thrown(context))?;
                function(this, args, context)
            }),
        )?;
    }
    context.eval(Code::from_bytes(PRELUDE))?;
    Ok(context)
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
/// [`resolve`] for a host function.
fn addresses(host: &str, context: &Context) -> JsResult<Vec<IpAddr>> {
    resolve(host).map_err(|refused| refused.thrown(context))
}
const FUNCTIONS: &[(&str, usize, Function)] = &[
    ("dnsResolve", 1, |_, a, c| {
        match addresses(&arg(a, 0, c)?, c)?.iter().find(|a| a.is_ipv4()) {
            Some(ip) => string(&ip.to_string()),
            None => Ok(JsValue::null()),
        }
    }),
    ("dnsResolveEx", 1, |_, a, c| {
        joined(&addresses(&arg(a, 0, c)?, c)?)
    }),
    ("isResolvable", 1, |_, a, c| {
        Ok(addresses(&arg(a, 0, c)?, c)?
            .iter()
            .any(IpAddr::is_ipv4)
            .into())
    }),
    ("isResolvableEx", 1, |_, a, c| {
        Ok((!addresses(&arg(a, 0, c)?, c)?.is_empty()).into())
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
            None => addresses(&host, c)?,
        };
        Ok(host.iter().find(|a| a.is_ipv4()).is_some_and(within).into())
    }),
    ("isInNetEx", 2, |_, a, c| {
        let (ip, prefix) = (arg(a, 0, c)?, arg(a, 1, c)?);
        let parsed = prefix
            .split_once('/')
            .and_then(|(net, bits)| Prefix::parse(net.parse().ok()?, bits));
        Ok(parsed
            .zip(ip.parse().ok())
            .is_some_and(|(prefix, ip)| prefix.contains_mapped(ip))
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
        let matches = spend(|b| glob_within(&pattern, &text, &mut b.meter()));
        Ok(matches.map_err(|refused| refused.thrown(c))?.into())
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
    // The text is the script's and can hold the URL, which neither an error nor an
    // event may, so it goes nowhere.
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
    /// A host function was found past the deadline. Whoever sees that says so, since a
    /// look at the clock after a refusal cannot tell what it was for.
    late: Cell<bool>,
    /// What host functions had to do without, each once. The script is not to blame for
    /// what it makes of that.
    short: Vec<Shortage>,
    /// What the script was told of names that nobody knows, so that it is told the same of
    /// each until it ends.
    told: HashMap<String, Told>,
    /// The script is being loaded, and keeps what it finds out.
    loading: bool,
}
thread_local! {
    static RUNTIME: RefCell<Runtime> = RefCell::default();
    static BUDGET: RefCell<Option<WorkBudget>> = const { RefCell::new(None) };
    /// The number of the present load or call.
    static EVALUATIONS: Cell<u64> = const { Cell::new(0) };
}
impl WorkBudget {
    /// The glob meter: its steps, and the deadline, which it also checks
    /// while a match runs.
    fn meter(&mut self) -> Meter<'_, impl Fn() -> bool + '_> {
        let Self {
            steps,
            deadline,
            late,
            ..
        } = self;
        let (deadline, late): (&Cutoff, &Cell<bool>) = (deadline, late);
        Meter::new(steps, move || {
            late.set(late.get() || deadline.expired());
            late.get()
        })
    }
}
/// A fresh budget for what is about to run.
fn arm(deadline: Cutoff, loading: bool) {
    EVALUATIONS.set(EVALUATIONS.get() + 1);
    BUDGET.set(Some(WorkBudget {
        steps: limits::GLOB_STEPS,
        lookups: limits::LOOKUPS_PER_CALL,
        deadline,
        late: Cell::new(false),
        short: Vec::new(),
        told: HashMap::new(),
        loading,
    }));
}
/// Note that a host function had to do without something.
fn fell_short(cause: Shortage) {
    BUDGET.with_borrow_mut(|budget| {
        if let Some(budget) = budget
            && !budget.short.contains(&cause)
        {
            budget.short.push(cause);
        }
    });
}

/// A host function does not answer, and throws.
#[derive(Clone, Copy, Debug)]
struct Refused {
    /// Because the time was up.
    late: bool,
}
enum OfHost {}
/// What the exception holds, out of the script's reach: that it is ours, the number of
/// the load or call that it belongs to, and whether that was late. Nothing that the
/// script can read or make tells it apart from an exception of its own.
type Exception = (PhantomData<OfHost>, u64, bool);

impl Refused {
    fn thrown(self, context: &Context) -> JsError {
        let data: Exception = (PhantomData, EVALUATIONS.get(), self.late);
        let error = context.intrinsics().constructors().error().prototype();
        JsError::from_opaque(JsObject::from_proto_and_data(error, data).into())
    }

    /// Whether what ended the present call is such an exception. One that was kept from an
    /// earlier call is the script's.
    fn of(error: &JsError) -> Option<Self> {
        let thrown = error.as_opaque()?.as_object()?;
        let data = thrown.downcast_ref::<Exception>()?;
        (data.1 == EVALUATIONS.get()).then_some(Self { late: data.2 })
    }
}

/// Run `work` against this call's budget; None from it means spent.
fn spend<T>(work: impl FnOnce(&mut WorkBudget) -> Option<T>) -> std::result::Result<T, Refused> {
    let done = BUDGET.with_borrow_mut(|budget| {
        let budget = budget.as_mut()?;
        if budget.deadline.expired() {
            budget.late.set(true);
            return None;
        }
        work(budget)
    });
    done.ok_or_else(|| {
        let late = BUDGET.with_borrow(|budget| budget.as_ref().is_some_and(|b| b.late.get()));
        if !late {
            fell_short(Shortage::WorkLimit);
        }
        Refused { late }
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
/// Ask which source address the system would use for a documentation
/// address. A specific route can override the default. No packet is sent.
/// Only myIpAddress substitutes loopback when no address is available.
fn own_address(v6: bool) -> Option<IpAddr> {
    let (bind, peer) = if v6 {
        limits::PROBE_V6
    } else {
        limits::PROBE_V4
    };
    let probe = RUNTIME.with_borrow(|r| r.tuning.inputs.probe.clone());
    if let Some(probe) = probe {
        return match probe(peer.parse().expect("fixed probe destination")) {
            Ok(Some(ip)) if ip.is_ipv6() == v6 => Some(ip),
            Ok(None) => None,
            _ => {
                fell_short(Shortage::OwnAddress);
                None
            }
        };
    }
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
        Err(e) if straumr_time::tcp::no_family(&e) => None,
        // It is not known. A script that was loaded with this is not loaded again: where
        // sockets are forbidden that would never end.
        Err(_) => {
            fell_short(Shortage::OwnAddress);
            None
        }
    }
}

#[cfg(test)]
fn ask_once(text: &str) -> Result<String> {
    let target = Target::parse("https://secret.x/")?;
    PacScript::new(text, Duration::from_secs(20))?.find_proxy(&target)
}
