//! PAC scripts on the Boa engine. Each script has its own thread, so one that
//! does not finish is left behind and its caller goes on.
// CFNetwork runs even inline scripts on macOS.
#[cfg(test)]
use std::time::Duration;
#[cfg(any(test, not(target_os = "macos")))]
pub(super) mod cache;
#[cfg(any(test, not(any(windows, target_os = "macos"))))]
mod document;
#[cfg(any(test, not(target_os = "macos")))]
mod load;
mod names;
mod place;

#[cfg(any(test, not(target_os = "macos")))]
use crate::work::{Allowance, Runner};
use crate::{
    LookupError as Error, LookupResult as Result, Target,
    bypass::Prefix,
    glob::{Meter, glob_within},
    work::Turn,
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
};

use crate::answer::{NoAnswer, answer};
use crate::model::ProxyPacShortage as Shortage;
use crate::telemetry::Event;
use crate::tuning::pac as limits;
use crate::{ScriptFailure, WorkerFailure};
use names::{NAMES, Names, Told, resolve, system::Found};
use straumr_base::time::Cutoff;
use straumr_diagnostics::{gather, report};

/// The date and time functions, which follow Chromium.
const PRELUDE: &str = include_str!("prelude.js");
/// The function that every script defines.
const ENTRY_POINT: &str = "FindProxyForURL";

/// How many threads there can be at once.
struct Capacity {
    /// Each script keeps its place until its thread ends, which is after it was dropped.
    scripts: straumr_base::Capacity,
    /// A timed-out lookup retains its permit until the system resolver returns.
    lookups: straumr_base::Capacity,
}
impl Capacity {
    const fn new(scripts: usize, lookups: usize) -> Self {
        Self {
            scripts: straumr_base::Capacity::new(scripts),
            lookups: straumr_base::Capacity::new(lookups),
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
    clock: Arc<dyn straumr_base::time::Clock>,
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
            clock: Arc::new(straumr_host::SystemClock),
            tuning: crate::PacScriptTuning::default(),
            resolver: Arc::new(names::system::lookup),
            capacity: Capacity::of_runtime(),
        }
    }
}

pub use names::system::Unresolved as PacNameFailure;

type Probe = dyn Fn(std::net::SocketAddr) -> std::io::Result<Option<IpAddr>> + Send + Sync;
pub(super) type HostName = dyn Fn(&Cutoff) -> std::io::Result<Option<String>> + Send + Sync;

/// External inputs of portable scripts. Defaults consult the host. Fetch
/// lookups are separate from the DNS answers visible to JavaScript.
#[derive(Clone, Default)]
pub struct PacInputs {
    dates: Option<Arc<DateSources>>,
    dns: Option<Arc<Resolve>>,
    probe: Option<Arc<Probe>>,
    host: Option<Arc<HostName>>,
    fetch: Option<Arc<dyn straumr_dial::Resolver>>,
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
    pub fn fetch_resolver(mut self, resolver: Arc<dyn straumr_dial::Resolver>) -> Self {
        self.fetch = Some(resolver);
        self
    }
}

impl Runtime {
    fn configured(
        clock: Arc<dyn straumr_base::time::Clock>,
        tuning: crate::PacScriptTuning,
    ) -> Self {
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

mod functions;
mod program;
mod worker;
use functions::FUNCTIONS;
use program::load;
#[cfg(test)]
use worker::State;
use worker::Worker;

/// A loaded script. Calls run one at a time.
///
/// Loops, recursion and the time of each call are bounded. Memory is not:
/// Boa offers no limit, so a hostile script can exhaust it.
pub struct PacScript {
    callers: crate::work::Callers,
    timeout: straumr_base::time::Timeout,
    clock: Arc<dyn straumr_base::time::Clock>,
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
    pub fn new(text: &str, timeout: straumr_base::time::Timeout) -> Result<Self> {
        Self::load_inline(text, timeout, Runtime::default())
    }

    /// Like [`Self::new`], with a clock and with what holds for the script's name
    /// lookups and its quarantine. The clock has to wake a thread that is blocked by
    /// the call. How long a script is kept is up to whoever has this.
    /// A standalone script rejects hostname and fetch resolver inputs because
    /// its caller has already supplied the entire script.
    pub fn with_runtime(
        text: &str,
        timeout: straumr_base::time::Timeout,
        clock: Arc<dyn straumr_base::time::Clock>,
        tuning: crate::PacScriptTuning,
    ) -> Result<Self> {
        if tuning.inputs.host.is_some() || tuning.inputs.fetch.is_some() {
            return Err(Error::Script(ScriptFailure::DiscoveryInputs));
        }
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
        timeout: straumr_base::time::Timeout,
        clock: Arc<dyn straumr_base::time::Clock>,
        tuning: crate::PacScriptTuning,
        unix_millis: impl Fn() -> i64 + Send + Sync + 'static,
        offset_seconds: impl Fn(i64) -> i32 + Send + Sync + 'static,
    ) -> Result<Self> {
        let mut tuning = tuning;
        tuning.inputs = tuning.inputs.dates(unix_millis, offset_seconds);
        Self::with_runtime(text, timeout, clock, tuning)
    }

    fn load_inline(
        text: &str,
        timeout: straumr_base::time::Timeout,
        runtime: Runtime,
    ) -> Result<Self> {
        let text = crate::ScriptText::checked(text, crate::pac::Backend::Portable)
            .ok_or(Error::Script(crate::ScriptFailure::TooLong))?;
        crate::work::check_blocking(runtime.clock.as_ref())?;
        let budget = Cutoff::after(Arc::clone(&runtime.clock), timeout);
        Ok(Self {
            clock: Arc::clone(&runtime.clock),
            callers: Default::default(),
            timeout,
            shared: Shared::load(&text, &budget, runtime)?,
        })
    }
    /// What the script answers, such as `PROXY a:1; DIRECT`. It sees no
    /// query or login, and only the origin of a secure URL.
    ///
    /// Waiting for the calls before this one takes of its time too.
    pub fn find_proxy(&self, target: &Target) -> Result<String> {
        straumr_diagnostics::told_after(|| {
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
            .unwrap_or_else(|error| {
                let why = WorkerFailure::Start(error);
                Err(Error::Script(ScriptFailure::Worker(why)))
            })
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
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Refused {
    /// Because the time was up.
    Late,
    /// For want of this, which [`fell_short`] was told.
    Short(Shortage),
}
enum OfHost {}
/// What the exception holds, out of the script's reach: that it is ours, the number of
/// the load or call that it belongs to, and the place of its cause in [`WorkBudget::short`] of that
/// one, or none if it was late. Nothing that the script can read or make tells it apart from an
/// exception of its own.
type Exception = (PhantomData<OfHost>, u64, Option<usize>);

impl Refused {
    fn thrown(self, context: &Context) -> JsError {
        let cause = match self {
            Self::Late => None,
            Self::Short(cause) => {
                let noted = BUDGET.with_borrow(|budget| {
                    let short = &budget.as_ref()?.short;
                    short.iter().position(|one| *one == cause)
                });
                Some(noted.expect("a shortage is noted before it is thrown"))
            }
        };
        let data: Exception = (PhantomData, EVALUATIONS.get(), cause);
        let error = context.intrinsics().constructors().error().prototype();
        JsError::from_opaque(JsObject::from_proto_and_data(error, data).into())
    }

    /// Whether what ended the present call is such an exception. One that was kept from an
    /// earlier call is the script's.
    fn of(error: &JsError) -> Option<Self> {
        let thrown = error.as_opaque()?.as_object()?;
        let data = thrown.downcast_ref::<Exception>()?;
        if data.1 != EVALUATIONS.get() {
            return None;
        }
        let Some(cause) = data.2 else {
            return Some(Self::Late);
        };
        BUDGET.with_borrow(|budget| {
            let cause = budget.as_ref()?.short.get(cause)?;
            Some(Self::Short(*cause))
        })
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
        if late {
            return Refused::Late;
        }
        fell_short(Shortage::WorkLimit);
        Refused::Short(Shortage::WorkLimit)
    })
}
#[cfg(test)]
fn ask_once(text: &str) -> Result<String> {
    let target = Target::parse("https://secret.x/")?;
    PacScript::new(
        text,
        straumr_base::time::Timeout::After(Duration::from_secs(20)),
    )?
    .find_proxy(&target)
}
