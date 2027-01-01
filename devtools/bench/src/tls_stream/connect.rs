//! `tls-connect`: whole handshakes through the constructors of `TlsStream`, with
//! what they can have to wait for: a signing device and a certificate check that
//! blocks.
//!
//! One end is the driver under test. The other is a session without a driver
//! inside the transport ([`Embedded`]): what the driver flushes is fed to it, and
//! what it answers can be read at once. So a blocking handshake needs no second
//! thread, and nobody ever waits for the peer but only for the device or
//! the check.

use super::transport::{Adapter, Counted, Counts, Raw};
use super::{Identity, Options, client_config, failed, server_config};
use crate::common::{Args, Failure, Outcome, Report, millis};
use crate::common::{Origin, Unit};
use std::cell::Cell;
use std::future::{Future, poll_fn};
use std::io;
use std::pin::pin;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Condvar, Mutex, OnceLock, PoisonError};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};
use straumr_base::entropy::EntropySource;
use straumr_bench::figure::field;
use straumr_bench::procfs::threads;
use straumr_tls::TlsStream;
use straumr_tls::signature_registry::SignatureScheme;
use straumr_tls::tls::{
    self, CertificateVerifier, ClientTarget, Connection, HandshakeSigner, LocalSigner, NamedGroup,
    PeerCertificates, ProtocolVersion, Readiness, ServerConfig, SignOp, SignProgress,
    SupportedCipherSuite, VerifierError,
};

const SUITE: SupportedCipherSuite = SupportedCipherSuite::Aes128GcmSha256;
const GROUP: NamedGroup = NamedGroup::X25519MlKem768;

/// How long setup waits for the abandoned checks to begin.
const ENTRY: Duration = Duration::from_secs(2);

/// How long a handshake may take while abandoned checks are stuck.
const ABANDONED_CHECK_DEADLINE: Duration = Duration::from_secs(5);

/// How long teardown waits for them once they may end.
const DRAIN: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Driver {
    Blocking,
    Tokio,
    Futures,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Signer {
    InProcess,
    Polled,
    Descriptor,
}

#[derive(Clone, Copy)]
enum Role {
    Client,
    Server,
}
#[derive(Clone, Copy)]
struct Setup {
    driver: Driver,
    role: Role,
    signer: Signer,
    blocks: bool,
    wait: Duration,
}

impl Setup {
    fn device(self) -> bool {
        self.signer != Signer::InProcess
    }

    /// Multiple slots keep their samples until the combined vectors have
    /// been reserved for sorting. A single slot sorts in place.
    fn samples(self, concurrent: u64) -> u64 {
        let series = 1 + u64::from(self.blocks) + u64::from(self.device());
        series * if concurrent == 1 { 1 } else { 2 }
    }
}

pub fn run(
    args: &mut Args,
    report: &mut Report,
    timing: straumr_bench::window::Setup,
) -> straumr_bench::window::Completed {
    let driver = args.string("driver")?;
    let side = args.string("side")?;
    let client_auth = args.string("client-auth")? == "yes";
    let signer = args.string("signer")?;
    let verifier = args.string("verifier")?;
    let wait_us = args.u64("wait-us")?;
    let concurrent = args.u64("concurrent")?;
    let count = args.u64("count")?;
    let abandoned = args.u64("abandoned")?;
    let setup = Setup {
        driver: match driver.as_str() {
            "blocking" => Driver::Blocking,
            "tokio-io" => Driver::Tokio,
            "futures-io" => Driver::Futures,
            _ => return Err(crate::common::Class::Defect.error("unhandled choice")),
        },
        role: match side.as_str() {
            "client" => Role::Client,
            "server" => Role::Server,
            _ => return Err(args.reject("invalid side")),
        },
        signer: match signer.as_str() {
            "in-process" => Signer::InProcess,
            "polled" => Signer::Polled,
            "descriptor" => Signer::Descriptor,
            _ => return Err(crate::common::Class::Defect.error("unhandled choice")),
        },
        blocks: verifier == "blocking",
        wait: Duration::from_micros(wait_us),
    };
    straumr_bench::stats::sample_budget::<Duration>(args, count, setup.samples(concurrent))?;

    let identity = Identity::from_args(args)?;
    args.finish()?;
    if client_auth && identity.client.is_none() {
        return Err(args.reject("--client-auth yes needs the client's identity"));
    }
    let options = Options {
        versions: &[ProtocolVersion::TLSv1_3],
        suites: &[SUITE],
        group: Some(GROUP),
        client_auth,
        verifier: None,
    };
    // One that is not measured, so that the first is no different from the rest.
    let warm = Slot::new(&identity, &options, setup, 1, &Arc::new(Checks::new()))?;
    let runtime = crate::runtime::multi(
        usize::try_from(concurrent.min(crate::runtime::CONNECT_WORKERS))
            .map_err(|e| e.to_string())?,
    )
    .enable_all()
    .build()
    .map_err(|e| e.to_string())?;
    crate::runtime::observed(report, runtime.metrics().num_workers());
    let (warm, _) = all(&runtime, vec![warm], straumr_base::time::Timeout::Off, None)?;
    warm.expect_all(1)?;
    drop(warm);
    let checks = Arc::new(Checks::new());
    let mut slots = Vec::new();
    for i in 0..concurrent {
        let share = count / concurrent + u64::from(i < count % concurrent);
        slots.push(Slot::new(&identity, &options, setup, share, &checks)?);
    }
    let threads_before = threads()?;
    let mut stuck = (abandoned > 0)
        .then(|| Stuck::start(&runtime, &identity, &options, setup, abandoned))
        .transpose()?;
    let threads_at_start = threads()?;

    // Opened when the workers may begin, by whoever lets them.
    let (ended, measured) = all(
        &runtime,
        slots,
        if abandoned > 0 {
            straumr_base::time::Timeout::After(ABANDONED_CHECK_DEADLINE)
        } else {
            straumr_base::time::Timeout::Off
        },
        Some(timing),
    )?;
    let measured = measured.ok_or("missing connection window")?;
    let threads_at_end = threads()?;
    if let Some(stuck) = &mut stuck {
        stuck.end(threads_before)?;
    }
    ended.check(count, abandoned > 0)?;

    report.describe(field::DRIVER, driver);
    report.describe(field::SIDE, side);
    report.describe(field::CLIENT_AUTH, if client_auth { "yes" } else { "no" });
    report.describe(field::SIGNER, signer);
    report.describe(field::VERIFIER, verifier);
    report.measure(field::WAIT_US, wait_us);
    report.measure(field::CONCURRENT, concurrent);
    report.describe(field::SUITE, SUITE.name());
    super::put_kernel(report);
    ended.put(report, &checks);
    report.measure(field::THREADS_BEFORE, threads_before);
    report.measure(field::THREADS_AT_START, threads_at_start);
    report.measure(field::THREADS_AT_END, threads_at_end);
    report.measure(field::ABANDONED, abandoned);
    if let Some(stuck) = stuck {
        stuck.put(report);
    }
    let finished = measured.finish(report);
    Ok(finished)
}

// ---- the peer ----

/// The peer, as a transport. It takes in what was flushed.
struct Embedded {
    peer: Connection,
    staged: Vec<u8>,
    out: Vec<u8>,
    taken: usize,
    waker: Option<Waker>,
    /// When the driver last got something, for a check that begins after it.
    last_read: Arc<Mutex<Instant>>,
}

impl Raw for Embedded {
    fn read(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        let n = buf.len().min(self.out.len() - self.taken);
        if n == 0 {
            // It is the driver's turn. The blocking one gets WouldBlock for this,
            // which ends its handshake, as it should: it would wait for ever.
            self.waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        buf[..n].copy_from_slice(&self.out[self.taken..self.taken + n]);
        self.taken += n;
        *lock(&self.last_read) = Instant::now();
        Poll::Ready(Ok(n))
    }

    fn write(&mut self, _: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        self.staged.extend_from_slice(buf);
        Poll::Ready(Ok(buf.len()))
    }

    fn flush(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.staged.is_empty() {
            return Poll::Ready(Ok(()));
        }
        if let Err(e) = self.peer.feed(&self.staged) {
            return Poll::Ready(Err(io::Error::other(format!("the peer: {e:?}"))));
        }
        self.staged.clear();
        if self.taken == self.out.len() {
            self.out.clear();
            self.taken = 0;
        }
        if self.peer.pop_into(&mut self.out) > 0
            && let Some(waker) = self.waker.take()
        {
            waker.wake();
        }
        Poll::Ready(Ok(()))
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

// ---- the check and the device ----

/// What the checks of all slots have in common.
struct Checks {
    calls: AtomicU64,
    active: AtomicU64,
    most: AtomicU64,
    run: u64,
    threads: AtomicU64,
}

impl Checks {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        Self {
            calls: AtomicU64::new(0),
            active: AtomicU64::new(0),
            most: AtomicU64::new(0),
            run: NEXT.fetch_add(1, Relaxed),
            threads: AtomicU64::new(0),
        }
    }

    fn count_thread(&self) {
        // This process runs one warmup followed by one measured group.
        // A verifier worker can serve both. Count it once in each group,
        // even if other workers retire and are replaced during a long run.
        thread_local! {
            static LAST: Cell<u64> = const { Cell::new(0) };
        }
        if LAST.replace(self.run) != self.run {
            self.threads.fetch_add(1, Relaxed);
        }
    }
}

/// A check that takes `wait` and finds nothing wrong.
struct Check {
    shared: Arc<Checks>,
    wait: Duration,
    last_read: Arc<Mutex<Instant>>,
    entries: Arc<Mutex<Vec<Duration>>>,
}

impl CertificateVerifier for Check {
    fn verify(&self, _: &PeerCertificates<'_>) -> Result<(), VerifierError> {
        let entry = lock(&self.last_read).elapsed();
        lock(&self.entries).push(entry);
        self.shared.calls.fetch_add(1, Relaxed);
        let active = self.shared.active.fetch_add(1, Relaxed) + 1;
        self.shared.most.fetch_max(active, Relaxed);
        self.shared.count_thread();
        if !self.wait.is_zero() {
            std::thread::sleep(self.wait);
        }
        self.shared.active.fetch_sub(1, Relaxed);
        Ok(())
    }
    fn blocks(&self) -> bool {
        true
    }
}

/// How often a device was asked, and how late after it was done.
#[derive(Default)]
struct Asked {
    signatures: u64,
    resumes: u64,
    late: Vec<Duration>,
}

/// A device that has a signature ready `wait` after it was asked. The work is
/// done here when it is asked, as with a key in process.
struct Device {
    key: LocalSigner,
    descriptor: bool,
    wait: Duration,
    asked: Arc<Mutex<Asked>>,
}

impl HandshakeSigner for Device {
    fn schemes(&self) -> Vec<SignatureScheme> {
        self.key.schemes()
    }

    fn start_sign(
        &self,
        scheme: SignatureScheme,
        message: &[u8],
        entropy: &dyn EntropySource,
    ) -> Result<Box<dyn SignOp>, tls::SignerFailure> {
        let signature = self.key.start_sign(scheme, message, entropy)?;
        let done = Instant::now() + self.wait;
        let readiness = if self.descriptor {
            Some(timer(self.wait).map_err(tls::SignerFailure::new)?)
        } else {
            None
        };
        lock(&self.asked).signatures += 1;
        Ok(Box::new(Signing {
            signature,
            done,
            readiness,
            asked: Arc::clone(&self.asked),
        }))
    }

    fn public_key(&self) -> Result<Option<straumr_crypto::keys::AnyPublicKey>, tls::SignerFailure> {
        self.key.public_key()
    }
}

struct Signing {
    signature: Box<dyn SignOp>,
    done: Instant,
    readiness: Option<Readiness>,
    asked: Arc<Mutex<Asked>>,
}

impl SignOp for Signing {
    fn resume(&mut self) -> Result<SignProgress, tls::SignerFailure> {
        let late = Instant::now().checked_duration_since(self.done);
        let mut asked = lock(&self.asked);
        asked.resumes += 1;
        let Some(late) = late else {
            return Ok(SignProgress::Pending);
        };
        asked.late.push(late);
        drop(asked);
        self.signature.resume()
    }

    fn readiness(&self) -> Option<Readiness> {
        self.readiness.clone()
    }
}

/// A descriptor that is ready after `wait`, for good.
#[cfg(target_os = "linux")]
fn timer(wait: Duration) -> io::Result<Readiness> {
    use rustix::time::{
        Itimerspec, TimerfdClockId, TimerfdFlags, TimerfdTimerFlags, Timespec, timerfd_create,
        timerfd_settime,
    };
    let fd = timerfd_create(TimerfdClockId::Monotonic, TimerfdFlags::CLOEXEC)?;
    // Zero would be no timer at all.
    let wait = wait.max(Duration::from_nanos(1));
    let timer = Itimerspec {
        it_interval: Timespec::default(),
        it_value: Timespec::try_from(wait).map_err(io::Error::other)?,
    };
    timerfd_settime(&fd, TimerfdTimerFlags::empty(), &timer)?;
    Ok(Readiness::new(fd))
}

#[cfg(not(target_os = "linux"))]
fn timer(_: Duration) -> io::Result<Readiness> {
    Err(io::Error::other("a signer with a descriptor needs Linux"))
}

// ---- handshakes ----

/// The configuration of each end, the driver's own apart.
#[derive(Clone)]
enum Ends {
    Client {
        own: ClientTarget,
        peer: ServerConfig,
    },
    Server {
        own: ServerConfig,
        peer: ClientTarget,
    },
}

impl Ends {
    fn new(
        identity: &Identity,
        options: &Options<'_>,
        role: Role,
        signer: Option<Arc<dyn HandshakeSigner>>,
        verifier: Option<Arc<dyn CertificateVerifier>>,
    ) -> Result<Self, Failure> {
        let party = if matches!(role, Role::Client) {
            identity.client.as_ref()
        } else {
            Some(&identity.server)
        };
        let signing = match (signer, party) {
            (Some(signer), Some(party)) => Some(party.with_signer(signer)?),
            _ => None,
        };
        let judging = Options {
            verifier,
            ..*options
        };
        Ok(if matches!(role, Role::Client) {
            let own = client_config(identity, &judging, |mut builder| {
                if let Some(signing) = signing {
                    builder = builder.identity(signing);
                }
                builder
            })?;
            let peer = server_config(identity, options, |builder| builder)?;
            Self::Client { own, peer }
        } else {
            let own = server_config(identity, &judging, |mut builder| {
                if let Some(signing) = signing {
                    builder = builder.identity(signing);
                }
                builder
            })?;
            let peer = client_config(identity, options, |builder| builder)?;
            Self::Server { own, peer }
        })
    }

    /// The driver's session, and the peer's in its transport.
    fn sessions(&self, last_read: &Arc<Mutex<Instant>>) -> io::Result<(Connection, Io)> {
        let (own, mut peer) = match self {
            Self::Client { own, peer } => (Connection::client(own), Connection::server(peer)),
            Self::Server { own, peer } => (
                Ok(Connection::server(own)),
                Connection::client(peer).map_err(io::Error::other)?,
            ),
        };
        let mut out = Vec::new();
        peer.pop_into(&mut out);
        let raw = Embedded {
            peer,
            staged: Vec::new(),
            out,
            taken: 0,
            waker: None,
            last_read: Arc::clone(last_read),
        };
        Ok((own.map_err(io::Error::other)?, Adapter(Counted::new(raw))))
    }
}

type Io = Adapter<Counted<Embedded>>;

/// What one of the handshakes that run at once needs and finds.
struct Slot {
    ends: Ends,
    driver: Driver,
    count: u64,
    last_read: Arc<Mutex<Instant>>,
    entries: Arc<Mutex<Vec<Duration>>>,
    asked: Arc<Mutex<Asked>>,
}

impl Slot {
    fn new(
        identity: &Identity,
        options: &Options<'_>,
        setup: Setup,
        count: u64,
        checks: &Arc<Checks>,
    ) -> Result<Self, Failure> {
        let room = usize::try_from(count).map_err(|e| e.to_string())?;
        let last_read = Arc::new(Mutex::new(Instant::now()));
        let checks_room = if setup.blocks { room } else { 0 };
        let entries = Arc::new(Mutex::new(Vec::with_capacity(checks_room)));
        let asked = Arc::new(Mutex::new(Asked {
            late: Vec::with_capacity(if setup.device() { room } else { 0 }),
            ..Asked::default()
        }));
        let party = if matches!(setup.role, Role::Client) {
            identity.client.as_ref()
        } else {
            Some(&identity.server)
        };
        let signer: Option<Arc<dyn HandshakeSigner>> = match (setup.signer, party) {
            (Signer::InProcess, _) | (_, None) => None,
            (kind, Some(party)) => Some(Arc::new(Device {
                key: LocalSigner::new(party.key.clone()).map_err(|e| e.to_string())?,
                descriptor: kind == Signer::Descriptor,
                wait: setup.wait,
                asked: Arc::clone(&asked),
            })),
        };
        let verifier: Option<Arc<dyn CertificateVerifier>> = if setup.blocks {
            Some(Arc::new(Check {
                shared: Arc::clone(checks),
                wait: setup.wait,
                last_read: Arc::clone(&last_read),
                entries: Arc::clone(&entries),
            }))
        } else {
            None
        };
        Ok(Self {
            ends: Ends::new(identity, options, setup.role, signer, verifier)?,
            driver: setup.driver,
            count,
            last_read,
            entries,
            asked,
        })
    }

    /// Allocate before this worker signals readiness.
    fn tally(&self) -> Tally {
        Tally::new(usize::try_from(self.count).expect("bounded sample count"))
    }

    fn found(self, tally: Tally) -> Ended {
        Ended {
            tally,
            entries: std::mem::take(&mut lock(&self.entries)),
            asked: std::mem::take(&mut lock(&self.asked)),
        }
    }

    fn on_a_thread(&self, released: Instant, mut tally: Tally) -> Result<Tally, Failure> {
        let mut started = released;
        for _ in 0..self.count {
            let (own, io) = self.ends.sessions(&self.last_read).map_err(failed)?;
            let stream = TlsStream::new(io, own).map_err(straumr_tls::StreamError::into_io);
            tally.completed(stream.map_err(failed)?, started)?;
            started = Instant::now();
        }
        Ok(tally)
    }

    async fn on_a_task(
        &self,
        released: Instant,
        mut tally: Tally,
        patience: straumr_base::time::Timeout,
    ) -> Result<Tally, Failure> {
        let mut started = released;
        for done in 0..self.count {
            let (own, io) = self.ends.sessions(&self.last_read).map_err(failed)?;
            let mut polls = 0;
            let handshake = open(self.driver, io, own, &mut polls);
            let result = match patience {
                straumr_base::time::Timeout::Off => handshake.await,
                straumr_base::time::Timeout::After(patience) => {
                    let deadline = tokio::time::Instant::from_std(started + patience);
                    match tokio::time::timeout_at(deadline, handshake).await {
                        // It may be ready only after its time.
                        Ok(result) if started.elapsed() <= patience => result,
                        _ => {
                            tally.timed_out += 1;
                            // The rest would take as long.
                            tally.not_run = self.count - done - 1;
                            return Ok(tally);
                        }
                    }
                }
            };
            match result {
                Ok(stream) => {
                    tally.completed(stream, started)?;
                    // Only of those whose other counts are in the tally.
                    tally.polls += polls;
                }
                Err(e) if patience != straumr_base::time::Timeout::Off && no_check(&e) => {
                    tally.refused += 1;
                }
                Err(e) => return Err(failed(e)),
            }
            started = Instant::now();
        }
        Ok(tally)
    }
}

/// Whether there was nobody to check the certificate, as when all places for that
/// are taken.
fn no_check(e: &io::Error) -> bool {
    matches!(tls::Error::of(e), Some(tls::Error::VerifierUnavailable(_)))
}

/// One handshake over an asynchronous driver, with its polls counted.
async fn open(
    driver: Driver,
    io: Io,
    own: Connection,
    polls: &mut u64,
) -> io::Result<TlsStream<Io>> {
    if driver == Driver::Futures {
        counted(TlsStream::new_futures(io, own), polls)
            .await
            .map_err(straumr_tls::StreamError::into_io)
    } else {
        counted(TlsStream::new_async(io, own), polls)
            .await
            .map_err(straumr_tls::StreamError::into_io)
    }
}

async fn counted<T>(future: impl Future<Output = T>, polls: &mut u64) -> T {
    let mut future = pin!(future);
    poll_fn(|cx| {
        *polls += 1;
        future.as_mut().poll(cx)
    })
    .await
}

/// What a slot's handshakes came to.
struct Tally {
    latencies: Vec<Duration>,
    counts: Counts,
    polls: u64,
    refused: u64,
    timed_out: u64,
    not_run: u64,
}

impl Tally {
    fn new(count: usize) -> Self {
        Self {
            latencies: Vec::with_capacity(count),
            counts: Counts::default(),
            polls: 0,
            refused: 0,
            timed_out: 0,
            not_run: 0,
        }
    }

    #[expect(
        clippy::needless_pass_by_value,
        reason = "the stream ends here, within the window"
    )]
    fn completed(&mut self, stream: TlsStream<Io>, started: Instant) -> Outcome {
        let transport = &stream.get_ref().0;
        if !transport.raw.peer.is_handshake_complete() {
            return Err("a stream opened before its peer was done".to_owned().into());
        }
        if stream.connection().negotiated_group() != Some(GROUP) {
            return Err(format!("negotiated {:?}", stream.connection().negotiated_group()).into());
        }
        self.counts = self.counts.plus(transport.counts);
        self.latencies.push(started.elapsed());
        Ok(())
    }
}

/// The whole of a run, or of one slot.
struct Ended {
    tally: Tally,
    entries: Vec<Duration>,
    asked: Asked,
}

/// Runs every slot at once. They all begin when `window` was told that they
/// do, and it is told when the last has ended.
fn all(
    runtime: &tokio::runtime::Runtime,
    slots: Vec<Slot>,
    patience: straumr_base::time::Timeout,
    timing: Option<straumr_bench::window::Setup>,
) -> Result<(Ended, Option<straumr_bench::window::Closed>), Failure> {
    let blocking = slots.first().is_some_and(|s| s.driver == Driver::Blocking);
    if blocking {
        let mut results = Vec::with_capacity(slots.len());
        let ready = std::sync::Barrier::new(slots.len() + 1);
        let go = std::sync::Barrier::new(slots.len() + 1);
        let release = OnceLock::new();
        let release_at = || *release.get_or_init(Instant::now);
        let measuring = std::thread::scope(|scope| {
            let workers: Vec<_> = slots
                .iter()
                .map(|slot| {
                    scope.spawn(|| {
                        let tally = slot.tally();
                        ready.wait();
                        go.wait();
                        slot.on_a_thread(release_at(), tally)
                    })
                })
                .collect();
            ready.wait();
            let measuring = timing.map(straumr_bench::window::Setup::open);
            release_at();
            go.wait();
            results.extend(workers.into_iter().map(std::thread::ScopedJoinHandle::join));
            measuring
        });
        let measured = measuring.map(straumr_bench::window::Open::close);
        let mut ended = Vec::new();
        for (slot, result) in slots.into_iter().zip(results) {
            let tally = result.map_err(|_| "a worker panicked".to_owned())??;
            ended.push(slot.found(tally));
        }
        return Ok((Ended::sum(ended), measured));
    }
    let (ended, measured) = runtime.block_on(async {
        let (release, released) = tokio::sync::watch::channel(None);
        let ready = Arc::new(tokio::sync::Barrier::new(slots.len() + 1));
        let workers: Vec<_> = slots
            .into_iter()
            .map(|slot| {
                let (ready, mut released) = (Arc::clone(&ready), released.clone());
                tokio::spawn(async move {
                    let tally = slot.tally();
                    ready.wait().await;
                    let at = *released
                        .wait_for(Option::is_some)
                        .await
                        .map_err(|e| e.to_string())?;
                    let at = at.ok_or("not released")?;
                    let tally = slot.on_a_task(at, tally, patience).await?;
                    Ok::<_, Failure>(slot.found(tally))
                })
            })
            .collect();
        let mut ended = Vec::with_capacity(workers.len());
        ready.wait().await;
        let measuring = timing.map(straumr_bench::window::Setup::open);
        release.send_replace(Some(Instant::now()));
        for worker in workers {
            ended.push(worker.await);
        }
        (ended, measuring.map(straumr_bench::window::Open::close))
    });
    let ended = ended
        .into_iter()
        .map(|slot| slot.map_err(|e| e.to_string())?)
        .collect::<Result<Vec<_>, _>>()?;
    Ok((Ended::sum(ended), measured))
}

impl Ended {
    fn sum(slots: Vec<Self>) -> Self {
        let mut sum = if slots.len() == 1 {
            slots.into_iter().next().expect("one slot")
        } else {
            Self::merge(slots)
        };
        sum.tally.latencies.sort_unstable();
        sum.entries.sort_unstable();
        sum.asked.late.sort_unstable();
        sum
    }

    fn merge(slots: Vec<Self>) -> Self {
        let mut sum = Self {
            tally: Tally::new(slots.iter().map(|s| s.tally.latencies.len()).sum()),
            entries: Vec::with_capacity(slots.iter().map(|s| s.entries.len()).sum()),
            asked: Asked {
                late: Vec::with_capacity(slots.iter().map(|s| s.asked.late.len()).sum()),
                ..Asked::default()
            },
        };
        for slot in slots {
            sum.tally.latencies.extend(slot.tally.latencies);
            sum.tally.counts = sum.tally.counts.plus(slot.tally.counts);
            sum.tally.polls += slot.tally.polls;
            sum.tally.refused += slot.tally.refused;
            sum.tally.timed_out += slot.tally.timed_out;
            sum.tally.not_run += slot.tally.not_run;
            sum.entries.extend(slot.entries);
            sum.asked.signatures += slot.asked.signatures;
            sum.asked.resumes += slot.asked.resumes;
            sum.asked.late.extend(slot.asked.late);
        }
        sum
    }

    fn expect_all(&self, count: u64) -> Outcome {
        if self.tally.latencies.len() as u64 == count {
            Ok(())
        } else {
            Err(format!(
                "{} of {count} handshakes completed",
                self.tally.latencies.len()
            )
            .into())
        }
    }

    fn check(&self, count: u64, some_may_fail: bool) -> Outcome {
        let tally = &self.tally;
        let completed = tally.latencies.len() as u64;
        if !some_may_fail {
            return self.expect_all(count);
        }
        if completed + tally.refused + tally.timed_out + tally.not_run == count {
            Ok(())
        } else {
            Err(format!("{count} handshakes are not accounted for").into())
        }
    }

    fn put(&self, report: &mut Report, checks: &Checks) {
        let tally = &self.tally;
        report.describe(field::LATENCY_RESOLUTION, "exact");
        report.measure(field::OBSERVED_HANDSHAKES, tally.latencies.len());
        report.measure(field::REFUSED, tally.refused);
        report.measure(field::TIMED_OUT, tally.timed_out);
        report.measure(field::NOT_RUN, tally.not_run);
        for (name, of) in [
            ("handshake", &tally.latencies),
            ("read_to_verify_entry", &self.entries),
            ("signer_done_to_resume", &self.asked.late),
        ] {
            for (point, per_mille) in straumr_bench::stats::EXTREMES {
                if let Some(at) = straumr_bench::stats::quantile(of, per_mille) {
                    report.number(
                        &format!("{name}_{point}_us"),
                        Origin::Derived,
                        Unit::Micros,
                        at.as_secs_f64() * 1e6,
                    );
                }
            }
        }
        let counts = tally.counts;
        for (name, value) in [
            ("handshake_polls", tally.polls),
            ("reads", counts.reads),
            ("read_pending", counts.read_pending),
            ("writes", counts.writes),
            ("flushes", counts.flushes),
            ("records", counts.records),
            ("signatures", self.asked.signatures),
            ("signer_resumes", self.asked.resumes),
            ("verifier_calls", checks.calls.load(Relaxed)),
            ("verifier_most_at_once", checks.most.load(Relaxed)),
            ("verifier_threads", checks.threads.load(Relaxed)),
        ] {
            report.number(name, Origin::Observed, Unit::Count, value);
        }
    }
}

// ---- abandoned checks ----

/// A check that ends when it is let go.
struct Gate {
    open: Mutex<bool>,
    opened: Condvar,
    entered: AtomicU64,
    left: AtomicU64,
}

impl Gate {
    fn open(&self) {
        *lock(&self.open) = true;
        self.opened.notify_all();
    }
}

impl CertificateVerifier for Gate {
    fn verify(&self, _: &PeerCertificates<'_>) -> Result<(), VerifierError> {
        self.entered.fetch_add(1, Relaxed);
        let mut open = lock(&self.open);
        while !*open {
            open = self
                .opened
                .wait(open)
                .unwrap_or_else(PoisonError::into_inner);
        }
        drop(open);
        self.left.fetch_add(1, Relaxed);
        Ok(())
    }
    fn blocks(&self) -> bool {
        true
    }
}

/// Handshakes that were given up while their checks go on. When the
/// checks of all have begun, or [`ENTRY`] has passed, all are dropped.
struct Stuck {
    gate: Arc<Gate>,
    /// Whose check had begun when they were dropped, who had failed, and who had
    /// done neither.
    entered: u64,
    refused: u64,
    waiting: u64,
    at_end: u64,
    late: u64,
    drained: u64,
    drain: Duration,
}

impl Stuck {
    fn start(
        runtime: &tokio::runtime::Runtime,
        identity: &Identity,
        options: &Options<'_>,
        setup: Setup,
        count: u64,
    ) -> Result<Self, Failure> {
        let gate = Arc::new(Gate {
            open: Mutex::new(false),
            opened: Condvar::new(),
            entered: AtomicU64::new(0),
            left: AtomicU64::new(0),
        });
        let mut stuck = Self {
            gate: Arc::clone(&gate),
            entered: 0,
            refused: 0,
            waiting: 0,
            at_end: 0,
            late: 0,
            drained: 0,
            drain: Duration::ZERO,
        };
        let verifier: Arc<dyn CertificateVerifier> = Arc::clone(&gate) as _;
        let ends = Ends::new(identity, options, setup.role, None, Some(verifier))?;
        let last_read = Arc::new(Mutex::new(Instant::now()));
        let refused = runtime.block_on(async {
            let refused = Arc::new(AtomicU64::new(0));
            let mut tasks = Vec::new();
            for _ in 0..count {
                let (own, io) = ends.sessions(&last_read)?;
                let refused = Arc::clone(&refused);
                tasks.push(tokio::spawn(async move {
                    let mut polls = 0;
                    match open(setup.driver, io, own, &mut polls).await {
                        Err(e) if no_check(&e) => {
                            refused.fetch_add(1, Relaxed);
                            Ok(())
                        }
                        Err(e) => Err(e),
                        Ok(_) => Err(io::Error::other("a check that hangs has ended")),
                    }
                }));
            }
            let deadline = Instant::now() + ENTRY;
            while gate.entered.load(Relaxed) + refused.load(Relaxed) < count
                && Instant::now() < deadline
            {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            for task in &tasks {
                task.abort();
            }
            for task in tasks {
                match task.await {
                    Ok(ended) => ended?,
                    Err(e) if e.is_cancelled() => {}
                    Err(e) => return Err(io::Error::other(e)),
                }
            }
            Ok::<_, io::Error>(refused.load(Relaxed))
        });
        stuck.refused = refused.map_err(failed)?;
        stuck.entered = gate.entered.load(Relaxed);
        stuck.waiting = count.saturating_sub(stuck.entered + stuck.refused);
        Ok(stuck)
    }

    /// After the window: lets the checks end, and waits until their threads have.
    fn end(&mut self, threads_before: u64) -> Outcome {
        let entered = self.gate.entered.load(Relaxed);
        self.at_end = entered - self.gate.left.load(Relaxed);
        self.late = entered - self.entered;
        let opened = Instant::now();
        self.gate.open();
        loop {
            let left = self.gate.left.load(Relaxed);
            self.drained = threads()?;
            self.drain = opened.elapsed();
            let over = left == self.gate.entered.load(Relaxed) && self.drained <= threads_before;
            if over || self.drain > DRAIN {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    fn put(&self, report: &mut Report) {
        report.measure(field::STUCK_AT_START, self.entered);
        report.measure(field::STUCK_REFUSED, self.refused);
        report.measure(field::STUCK_WAITING, self.waiting);
        report.measure(field::STUCK_AT_END, self.at_end);
        report.measure(field::STUCK_LATE, self.late);
        report.measure(field::THREADS_DRAINED, self.drained);
        report.measure(field::DRAIN_MS, millis(self.drain));
    }
}

impl Drop for Stuck {
    fn drop(&mut self) {
        // A run that failed must not leave them.
        self.gate.open();
    }
}

#[test]
fn tls_conflicting_choices_are_usage_errors() {
    let words = [
        "--driver",
        "blocking",
        "--side",
        "client",
        "--client-auth",
        "no",
        "--signer",
        "polled",
        "--verifier",
        "built-in",
        "--wait-us",
        "0",
        "--concurrent",
        "1",
        "--count",
        "1",
        "--abandoned",
        "0",
        "--root",
        "r",
        "--leaf",
        "l",
        "--key",
        "k",
        "--client-root",
        "r",
        "--client-leaf",
        "l",
        "--client-key",
        "k",
    ]
    .map(std::ffi::OsString::from);
    let mut args = Args::parse(&words).unwrap();
    let result = crate::plan::preflight("tls-connect", &mut args, &mut Report::default());
    assert!(result.unwrap_err().to_string().contains("a client signs"));
    assert_eq!(args.failure_code(), std::process::ExitCode::from(2));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sample_budget_includes_callbacks_and_merge() {
        let mut setup = Setup {
            driver: Driver::Blocking,
            role: Role::Server,
            signer: Signer::InProcess,
            blocks: false,
            wait: Duration::ZERO,
        };
        assert_eq!(setup.samples(1), 1);
        setup.blocks = true;
        assert_eq!(setup.samples(2), 4);
        setup.signer = Signer::Polled;
        assert_eq!(setup.samples(1), 3);
        assert_eq!(setup.samples(4), 6);
    }

    #[test]
    fn verifier_threads_count_once_per_group() {
        for _ in 0..2 {
            let checks = Checks::new();
            checks.count_thread();
            checks.count_thread();
            std::thread::scope(|scope| {
                scope.spawn(|| checks.count_thread());
            });
            assert_eq!(checks.threads.load(Relaxed), 2);
        }
    }

    #[test]
    fn percentiles_are_entries_of_the_list() {
        let list: Vec<_> = (1..=200).map(Duration::from_micros).collect();
        let at = |percent| straumr_bench::stats::quantile(&list, percent).map(Duration::as_micros);
        assert_eq!(
            (at(500), at(990), at(1000)),
            (Some(100), Some(198), Some(200))
        );
        assert_eq!(straumr_bench::stats::quantile::<Duration>(&[], 500), None);
    }
}
