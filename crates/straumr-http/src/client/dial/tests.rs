//! Callers that are kept and not polled, at each point where others wait for them.
use super::*;
use crate::{OriginHost, tuning::pool::OFFER_TIME};
use futures_lite::future::{block_on, poll_once};
use std::sync::atomic::AtomicUsize;
use straumr_base::time::Timeout;
use straumr_test_wait::{eventually, patience, paused, watched};
use tokio::{io::DuplexStream, sync::Semaphore};
use tokio_util::compat::TokioAsyncReadCompatExt;

mod crowd;
mod networks;

type Got = Result<(Reservation, bool)>;
type Caller = Pin<Box<dyn Future<Output = Got> + Send>>;

#[derive(Clone, Copy)]
enum Ends {
    Connects,
    Fails,
    Panics,
    /// As if a proxy had forwarded.
    Forwards,
}

/// Each dial ends when `go` lets it, in the way that is its turn in `ends`. The last holds
/// for all that follow.
struct Steps {
    go: Semaphore,
    ends: Vec<Ends>,
    dials: AtomicUsize,
    closes: Arc<AtomicUsize>,
    peers: std::sync::Mutex<Vec<DuplexStream>>,
    /// Called in the middle of a poll, once the dial may go on.
    during: std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// Called when the next connection is dropped, while it has its room.
    closing: std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>>,
    changes: straumr_dial::RouteChanges,
}

struct Io {
    inner: tokio_util::compat::Compat<DuplexStream>,
    closes: Arc<AtomicUsize>,
    closing: Option<Box<dyn FnOnce() + Send>>,
}
impl Drop for Io {
    fn drop(&mut self) {
        if let Some(closing) = self.closing.take() {
            closing();
        }
    }
}
impl AsyncRead for Io {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}
impl futures_lite::AsyncWrite for Io {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.closes.fetch_add(1, SeqCst);
        Pin::new(&mut self.inner).poll_close(cx)
    }
}

struct Prepared;
impl crate::ForwardRequest for Prepared {
    fn authorize(
        &mut self,
        _: &http::Method,
        _: &str,
    ) -> crate::ConnectResult<crate::PreparedForward> {
        Err(crate::ConnectError::new(crate::ConnectReason::Proxy))
    }
}

impl Connector for Steps {
    fn routes(&self, _: straumr_dial::RouteOrigin<'_>) -> Option<RouteSource<'_>> {
        Some(RouteSource::of_origin(&self.changes))
    }
    fn connect(&self, _: Target) -> Connect<'_> {
        let number = self.dials.fetch_add(1, SeqCst);
        let ends = self.ends[number.min(self.ends.len() - 1)];
        Box::pin(async move {
            self.go.acquire().await.unwrap().forget();
            let during = self.during.lock().unwrap().take();
            if let Some(during) = during {
                during();
                // It wakes itself in the poll that it goes on in.
                tokio::task::yield_now().await;
            }
            match ends {
                Ends::Fails => return Err(crate::ConnectError::new(crate::ConnectReason::Other)),
                Ends::Panics => {
                    std::panic::panic_any(straumr_test_wait::hostile::Payload::depth(2))
                }
                Ends::Connects | Ends::Forwards => {}
            }
            let (io, peer) = tokio::io::duplex(4096);
            self.peers.lock().unwrap().push(peer);
            let io = Io {
                inner: io.compat(),
                closes: Arc::clone(&self.closes),
                closing: self.closing.lock().unwrap().take(),
            };
            let mut transport = Transport::origin(io, HttpProtocol::Http2);
            if matches!(ends, Ends::Forwards) {
                transport = Transport::forward(
                    transport.into_parts().io,
                    crate::testing::forwards(|| Box::new(Prepared)),
                    Hop::Plain,
                );
            }
            Ok(transport)
        })
    }
}

fn acquiring(client: Client, host: &'static str, after: Option<Stamp>, total: Timeout) -> Caller {
    Box::pin(async move {
        let home = Home::current(Driver::Tokio).unwrap();
        let total = Cutoff::after(home.clock().unwrap(), total);
        let host = straumr_http_core::grammar::WebAuthority::parse(host).unwrap();
        let host = OriginHost::from_parts(straumr_http_core::Scheme::Http, host, "/").unwrap();
        let mut call = Connecting::new(host.url().origin());
        let route = Route::Configured(None);
        client
            .acquire(&host, &total, &home, route, after, &mut call)
            .await
            .map(|got| {
                let reused = got.place.progress().reused();
                (got.place, reused)
            })
            .map_err(|error| error.timed_out_in(call.stage()))
    })
}

struct Scene {
    steps: Arc<Steps>,
    client: Client,
}
impl Scene {
    /// One connection for each host and one request on it, so that nothing gets past a dial.
    fn new(ends: &[Ends]) -> Self {
        Self::with(ends, |_| {})
    }
    fn with(ends: &[Ends], change: impl FnOnce(&mut Config)) -> Self {
        let steps = Arc::new(Steps {
            go: Semaphore::new(0),
            ends: ends.to_vec(),
            dials: AtomicUsize::new(0),
            closes: Arc::default(),
            peers: std::sync::Mutex::default(),
            during: std::sync::Mutex::default(),
            closing: std::sync::Mutex::default(),
            changes: straumr_dial::RouteChanges::new(),
        });
        let mut cfg = Config {
            connector: straumr_base::Shared::new(Arc::<Steps>::clone(&steps)),
            protocol: ProtocolPolicy::Http2PriorKnowledgeOnHttp,
            max_connections_per_host: crate::ConnectionsPerHost::new(1).unwrap(),
            connect_timeout: Timeout::After(NonZeroDuration::new(Duration::from_secs(10)).unwrap()),
            ..Config::default()
        };
        cfg.limits.h2_streams(crate::StreamCount(1)).unwrap();
        change(&mut cfg);
        let client = Client::try_tokio(cfg).unwrap();
        Self { steps, client }
    }
    fn caller(&self) -> Caller {
        self.at("a.test", None, straumr_base::time::Timeout::Off)
    }
    fn at(&self, host: &'static str, after: Option<Stamp>, total: Timeout) -> Caller {
        acquiring(self.client.clone(), host, after, total)
    }
    /// Polled once and then no more, unless the test says so.
    async fn parked(&self) -> Caller {
        let mut caller = self.caller();
        assert!(poll_once(&mut caller).await.is_none());
        caller
    }
    fn go(&self) {
        self.steps.go.add_permits(1);
    }
    fn dials(&self) -> usize {
        self.steps.dials.load(SeqCst)
    }
}

async fn within(offers: u32, caller: impl Future<Output = Got>) -> Got {
    paused::within(OFFER_TIME * offers + OFFER_TIME / 2, caller)
        .await
        .expect("it waits for somebody who is not polled")
}
fn kind(got: Got) -> ErrorKind {
    got.err().expect("a failure").kind()
}

/// The one who dials is parked, whether its dial can go on before or after somebody waits.
/// There is room for no other connection.
#[tokio::test(start_paused = true)]
async fn a_dial_goes_on_without_its_caller() {
    for early in [true, false] {
        let scene = Scene::new(&[Ends::Connects]);
        let first = scene.parked().await;
        if early {
            scene.go();
        }
        let mut second = scene.parked().await;
        paused::pass(OFFER_TIME * 4).await;
        if !early {
            scene.go();
        }
        let (held, pooled) = within(1, &mut second).await.unwrap();
        assert!(pooled, "the dial was handed over");
        assert_eq!(scene.dials(), 1);
        drop(held);
        let (_held, pooled) = within(0, first).await.unwrap();
        assert!(pooled);
        assert_eq!(scene.dials(), 1);
    }
}

/// Its connection serves somebody else now, and there is room for no other. It is told so,
/// like anybody who comes then.
#[tokio::test(start_paused = true)]
async fn who_left_its_dial_to_others_has_no_claim_on_the_connection() {
    let scene = Scene::new(&[Ends::Connects]);
    let first = scene.parked().await;
    let second = scene.parked().await;
    scene.go();
    let _held = within(1, second).await.unwrap();
    let full = ErrorKind::PoolFull(crate::PoolLimit::ConnectionsPerHost);
    assert_eq!(kind(within(0, first).await), full);
}

/// The wake comes in the middle of a poll by the caller, and the attendant looks before that
/// poll is over. The caller does not come again.
#[test]
fn a_wake_during_the_last_poll_is_heard() {
    watched(patience(), || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        let home = Home::Runtime(runtime.handle().clone());
        let pool = Pool::new(&Config::default(), ClientPurpose::Application);
        let key = Arc::new(Url::parse("http://a.test/").unwrap().origin());
        let end = Cutoff::after(home.clock().unwrap(), Timeout::Off);
        let checkout = || {
            pool.checkout(
                HttpProtocol::Http2,
                Way::Recorded(Arc::clone(&key), home.clone(), RoutePartition::Shared),
                Network::default(),
                None,
                &end,
            )
        };
        let Ok(Checkout::Dial(ticket)) = block_on(checkout()) else {
            panic!()
        };
        let gate = Arc::clone(ticket.gate().unwrap());
        // It has been polled, and is called for whatever comes now.
        let attended = move || eventually("the attendant", || gate.is_attended());
        let (tasks, looks) = (runtime.handle().clone(), attended.clone());
        let mut polls = 0;
        let work = std::future::poll_fn(move |cx| {
            polls += 1;
            if polls == 2 {
                cx.waker().wake_by_ref();
                looks();
                // It may still be on its way to the dial. The runtime has one thread, so the
                // next task comes after that.
                let (told, behind) = std::sync::mpsc::channel();
                tasks.spawn(async move { told.send(()).unwrap() });
                behind.recv_timeout(patience()).unwrap();
            }
            if polls < 3 {
                return Poll::Pending;
            }
            let io = futures_lite::io::Cursor::new(Vec::new());
            Poll::Ready(Ok(Transport::origin(io, HttpProtocol::Http2)))
        });
        let mut dialing = Dialing::new(ticket, &end, work);
        let mut dial = || block_on(poll_once(std::future::poll_fn(|cx| dialing.poll(cx))));
        assert!(dial().is_none());
        std::thread::scope(|scope| {
            let second = scope.spawn(|| runtime.block_on(checkout()));
            attended();
            assert!(dial().is_none());
            let second = second.join().unwrap();
            assert!(matches!(second, Ok(Checkout::Dialed(..))));
        });
    });
}

/// The attendant got the slot for it and let the connector begin.
#[tokio::test(start_paused = true)]
async fn a_total_timeout_says_how_far_the_dial_came_without_its_caller() {
    let scene = Scene::with(&[Ends::Connects], |cfg| {
        cfg.limits.connections = crate::ConnectionCount::new(1).unwrap();
    });
    scene.go();
    drop(
        scene
            .at("b.test", None, straumr_base::time::Timeout::Off)
            .await
            .unwrap(),
    );
    let request = Request::get("http://a.test/")
        .timeout(Timeout::After(Duration::from_secs(1)))
        .build()
        .unwrap();
    let mut first = Box::pin(scene.client.send(request));
    assert!(poll_once(&mut first).await.is_none());
    let mut second = scene.parked().await;
    let waited = paused::within(OFFER_TIME * 4, &mut second);
    assert!(waited.await.is_err());
    assert_eq!(scene.dials(), 2);
    tokio::time::advance(Duration::from_secs(1)).await;
    let error = first.await.err().unwrap();
    assert_eq!(error.kind(), ErrorKind::TotalTimeout);
    assert_eq!(error.connect_stage(), Some(ConnectStage::Connector));
    assert!(error.connection().is_some(), "that of its dial");
}

/// A connector that is not ready is left alone, however long it takes.
#[tokio::test(start_paused = true)]
async fn a_dial_that_waits_for_its_peer_is_not_overtaken() {
    let scene = Scene::with(&[Ends::Connects], |cfg| {
        cfg.max_connections_per_host = crate::ConnectionsPerHost::new(9).unwrap();
    });
    let mut first = scene.parked().await;
    let mut second = scene.parked().await;
    paused::pass(Duration::from_secs(5)).await;
    assert!(poll_once(&mut second).await.is_none());
    assert_eq!(scene.dials(), 1);
    scene.go();
    let (_held, pooled) = within(0, &mut first).await.unwrap();
    assert!(!pooled);
}

/// A lets go, C is there before B has run, and then C lets go too.
#[tokio::test(start_paused = true)]
async fn a_turn_that_is_not_taken_goes_to_the_next() {
    let scene = Scene::with(&[Ends::Connects], |cfg| {
        cfg.limits.h2_streams(crate::StreamCount(9)).unwrap();
    });
    let first = scene.parked().await;
    let parked = [scene.parked().await, scene.parked().await];
    let mut last = scene.parked().await;
    drop(first);
    let newcomer = scene.parked().await;
    assert_eq!(scene.dials(), 1, "the turn is offered to somebody");
    scene.go();
    let (_held, pooled) = within(2, &mut last).await.unwrap();
    assert!(!pooled);
    for caller in parked.into_iter().chain([newcomer]) {
        let (_held, pooled) = within(0, caller).await.unwrap();
        assert!(pooled);
    }
    assert_eq!(scene.dials(), 2);
}

#[tokio::test(start_paused = true)]
async fn who_loses_its_turn_keeps_its_order() {
    let scene = Scene::new(&[Ends::Connects]);
    let first = scene.parked().await;
    let mut second = scene.parked().await;
    let _third = scene.parked().await;
    let mut fourth = scene.parked().await;
    drop(first);
    // The second has let it go by, and it is the third's now, which does the same.
    paused::pass(OFFER_TIME * 3 / 2).await;
    assert!(poll_once(&mut second).await.is_none());
    assert_eq!(scene.dials(), 1);
    paused::pass(OFFER_TIME).await;
    assert!(poll_once(&mut fourth).await.is_none());
    assert_eq!(scene.dials(), 1);
    assert!(poll_once(&mut second).await.is_none());
    assert_eq!(scene.dials(), 2);
}

/// The only slot is that of a connection which is on its way out.
#[tokio::test(start_paused = true)]
async fn a_wait_for_a_slot_goes_on_without_its_caller() {
    let scene = Scene::with(&[Ends::Connects], |cfg| {
        cfg.limits.connections = crate::ConnectionCount::new(1).unwrap();
    });
    scene.go();
    drop(
        scene
            .at("b.test", None, straumr_base::time::Timeout::Off)
            .await
            .unwrap(),
    );
    let _first = scene.parked().await;
    assert_eq!(scene.dials(), 1);
    let second = scene.parked().await;
    scene.go();
    within(2, second).await.unwrap();
    assert_eq!(scene.dials(), 2);
}

#[tokio::test(start_paused = true)]
async fn a_dial_ends_with_the_time_of_its_caller_though_nobody_polls_that() {
    let scene = Scene::new(&[Ends::Connects]);
    let mut first = scene.at("a.test", None, Timeout::After(Duration::from_secs(1)));
    assert!(poll_once(&mut first).await.is_none());
    let mut second = scene.parked().await;
    // Before the time of the first is up, and then past it.
    let early = paused::within(Duration::from_millis(999), &mut second);
    assert!(early.await.is_err());
    assert_eq!(scene.dials(), 1);
    let late = paused::within(OFFER_TIME * 2, &mut second);
    assert!(late.await.is_err());
    assert_eq!(scene.dials(), 2, "the second caller dials for itself");
    scene.go();
    within(0, second).await.unwrap();
    let error = first.await.err().unwrap();
    assert_eq!(error.kind(), ErrorKind::TotalTimeout);
}

#[tokio::test(start_paused = true)]
async fn a_failure_reaches_all_whoever_is_polled() {
    let scene = Scene::new(&[Ends::Fails]);
    let first = scene.parked().await;
    let second = scene.parked().await;
    let third = scene.parked().await;
    scene.go();
    assert_eq!(kind(within(1, third).await), ErrorKind::Connect);
    assert_eq!(scene.dials(), 1);
    for caller in [second, first] {
        assert_eq!(kind(within(0, caller).await), ErrorKind::Connect);
    }
    assert_eq!(scene.dials(), 1);
}

/// It stays with the caller whose dial it was, or goes with it.
#[tokio::test(start_paused = true)]
async fn a_connector_that_panics_without_its_caller_costs_nobody_else_the_turn() {
    for stays in [true, false] {
        let scene = Scene::new(&[Ends::Panics, Ends::Connects]);
        let first = scene.parked().await;
        let second = scene.parked().await;
        scene.steps.go.add_permits(2);
        within(1, second).await.unwrap();
        assert_eq!(scene.dials(), 2);
        if stays {
            let first = tokio::spawn(first).await;
            straumr_base::panics::discard(first.err().unwrap().into_panic());
        }
    }
}

/// It has nothing yet that is for one request alone.
#[tokio::test(start_paused = true)]
async fn a_forward_connection_is_handed_over() {
    let scene = Scene::new(&[Ends::Forwards]);
    let first = scene.parked().await;
    let second = scene.parked().await;
    scene.go();
    let (held, pooled) = within(1, second).await.unwrap();
    assert!(pooled);
    drop(held);
    let (_held, pooled) = within(0, first).await.unwrap();
    assert!(pooled);
    assert_eq!(scene.dials(), 1);
}

/// The first is dropped, or polled again, by the very work that somebody else polls for it.
#[tokio::test(start_paused = true)]
async fn a_caller_can_go_or_come_back_during_the_poll_in_its_place() {
    for goes in [true, false] {
        let scene = Scene::with(&[Ends::Connects], |cfg| {
            cfg.limits.h2_streams(crate::StreamCount(9)).unwrap();
        });
        let first = Arc::new(std::sync::Mutex::new(Some(scene.parked().await)));
        let second = scene.parked().await;
        let kept = Arc::clone(&first);
        *scene.steps.during.lock().unwrap() = Some(Box::new(move || {
            let caller = kept.lock().unwrap().take();
            let Some(mut caller) = caller.filter(|_| !goes) else {
                return;
            };
            let polled = caller
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()));
            assert!(polled.is_pending(), "its work is out");
            *kept.lock().unwrap() = Some(caller);
        }));
        scene.steps.go.add_permits(2);
        within(2, second).await.unwrap();
        let first = first.lock().unwrap().take();
        assert_eq!(first.is_none(), goes);
        if let Some(first) = first {
            within(1, first).await.unwrap();
        }
        assert_eq!(scene.dials(), if goes { 2 } else { 1 });
    }
}

/// Everybody is parked. Its room is there for others after a moment, and it is not taken for
/// new by one who comes back later.
#[tokio::test(start_paused = true)]
async fn what_nobody_takes_over_is_not_kept() {
    let scene = Scene::with(&[Ends::Connects], |cfg| {
        cfg.limits.connections = crate::ConnectionCount::new(1).unwrap();
    });
    let _first = scene.parked().await;
    let mut second = scene.parked().await;
    scene.go();
    paused::pass(OFFER_TIME * 4).await;
    let other = || scene.at("b.test", None, straumr_base::time::Timeout::Off);
    let full = ErrorKind::PoolFull(crate::PoolLimit::Connections);
    assert_eq!(kind(other().await), full);
    assert_eq!(scene.steps.closes.load(SeqCst), 0);
    paused::pass(HANDOVER_TIME).await;
    assert_eq!(scene.steps.closes.load(SeqCst), 1);
    let mut elsewhere = other();
    assert!(poll_once(&mut elsewhere).await.is_none());
    assert_eq!(scene.dials(), 2);
    drop(elsewhere);
    assert!(poll_once(&mut second).await.is_none());
    assert_eq!(scene.dials(), 3);
}

/// What was dialled before a connection was lost can be as dead as that one.
#[tokio::test(start_paused = true)]
async fn a_second_attempt_takes_over_nothing_from_before_the_loss() {
    for lost_before in [true, false] {
        let scene = Scene::new(&[Ends::Connects]);
        let _first = scene.parked().await;
        let _second = scene.parked().await;
        let mut after = scene.client.pool.lost();
        scene.go();
        paused::pass(OFFER_TIME * 4).await;
        if !lost_before {
            after = scene.client.pool.lost();
        }
        let mut again = scene.at("a.test", Some(after), straumr_base::time::Timeout::Off);
        assert_eq!(poll_once(&mut again).await.is_some(), lost_before);
        assert_eq!(scene.dials(), if lost_before { 1 } else { 2 });
    }
}

#[tokio::test(start_paused = true)]
async fn the_last_to_leave_closes_what_nobody_took_over() {
    use tokio::io::AsyncReadExt;
    let scene = Scene::new(&[Ends::Connects]);
    let callers = [scene.parked().await, scene.parked().await];
    scene.go();
    paused::pass(OFFER_TIME * 4).await;
    let mut peer = scene.steps.peers.lock().unwrap().pop().unwrap();
    assert!(poll_once(peer.read(&mut [0])).await.is_none());
    drop(callers);
    assert_eq!(poll_once(peer.read(&mut [0])).await.unwrap().unwrap(), 0);
}

/// Somebody comes while it is being dropped, and its room is not free before that is done.
#[tokio::test(start_paused = true)]
async fn who_comes_as_the_last_one_leaves_waits_for_the_room() {
    let scene = Scene::new(&[Ends::Connects]);
    let came = Arc::new(std::sync::Mutex::new(None));
    let mut newcomer = scene.caller();
    let slot = Arc::clone(&came);
    *scene.steps.closing.lock().unwrap() = Some(Box::new(move || {
        let polled = newcomer
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()));
        *slot.lock().unwrap() = Some((newcomer, polled.map(|got| got.err().map(|e| e.kind()))));
    }));
    let callers = [scene.parked().await, scene.parked().await];
    scene.go();
    paused::pass(OFFER_TIME * 4).await;
    drop(callers);
    let (newcomer, polled) = came.lock().unwrap().take().unwrap();
    assert_eq!(polled, Poll::Pending);
    scene.go();
    within(0, newcomer).await.unwrap();
    assert_eq!(scene.dials(), 2);
}

/// One that lost its turn still means this gate and these connections, so they stay.
#[tokio::test(start_paused = true)]
async fn an_origin_stays_while_anybody_waits_there() {
    let scene = Scene::with(&[Ends::Connects], |cfg| {
        cfg.limits.origins = crate::OriginCount::new(1).unwrap();
    });
    let first = scene.parked().await;
    let parked = [scene.parked().await, scene.parked().await];
    drop(first);
    paused::pass(OFFER_TIME * 4).await;
    let other = || scene.at("b.test", None, straumr_base::time::Timeout::Off);
    let full = ErrorKind::PoolFull(crate::PoolLimit::Origins);
    assert_eq!(kind(other().await), full);
    drop(parked);
    assert!(poll_once(other()).await.is_none());
}

/// Those who wait are told, and wait for no task that will never run.
#[test]
fn a_runtime_that_is_gone_strands_nobody() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    let home = Home::Runtime(runtime.handle().clone());
    let clock = straumr_test_support::HandClock::new();
    let pool = Pool::new(&Config::default(), ClientPurpose::Application);
    let key = Arc::new(Url::parse("http://a.test/").unwrap().origin());
    let end = Cutoff::after(clock.handle(), Timeout::Off);
    let checkout = || {
        let shared = RoutePartition::Shared;
        Box::pin(pool.checkout(
            HttpProtocol::Http2,
            Way::Recorded(Arc::clone(&key), home.clone(), shared),
            Network::default(),
            None,
            &end,
        ))
    };
    let Ok(Checkout::Dial(ticket)) = block_on(checkout()) else {
        panic!()
    };
    // The runtime goes while the caller is in the middle of a poll.
    let mut runtime = Some(runtime);
    let mut polls = 0;
    let work = std::future::poll_fn(move |_| {
        polls += 1;
        if polls == 2 {
            drop(runtime.take());
        }
        Poll::Pending
    });
    let mut dialing = Dialing::new(ticket, &end, work);
    let mut dial = || block_on(poll_once(std::future::poll_fn(|cx| dialing.poll(cx))));
    assert!(dial().is_none());
    let mut before = checkout();
    assert!(block_on(poll_once(&mut before)).is_none());
    assert!(dial().is_none());
    let gone = ErrorKind::Local(crate::LocalKind::Task);
    assert_eq!(block_on(before).err().unwrap().kind(), gone);
    assert_eq!(dial().unwrap().err().unwrap().kind(), gone);
    // And one that comes only now, to a task that is refused at once.
    let Ok(Checkout::Dial(ticket)) = block_on(checkout()) else {
        panic!()
    };
    assert_eq!(block_on(checkout()).err().unwrap().kind(), gone);
    // Nor does the dial begin that nobody would see to.
    let mut late = Dialing::new(ticket, &end, async { panic!("it begins") });
    let ended = block_on(poll_once(std::future::poll_fn(|cx| late.poll(cx))));
    assert_eq!(ended.unwrap().err().unwrap().kind(), gone);
}
