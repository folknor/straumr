//! Dialling, and the one socket type over both reactors.
use crate::Cutoff;
use futures_lite::{AsyncRead, AsyncWrite, FutureExt};
mod connect;
mod options;
#[cfg(feature = "blocking")]
mod reactor;
pub(crate) mod tuning;
#[cfg(all(unix, feature = "blocking"))]
mod unix;
pub use connect::{DialError, DialWait, DialWaitObserver};
#[cfg(all(unix, feature = "high-level-client"))]
pub(crate) use connect::{connect_unix, unix_address};
pub use options::{DialContext, DialOptions, Resolve, Resolver, known_addresses, known_host};
#[cfg(feature = "blocking")]
pub use reactor::{AsyncIoStream, SharedSocket};
use tuning::{ANSWERS, LIVE, STARTS};
pub use tuning::{DEFAULT_ATTEMPT_DELAY, DEFAULT_CONNECT_TIMEOUT, DEFAULT_TCP_KEEPALIVE, DnsPool};
#[cfg(all(unix, feature = "blocking"))]
pub use unix::AsyncIoUnixStream;

use std::{
    future::Future,
    io,
    net::SocketAddr,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use straumr_diagnostics::ClientConnection;
use straumr_time::Alarm;

/// Which reactor sockets belong to. There is no default: that would depend on the features
/// that other crates in the build enable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Driver {
    #[cfg(feature = "blocking")]
    Blocking,
    #[cfg(feature = "tokio")]
    Tokio,
}
pub enum Socket {
    #[cfg(feature = "blocking")]
    AsyncIo(AsyncIoStream),
    #[cfg(feature = "tokio")]
    Tokio(tokio_util::compat::Compat<tokio::net::TcpStream>),
}
impl std::fmt::Debug for Socket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Socket(..)")
    }
}

macro_rules! each {
    ($socket:expr, $cx:expr, $s:ident => $do:expr) => {
        match $socket.get_mut() {
            #[cfg(feature = "blocking")]
            Socket::AsyncIo($s) => $do,
            #[cfg(feature = "tokio")]
            Socket::Tokio($s) => straumr_time::poll_stream($do, $cx),
        }
    };
}
impl AsyncRead for Socket {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        each!(self, cx, s => Pin::new(s).poll_read(cx, buf))
    }
}
impl AsyncWrite for Socket {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        each!(self, cx, s => Pin::new(s).poll_write(cx, buf))
            .map_err(straumr_time::sockets::write_failed)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        each!(self, cx, s => Pin::new(s).poll_flush(cx))
    }
    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        each!(self, cx, s => Pin::new(s).poll_close(cx))
    }
}
impl Socket {
    /// Remove the socket from its reactor and return it in blocking mode.
    pub fn into_std(self) -> io::Result<std::net::TcpStream> {
        let socket = match self {
            #[cfg(feature = "blocking")]
            Self::AsyncIo(s) => s.into_std()?,
            #[cfg(feature = "tokio")]
            Self::Tokio(s) => s.into_inner().into_std()?,
        };
        socket.set_nonblocking(false)?;
        Ok(socket)
    }
}

impl DnsPool {
    /// Asks the system, and returns what it says, also if that is nothing.
    async fn lookup(
        &self,
        connection: ClientConnection,
        host: &str,
        port: u16,
        observer: &DialWaitObserver,
    ) -> Result<Vec<SocketAddr>, DialError> {
        // The OS resolver is synchronous. The place goes with the
        // work, so cancelling its waiter cannot admit another lookup
        // until the OS call has actually returned.
        // The network is waited on only once a thread makes that
        // call: until then the wait is on this side.
        observer.on(DialWait::Local);
        let place = self
            .0
            .take_reporting(|| {
                straumr_diagnostics::report!(straumr_diagnostics::Event::HttpLookupQueued {
                    connection
                });
            })
            .await
            .map_err(connect::local(
                straumr_diagnostics::SocketOperation::LookupAdmission,
            ))?;
        let host = host.to_owned();
        Self::ask(place, observer.clone(), move || ask_system(&host, port)).await
    }

    async fn ask(
        place: crate::offload::Place,
        observer: DialWaitObserver,
        lookup: impl FnOnce() -> io::Result<Vec<SocketAddr>> + Send + 'static,
    ) -> Result<Vec<SocketAddr>, DialError> {
        use std::sync::Arc;
        let waiting = Arc::new(());
        let waiter = Arc::downgrade(&waiting);
        let ask = move || {
            if waiter.strong_count() == 0 {
                return Err(io::ErrorKind::Interrupted.into());
            }
            observer.on(DialWait::Resolver);
            // The callback may have blocked through cancellation. Upgrading
            // commits to the OS call, which keeps its place until it returns.
            let _started = waiter.upgrade().ok_or(io::ErrorKind::Interrupted)?;
            lookup()
        };
        let result = crate::offload::run(place, ask, |_| ()).await;
        drop(waiting);
        result
            .map_err(connect::local(
                straumr_diagnostics::SocketOperation::LookupWorker,
            ))?
            .map_err(DialError::lookup)
    }
}
/// What the system says of a name, or what it was short of.
///
/// On Unix the standard library drops the code of a lookup that failed. The code would
/// not do either: glibc says of a process that may open nothing more that the name does not
/// exist, since it could not read its settings or ask anybody. What was refused is still in
/// `errno` then, as it is after a failed allocation. POSIX gives that a meaning only for
/// `EAI_SYSTEM`, so this is evidence and no promise. It is enough: a shortage that is taken
/// for a missing name marks a proxy as down and sends the request another way, while a missing
/// name that is taken for a shortage costs one request that no other route is tried.
fn ask_system(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    use std::net::ToSocketAddrs;
    // Whoever ran on this thread before can have left anything there.
    #[cfg(unix)]
    errno::set_errno(errno::Errno(0));
    let found = (host, port).to_socket_addrs();
    #[cfg(unix)]
    let found = found.map_err(|said| short_of(said, io::Error::last_os_error()));
    found.and_then(|answers| {
        let list: Vec<_> = answers.take(ANSWERS + 1).collect();
        if list.len() > ANSWERS {
            Err(excess().into())
        } else {
            Ok(list)
        }
    })
}

/// Evidence of local resource exhaustion alongside a resolver failure.
/// The OS code is a hint left by the resolver, not a guaranteed diagnosis.
#[cfg(unix)]
pub struct ResolverShortage {
    pub resolver: io::Error,
    pub shortage: io::Error,
}
#[cfg(unix)]
impl std::fmt::Debug for ResolverShortage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolverShortage")
            .field("resolver", &self.resolver.kind())
            .field("code", &self.shortage.raw_os_error())
            .finish()
    }
}
#[cfg(unix)]
impl std::fmt::Display for ResolverShortage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("resolver failed with evidence of a local resource shortage")
    }
}
#[cfg(unix)]
impl std::error::Error for ResolverShortage {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.resolver)
    }
}

/// The shortage, unless the error is one of the system already.
#[cfg(unix)]
fn short_of(said: io::Error, left: io::Error) -> io::Error {
    if said.raw_os_error().is_none() && straumr_time::tcp::exhausted(&left) {
        DialError::Local(io::Error::new(
            left.kind(),
            ResolverShortage {
                resolver: said,
                shortage: left,
            },
        ))
        .into()
    } else {
        said
    }
}

fn excess() -> DialError {
    DialError::Local(io::ErrorKind::QuotaExceeded.into())
}

/// A nonempty DNS answer or list supplied to an address-only dial.
#[derive(Clone, Debug)]
pub struct Addresses(Vec<SocketAddr>);
impl TryFrom<Vec<SocketAddr>> for Addresses {
    type Error = DialError;
    fn try_from(mut list: Vec<SocketAddr>) -> Result<Self, DialError> {
        if list.len() > ANSWERS {
            return Err(excess());
        }
        let mut unique = std::collections::BTreeSet::new();
        list.retain(|addr| unique.insert(*addr));
        if list.is_empty() {
            Err(DialError::Unreachable(io::ErrorKind::NotFound.into()))
        } else {
            Ok(Self(list))
        }
    }
}
impl Addresses {
    pub fn into_vec(self) -> Vec<SocketAddr> {
        self.0
    }
}

/// Alternate the address families, starting with that of the first.
fn interleave(list: Vec<SocketAddr>) -> Vec<SocketAddr> {
    let v6 = list.first().is_some_and(SocketAddr::is_ipv6);
    let (a, b): (Vec<_>, Vec<_>) = list.into_iter().partition(|a| a.is_ipv6() == v6);
    let (mut a, mut b) = (a.into_iter(), b.into_iter());
    let mut out = Vec::new();
    loop {
        let pair = (a.next(), b.next());
        if pair == (None, None) {
            return out;
        }
        out.extend(pair.0);
        out.extend(pair.1);
    }
}
type Attempt<T> = Pin<Box<dyn Future<Output = Result<T, DialError>> + Send>>;

#[derive(Clone, Copy)]
enum Window<'a> {
    Start(&'a Cutoff),
    Complete(&'a Cutoff),
}

#[derive(Default)]
struct Failures(Option<DialError>);
impl Failures {
    fn local(&self) -> bool {
        matches!(self.0, Some(DialError::Local(_)))
    }
    fn add(&mut self, error: DialError, observer: &DialWaitObserver) {
        let was_local = self.local();
        self.0 = Some(match self.0.take() {
            Some(first) => first.or(error),
            None => error,
        });
        if !was_local && self.local() {
            observer.on(DialWait::Local);
        }
    }
}

#[derive(Clone, Copy)]
struct AddressAttempt {
    connection: ClientConnection,
    race: std::num::NonZeroU64,
    attempt: usize,
}

async fn race<T>(
    connection: ClientConnection,
    list: Addresses,
    delay: Duration,
    window: Window<'_>,
    observer: &DialWaitObserver,
    connect: impl Fn(SocketAddr, AddressAttempt) -> Attempt<T>,
) -> Result<T, DialError> {
    static LAST: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let race = straumr_diagnostics::allocate(&LAST);
    let mut waiting = interleave(list.into_vec()).into_iter();
    let mut running: Vec<Attempt<T>> = Vec::new();
    let mut stagger: Option<Alarm> = None;
    let mut started = 0usize;
    let mut failed = Failures::default();
    let (Window::Start(cutoff) | Window::Complete(cutoff)) = window;
    let mut deferred = 1;
    let work = std::future::poll_fn(|cx| {
        // Each failure admits a replacement, including when several
        // attempts complete in the same poll. Poll each live attempt once.
        let mut starts = std::mem::take(&mut deferred);
        let mut budget = STARTS;
        let mut i = 0;
        while i < running.len() {
            match running[i].poll(cx) {
                Poll::Ready(Ok(socket)) => return Poll::Ready(Ok(socket)),
                Poll::Ready(Err(e)) => {
                    failed.add(e, observer);
                    starts += 1;
                    drop(running.remove(i));
                }
                Poll::Pending => i += 1,
            }
        }
        loop {
            if budget == 0 && waiting.len() > 0 {
                deferred = starts;
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            let staggered = starts == 0;
            if staggered {
                if stagger.as_mut().is_none_or(|s| s.poll(cx).is_pending()) {
                    return Poll::Pending;
                }
            } else {
                starts -= 1;
            }
            stagger = None;
            if waiting.len() > 0 && cutoff.expired() {
                waiting = Vec::new().into_iter();
                failed.add(DialError::Expired, observer);
            }
            if let Some(addr) = waiting.next() {
                budget -= 1;
                if running.len() == LIVE {
                    // The oldest still had no answer at this stagger. Preserve the
                    // uncertainty even if every subsequent address refuses.
                    drop(running.remove(0));
                    failed.add(DialError::Silent(io::ErrorKind::TimedOut.into()), observer);
                }
                // The first poll is what dials, so nothing comes in between,
                // the caller's own code least of all.
                let mut attempt = connect(
                    addr,
                    AddressAttempt {
                        connection,
                        race,
                        attempt: started + 1,
                    },
                );
                let dialled = attempt.poll(cx);
                started += 1;
                let first = started == 1;
                if !first {
                    straumr_diagnostics::report!(
                        straumr_diagnostics::Event::HttpAlternateAddress {
                            connection,
                            race,
                            attempt: started,
                            ipv6: addr.is_ipv6(),
                            staggered
                        }
                    );
                }
                let all_tried = waiting.len() == 0;
                if (first || all_tried) && !failed.local() {
                    observer.on(DialWait::Peer { all_tried });
                }
                match dialled {
                    Poll::Ready(Ok(socket)) => return Poll::Ready(Ok(socket)),
                    Poll::Ready(Err(e)) => {
                        failed.add(e, observer);
                        starts += 1;
                    }
                    Poll::Pending => running.push(attempt),
                }
                // Nothing to start after the last one, so nothing to wake for.
                if starts == 0 && waiting.len() > 0 {
                    let clock = std::sync::Arc::clone(cutoff.clock());
                    stagger = Some(Cutoff::after(clock, delay).alarm());
                }
            } else {
                if !running.is_empty() {
                    return Poll::Pending;
                }
                return Poll::Ready(Err(failed
                    .0
                    .take()
                    .expect("a nonempty race exhausted its addresses without success")));
            }
        }
    });
    match window {
        Window::Start(_) => work.await,
        Window::Complete(_) => match cutoff.race(work, DialError::Expired).await {
            Err(DialError::Expired) if failed.local() => Err(failed.0.unwrap()),
            result => result,
        },
    }
}

#[cfg(all(test, feature = "blocking"))]
mod tests {
    use super::*;
    use crate::Clock;
    use std::{net::TcpListener, sync::Arc};

    fn connection() -> ClientConnection {
        ClientConnection::next(crate::ClientPurpose::Application)
    }
    fn long() -> Cutoff {
        Cutoff::after(Driver::Blocking.clock(), Duration::from_secs(60))
    }

    /// A connect that is still under way is not one that succeeded, which
    /// Windows makes easy to confuse.
    #[test]
    fn a_dead_address_gives_way() {
        straumr_test_support::watched(straumr_test_support::patience(), || {
            let live = TcpListener::bind("127.0.0.1:0").unwrap();
            let closed = straumr_test_support::ClosedPort::new();
            let dead = closed.address();
            let live = live.local_addr().unwrap();
            futures_lite::future::block_on(async {
                let observer = DialWaitObserver::default();
                // Only failure can start the next attempt.
                let context = DialContext::new(DialOptions {
                    attempt_delay: Duration::MAX,
                    ..DialOptions::default()
                });
                let s = context
                    .dial(vec![dead, live], Driver::Blocking, &long(), &observer)
                    .await
                    .unwrap();
                assert_eq!(s.into_std().unwrap().peer_addr().unwrap(), live);
                for (list, kind) in [
                    (vec![dead], io::ErrorKind::ConnectionRefused),
                    (vec![], io::ErrorKind::NotFound),
                ] {
                    let error = context
                        .dial(list, Driver::Blocking, &long(), &observer)
                        .await
                        .unwrap_err();
                    assert!(
                        matches!(&error, DialError::Unreachable(e) if e.kind() == kind),
                        "{error:?}"
                    );
                }
            });
        });
        let a = |s: &str| s.parse().unwrap();
        assert_eq!(
            interleave(vec![
                a("[::1]:1"),
                a("[::2]:1"),
                a("1.1.1.1:1"),
                a("[::3]:1")
            ]),
            [a("[::1]:1"), a("1.1.1.1:1"), a("[::2]:1"), a("[::3]:1")]
        );
    }
    /// Which failure a race without a winner reports, and what a deadline
    /// that cut it short would have interrupted.
    #[test]
    fn a_local_failure_outlives_the_race_it_happened_in() {
        use futures_lite::future::{block_on, pending, poll_once, ready};
        use std::sync::Mutex;
        #[derive(Clone, Copy)]
        enum Do {
            Local,
            NoRoute,
            Refuse,
            /// The system gives up on it.
            Silence,
            Stall,
            Win,
        }
        use Do::*;
        let run = |steps: &'static [Do]| {
            let heard = Arc::new(Mutex::new(Vec::new()));
            let log = Arc::clone(&heard);
            let observer = DialWaitObserver::new(move |w| log.lock().unwrap().push(w));
            let list = (0..steps.len())
                .map(|i| SocketAddr::from(([127, 0, 0, 1], u16::try_from(i).unwrap())))
                .collect::<Vec<_>>();
            let connect = |addr: SocketAddr, _| -> Attempt<()> {
                let e = || io::Error::other(addr.to_string());
                match steps[usize::from(addr.port())] {
                    Local => Box::pin(ready(Err(DialError::Local(e())))),
                    NoRoute => Box::pin(ready(Err(DialError::NoRoute(e())))),
                    Refuse => Box::pin(ready(Err(DialError::Unreachable(e())))),
                    Silence => Box::pin(ready(Err(DialError::Silent(e())))),
                    Stall => Box::pin(pending()),
                    Win => Box::pin(ready(Ok(()))),
                }
            };
            let delay = Duration::from_secs(60);
            let result = block_on(poll_once(race(
                connection(),
                Addresses::try_from(list).unwrap(),
                delay,
                Window::Start(&long()),
                &observer,
                connect,
            )));
            let heard = heard.lock().unwrap();
            let local = heard.iter().filter(|&&w| w == DialWait::Local).count();
            assert!(local <= 1, "{heard:?}");
            (result, *heard.last().unwrap())
        };
        const ALL: DialWait = DialWait::Peer { all_tried: true };
        const SOME: DialWait = DialWait::Peer { all_tried: false };
        for steps in [
            &[Local, Refuse][..],
            &[Local, Refuse, Local],
            &[Refuse, Local],
            &[NoRoute, Local],
            &[Silence, Local],
            &[Local, Silence],
        ] {
            assert!(matches!(
                run(steps),
                (Some(Err(DialError::Local(_))), DialWait::Local)
            ));
        }
        for steps in [&[NoRoute, Refuse][..], &[Refuse, NoRoute]] {
            assert!(matches!(
                run(steps),
                (Some(Err(DialError::Unreachable(_))), ALL)
            ));
        }
        // One that refused does not speak for one that said nothing.
        for steps in [
            &[Silence][..],
            &[Silence, Refuse],
            &[Refuse, Silence],
            &[Silence, NoRoute],
            &[NoRoute, Refuse, Silence, Refuse],
        ] {
            assert!(matches!(run(steps), (Some(Err(DialError::Silent(_))), ALL)));
        }
        assert!(matches!(run(&[Silence, Win]), (Some(Ok(())), _)));
        assert!(matches!(
            run(&[NoRoute, NoRoute]),
            (Some(Err(DialError::NoRoute(_))), ALL)
        ));
        for steps in [&[Local, Stall][..], &[Refuse, Local, Stall]] {
            assert!(matches!(run(steps), (None, DialWait::Local)));
        }
        for steps in [&[Stall][..], &[Refuse, Stall]] {
            assert!(matches!(run(steps), (None, ALL)));
        }
        // The next address waits for its turn.
        for steps in [&[Stall, Win][..], &[Refuse, Stall, Win]] {
            assert!(matches!(run(steps), (None, SOME)));
        }
        assert!(matches!(run(&[Local, Win]), (Some(Ok(())), _)));
    }

    /// The clock runs out by itself: each reading takes a second.
    #[test]
    fn no_address_is_tried_without_time_for_it() {
        use futures_lite::future::{block_on, poll_once};
        use std::sync::Mutex;
        use straumr_test_support::HandClock;
        type Fail = fn() -> DialError;
        let local: Fail = || DialError::Local(io::Error::other("no socket"));
        let refused: Fail = || DialError::Unreachable(io::ErrorKind::ConnectionRefused.into());
        let silent: Fail = || DialError::Silent(io::ErrorKind::TimedOut.into());
        // The time there is, how the first try fails, how many begin, and
        // what is reported.
        for (seconds, fail, tried, expected) in [
            (1, refused, 0, "expired"),
            (2, refused, 1, "expired"),
            (2, silent, 1, "expired"),
            (2, local, 1, "local"),
            (60, refused, 2, "refused"),
            (60, silent, 2, "silent"),
        ] {
            let started = Arc::new(Mutex::new(0));
            let heard = Arc::new(Mutex::new(Vec::new()));
            let log = Arc::clone(&heard);
            let clock = HandClock::ticking(Duration::from_secs(1));
            // What the caller does with the news takes time too.
            let slow = Arc::clone(&clock);
            let observer = DialWaitObserver::new(move |w| {
                let _ = slow.now();
                log.lock().unwrap().push(w);
            });
            let cutoff = Cutoff::after(clock.handle(), Duration::from_secs(seconds));
            let end = cutoff.end();
            let list: Vec<SocketAddr> =
                vec![([127, 0, 0, 1], 1).into(), ([127, 0, 0, 1], 2).into()];
            // Nothing is tried until it is polled.
            let connect = |_, _| -> Attempt<()> {
                let (started, clock) = (Arc::clone(&started), Arc::clone(&clock));
                Box::pin(async move {
                    *started.lock().unwrap() += 1;
                    assert!(!end.passed(clock.time()));
                    Err(fail())
                })
            };
            let delay = Duration::from_secs(60);
            let result = block_on(poll_once(race(
                connection(),
                Addresses::try_from(list).unwrap(),
                delay,
                Window::Start(&cutoff),
                &observer,
                connect,
            )));
            let got = match result.expect("nothing to wait for").unwrap_err() {
                DialError::Expired => "expired",
                DialError::Local(_) => "local",
                DialError::Unreachable(_) => "refused",
                DialError::Silent(_) => "silent",
                DialError::NoRoute(_) => "no route",
            };
            assert_eq!((got, *started.lock().unwrap()), (expected, tried));
            // Without a try there was no wait for a peer, and none for all of
            // it while an address was left.
            let heard = heard.lock().unwrap();
            let peer = |all_tried| heard.contains(&DialWait::Peer { all_tried });
            assert_eq!((peer(false), peer(true)), (tried > 0, tried == 2));
        }
    }

    /// Attempts that only ever wait, on a clock whose sleeps are ready at once
    /// and move the time. What was armed says when each next one started.
    #[test]
    fn the_stagger_is_armed_only_for_an_address_that_is_left() {
        use futures_lite::future::{block_on, pending};
        use std::sync::Mutex;
        use straumr_test_support::HandClock;
        use straumr_time::MAX_WAIT;
        let hour = Duration::from_secs(3600);
        for (addresses, delay, expected) in [
            (1, hour, vec![]),
            (3, hour, vec![hour, hour]),
            (3, Duration::MAX, vec![]),
            (2, MAX_WAIT + hour, vec![MAX_WAIT, hour]),
        ] {
            let clock = HandClock::leaping();
            let cutoff = Cutoff::after(clock.handle(), Duration::MAX);
            let started = Mutex::new(0);
            let list = (0..addresses)
                .map(|port| SocketAddr::from(([127, 0, 0, 1], port)))
                .collect::<Vec<_>>();
            let connect = |_, _| -> Attempt<()> {
                *started.lock().unwrap() += 1;
                Box::pin(pending())
            };
            let heard = Arc::new(Mutex::new(Vec::new()));
            let log = Arc::clone(&heard);
            let observer = DialWaitObserver::new(move |w| log.lock().unwrap().push(w));
            let mut dial = Box::pin(race(
                connection(),
                Addresses::try_from(list).unwrap(),
                delay,
                Window::Start(&cutoff),
                &observer,
                connect,
            ));
            // More polls than there are steps to take.
            block_on(async {
                for _ in 0..8 {
                    assert!(futures_lite::future::poll_once(&mut dial).await.is_none());
                }
            });
            assert_eq!(clock.armed(), expected);
            let all = if delay == Duration::MAX { 1 } else { addresses };
            assert_eq!(*started.lock().unwrap(), all);
            let all_tried = all == addresses;
            assert_eq!(
                heard.lock().unwrap().last(),
                Some(&DialWait::Peer { all_tried })
            );
        }
    }

    #[test]
    fn completion_bounds_pending_attempts_and_retains_local_failure() {
        use futures_lite::future::{block_on, pending, poll_once, ready};
        for complete in [false, true] {
            for ports in [&[1][..], &[1, 2], &[0, 1]] {
                let clock = straumr_test_support::HandClock::new();
                let delay = Duration::from_secs(1);
                let end = Cutoff::after(clock.handle(), delay);
                let window = if complete {
                    Window::Complete(&end)
                } else {
                    Window::Start(&end)
                };
                let list = ports
                    .iter()
                    .map(|&port| SocketAddr::from(([127, 0, 0, 1], port)))
                    .collect::<Vec<_>>();
                let observer = DialWaitObserver::default();
                let connect = |addr: SocketAddr, _| -> Attempt<()> {
                    if addr.port() == 0 {
                        Box::pin(ready(Err(DialError::Local(
                            io::ErrorKind::PermissionDenied.into(),
                        ))))
                    } else {
                        Box::pin(pending())
                    }
                };
                let mut dial = Box::pin(race(
                    connection(),
                    Addresses::try_from(list).unwrap(),
                    Duration::MAX,
                    window,
                    &observer,
                    connect,
                ));
                assert!(block_on(poll_once(&mut dial)).is_none());
                clock.advance(delay);
                let done = block_on(poll_once(dial));
                if !complete {
                    assert!(done.is_none());
                } else if ports[0] == 0 {
                    assert!(
                        matches!(done,Some(Err(DialError::Local(e))) if e.kind()==io::ErrorKind::PermissionDenied)
                    );
                } else {
                    assert!(matches!(done, Some(Err(DialError::Expired))));
                }
            }
        }
    }

    #[test]
    fn bounded_races_reach_a_late_winner_and_yield_between_batches() {
        use futures_lite::future::{block_on, pending, poll_once, ready};
        use std::sync::atomic::{AtomicUsize, Ordering};
        let addr = |port| SocketAddr::from(([127, 0, 0, 1], port));
        assert!(matches!(
            Addresses::try_from(vec![addr(1); ANSWERS + 1]),
            Err(DialError::Local(_))
        ));
        for stalled in [true, false] {
            let live = Arc::new(AtomicUsize::new(0));
            struct Held(Arc<AtomicUsize>);
            impl Drop for Held {
                fn drop(&mut self) {
                    self.0.fetch_sub(1, Ordering::Relaxed);
                }
            }
            let count = std::cell::Cell::new(0);
            let start = |at: SocketAddr, _| -> Attempt<()> {
                count.set(count.get() + 1);
                if at.port() == 40 {
                    return Box::pin(ready(Ok(())));
                }
                if !stalled {
                    return Box::pin(ready(Err(DialError::Unreachable(
                        io::ErrorKind::ConnectionRefused.into(),
                    ))));
                }
                assert!(live.fetch_add(1, Ordering::Relaxed) < LIVE);
                let hold = Held(live.clone());
                Box::pin(async move {
                    let _held = hold;
                    pending().await
                })
            };
            let list = (1..=40).flat_map(|p| [addr(p); 2]).collect::<Vec<_>>();
            let end = long();
            let observer = DialWaitObserver::default();
            let mut future = Box::pin(race(
                connection(),
                list.try_into().unwrap(),
                Duration::ZERO,
                Window::Complete(&end),
                &observer,
                start,
            ));
            assert!(block_on(poll_once(&mut future)).is_none());
            assert_eq!(count.get(), STARTS);
            block_on(future).unwrap();
            assert_eq!(count.get(), 40);
            assert_eq!(live.load(Ordering::Relaxed), 0);
        }
    }

    #[test]
    fn simultaneous_failures_each_start_a_replacement() {
        use futures_lite::future::{block_on, pending, poll_once, ready};
        use std::sync::atomic::{AtomicBool, Ordering};
        let failed = Arc::new(AtomicBool::new(false));
        let started = std::cell::Cell::new(0);
        let connect = |addr: SocketAddr, _| -> Attempt<()> {
            started.set(started.get() + 1);
            assert_eq!(addr.port(), started.get());
            let failed = Arc::clone(&failed);
            match addr.port() {
                1 | 2 => Box::pin(std::future::poll_fn(move |_| {
                    if failed.load(Ordering::Relaxed) {
                        Poll::Ready(Err(DialError::Unreachable(
                            io::ErrorKind::ConnectionRefused.into(),
                        )))
                    } else {
                        Poll::Pending
                    }
                })),
                3 => Box::pin(pending()),
                _ => Box::pin(ready(Ok(()))),
            }
        };
        let list = (1..=4)
            .map(|port| SocketAddr::from(([127, 0, 0, 1], port)))
            .collect::<Vec<_>>();
        let delay = Duration::from_secs(1);
        let clock = straumr_test_support::HandClock::new();
        let cutoff = Cutoff::after(clock.handle(), Duration::from_millis(1500));
        let observer = DialWaitObserver::default();
        let mut dial = Box::pin(race(
            connection(),
            Addresses::try_from(list).unwrap(),
            delay,
            Window::Start(&cutoff),
            &observer,
            connect,
        ));
        assert!(block_on(poll_once(&mut dial)).is_none());
        assert_eq!(started.get(), 1);
        clock.advance(delay);
        assert!(block_on(poll_once(&mut dial)).is_none());
        assert_eq!(started.get(), 2);
        // Neither replacement can wait for another tick.
        failed.store(true, Ordering::Relaxed);
        assert!(matches!(block_on(poll_once(dial)), Some(Ok(()))));
        assert_eq!(started.get(), 4);
    }

    #[test]
    fn empty_resolution_has_the_same_failure_as_an_empty_dial() {
        struct Empty;
        impl Resolver for Empty {
            fn resolve(&self, _: &str, _: u16) -> Resolve {
                Box::pin(async { Ok(Vec::new()) })
            }
        }
        let context = DialContext::new(DialOptions {
            resolver: Some(Arc::new(Empty)),
            ..Default::default()
        });
        let error = futures_lite::future::block_on(context.resolve(
            "empty.test",
            80,
            &DialWaitObserver::default(),
        ))
        .unwrap_err();
        assert!(matches!(error,DialError::Unreachable(e) if e.kind()==io::ErrorKind::NotFound));
    }

    #[test]
    fn localhost_names_never_reach_dns() {
        struct Elsewhere;
        impl Resolver for Elsewhere {
            fn resolve(&self, host: &str, _: u16) -> Resolve {
                panic!("asked about {host}")
            }
        }
        let options = DialOptions {
            resolver: Some(Arc::new(Elsewhere)),
            ..DialOptions::default()
        };
        let loopback: Vec<SocketAddr> =
            vec!["127.0.0.1:8".parse().unwrap(), "[::1]:8".parse().unwrap()];
        for name in ["localhost", "LocalHost.", "app.localhost", "a.b.localhost."] {
            let got = futures_lite::future::block_on(DialContext::new(options.clone()).resolve(
                name,
                8,
                &DialWaitObserver::default(),
            ))
            .unwrap();
            assert_eq!(got, loopback, "{name}");
        }
        for name in ["localhost.example", "notlocalhost", "localhostx"] {
            assert!(
                straumr_http_core::grammar::Host::Name(name)
                    .loopback()
                    .is_none(),
                "{name}"
            );
        }
    }

    #[test]
    #[cfg(feature = "high-level-client")]
    fn queued_lookup_timeout_has_a_local_cause() {
        use crate::{
            BlockingClient, Config, Connect, ConnectStage, Connector, ErrorKind, Request, Target,
            Tcp,
        };
        use straumr_test_support::{HandClock, patience, watched};

        const LIMIT: Duration = Duration::from_millis(100);
        struct Queued(Arc<HandClock>);
        impl Connector for Queued {
            fn connect(&self, target: Target) -> Connect<'_> {
                Box::pin(async move {
                    let mut dial = Tcp.connect(target);
                    // With the only permit held, plain TCP first yields in the DNS queue.
                    assert!(futures_lite::future::poll_once(&mut dial).await.is_none());
                    assert!(self.0.waits(LIMIT));
                    self.0.advance(LIMIT);
                    dial.await
                })
            }
        }

        let clock = HandClock::new();
        let pool = DnsPool::new(std::num::NonZeroUsize::MIN);
        let _guard = pool.0.try_take().unwrap();
        let mut config = Config::default();
        config.dial.dns = pool;
        config.clock = Some(clock.handle());
        config.connector = Arc::new(Queued(clock));
        config.connect_timeout = crate::NonZeroDuration::new(LIMIT).unwrap();
        let client = BlockingClient::try_new(config).unwrap();
        let request = Request::get("http://example.invalid/").unwrap();
        let error = watched(patience(), move || client.send(request).err().unwrap());
        assert_eq!(error.kind(), ErrorKind::ConnectTimeout);
        assert_eq!(error.connect_stage(), Some(ConnectStage::Resolve));
        let cause = std::error::Error::source(&error).unwrap();
        assert!(matches!(
            cause.downcast_ref::<DialError>(),
            Some(DialError::Local(error)) if error.get_ref().is_some_and(|cause| cause.is::<crate::TransportFailure>())
        ));
        assert!(format!("{error:?}").contains("LookupPending"));
    }

    #[cfg(unix)]
    #[test]
    fn only_a_shortage_takes_the_place_of_what_the_resolver_said() {
        use rustix::io::Errno;
        let os = |code: Errno| io::Error::from_raw_os_error(code.raw_os_error());
        let said = || io::Error::other("no such name");
        for code in [Errno::MFILE, Errno::NFILE, Errno::NOBUFS, Errno::NOMEM] {
            let error = short_of(said(), os(code));
            let dial = DialError::lookup(error);
            assert_eq!(dial.raw_os_error(), Some(code.raw_os_error()));
            let DialError::Local(local) = dial else {
                panic!("expected local failure")
            };
            let pair = local.downcast::<ResolverShortage>().unwrap();
            assert_eq!(pair.resolver.to_string(), "no such name");
            assert_eq!(pair.shortage.raw_os_error(), Some(code.raw_os_error()));
            // The error of the system itself is better evidence.
            let error = short_of(os(Errno::TIMEDOUT), os(code));
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        }
        // A lookup leaves these behind too, whatever comes of it.
        for code in [Errno::NETUNREACH, Errno::NOENT, Errno::AGAIN] {
            assert!(short_of(said(), os(code)).raw_os_error().is_none());
        }
        // Left by somebody else, and the resolver is not even asked for such a name.
        errno::set_errno(errno::Errno(Errno::MFILE.raw_os_error()));
        let error = ask_system("a\0b", 80).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn lookup_cancelled_during_notification_skips_the_system_call() {
        use futures_lite::future::{block_on, poll_once};
        use std::sync::{
            Barrier,
            atomic::{AtomicBool, Ordering},
        };
        let pool = DnsPool::new(std::num::NonZeroUsize::MIN);
        let gate = Arc::new(Barrier::new(2));
        let worker = gate.clone();
        let observer = DialWaitObserver::new(move |_| {
            worker.wait();
            worker.wait();
        });
        let called = Arc::new(AtomicBool::new(false));
        let record = called.clone();
        let mut request = Box::pin(DnsPool::ask(
            pool.0.try_take().unwrap(),
            observer,
            move || {
                record.store(true, Ordering::Relaxed);
                Ok(Vec::new())
            },
        ));
        assert!(block_on(poll_once(&mut request)).is_none());
        gate.wait();
        drop(request);
        assert!(pool.0.try_take().is_none());
        gate.wait();
        let _place = block_on(pool.0.take()).unwrap();
        assert!(!called.load(Ordering::Relaxed));
    }

    #[test]
    fn lookup_budget_is_shared_and_bypassed_for_loopback() {
        use futures_lite::future::{block_on, poll_once};
        let pool = DnsPool::new(std::num::NonZeroUsize::MIN);
        let clone = pool.clone();
        let options = DialOptions {
            dns: clone,
            ..DialOptions::default()
        };
        let _guard = pool.0.try_take().unwrap();
        // Waiting for a place in the queue is a wait on this side.
        let heard = std::sync::Arc::new(std::sync::Mutex::new(None));
        let log = std::sync::Arc::clone(&heard);
        let observer = DialWaitObserver::new(move |w| *log.lock().unwrap() = Some(w));
        assert!(
            block_on(poll_once(DialContext::new(options.clone()).resolve(
                "example.invalid",
                80,
                &observer
            )))
            .is_none()
        );
        assert_eq!(*heard.lock().unwrap(), Some(DialWait::Local));
        let local = block_on(DialContext::new(options.clone()).resolve("localhost", 80, &observer))
            .unwrap();
        assert_eq!(local.len(), 2);
    }
}
