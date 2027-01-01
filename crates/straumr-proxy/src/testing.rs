//! What the tests of several modules need.
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
#[cfg(any(feature = "pac", target_os = "macos"))]
use straumr_test_support::{Peer, Server};

pub(crate) fn monotonic_now() -> Instant {
    straumr_base::time::Clock::now(&straumr_host::SystemClock)
}

/// A server on a port of its own, for one connection after another.
#[cfg(any(feature = "pac", target_os = "macos"))]
pub(crate) fn serve(serve: impl FnMut(Peer) + Send + 'static) -> Server {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    Server::serial(listener, serve)
}

/// An hour passes behind this many readings, as when the thread is held up there. Nothing
/// sleeps to its end on it, so whoever would only wait hangs.
pub(crate) struct Late {
    start: straumr_base::time::TimeSource<Instant>,
    readings: std::sync::Mutex<usize>,
    in_time: usize,
}
impl Late {
    pub(crate) fn after(in_time: usize) -> Arc<Self> {
        Arc::new(Self {
            start: straumr_base::time::TimeSource::new(monotonic_now()),
            readings: std::sync::Mutex::default(),
            in_time,
        })
    }
}
// own clock: it counts a reading and gives the time in one step, whatever thread asks.
impl straumr_base::time::Clock for Late {
    fn base(&self) -> straumr_base::time::TimeBase {
        self.start.base()
    }
    fn now(&self) -> Instant {
        let mut readings = self.readings.lock().unwrap();
        *readings += 1;
        let late = *readings > self.in_time;
        *self.start + Duration::from_secs(if late { 3600 } else { 0 })
    }
    fn sleep_until(&self, _: Instant) -> straumr_base::time::Sleep {
        Box::pin(std::future::pending())
    }
}

pub(crate) mod routes {
    use crate::{
        DialStep, DialTarget, HandshakeError as H, RouteError as Error, RouteStep, SocksReply,
        TimeLimit,
    };
    use straumr_dial::socket::DialError;
    pub fn timed_out() -> Error {
        Error::Timeout {
            step: RouteStep::Handshake,
            limit: TimeLimit::Connector,
            waiting: None,
        }
    }
    pub fn failed_dial(target: DialTarget, source: DialError) -> Error {
        Error::Dial {
            target,
            step: DialStep::Connect,
            source: crate::DialFailure::new(source),
        }
    }
    pub fn proxy_dial(source: DialError) -> Error {
        failed_dial(DialTarget::Proxy, source)
    }
    pub fn origin_dial(source: DialError) -> Error {
        failed_dial(DialTarget::Origin, source)
    }
    pub fn socks(code: u8) -> Error {
        Error::Handshake(H::Socks(SocksReply::V5(
            crate::Socks5Reply::refusal(code).unwrap(),
        )))
    }
}
