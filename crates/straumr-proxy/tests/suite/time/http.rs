#![cfg(feature = "http-connector")]
use crate::http::*;
use std::time::Duration;
use straumr_http::{Clock, SystemClock};
use straumr_proxy::{Proxy, Route};
use straumr_test_support::HandClock;
use straumr_test_wait::patience;

/// An hour ahead, so on the system's clock its deadlines are far off.
fn ahead() -> Arc<HandClock> {
    HandClock::at(SystemClock.now() + Duration::from_secs(3600))
}
/// Lets `time` pass on this clock once it has been asked, and does not answer.
fn silent(clock: &Arc<HandClock>, time: Duration) -> straumr_test_host::Server {
    let clock = Arc::clone(clock);
    serve(move |mut s| {
        s.set_read_timeout(straumr_base::time::Timeout::Off);
        assert!(head_so_far(&mut s).ends_with(b"\r\n\r\n"));
        clock.advance(time);
        drop(std::io::copy(&mut s, &mut std::io::sink()));
    })
}

fn config(resolver: Resolver, timeout: Duration) -> Config {
    Config {
        connector: straumr_base::Shared::new(Arc::new(HttpConnector::new(ProxyConnector::new(
            resolver,
        )))),
        connect_timeout: straumr_base::time::Timeout::After(
            straumr_http::NonZeroDuration::new(timeout).unwrap(),
        ),
        ..Config::default()
    }
}

#[test]
fn a_fresh_deadline_is_not_taken_for_a_late_one() {
    let (origin, _) = http_origin();
    let origin = origin.address();
    let (addr, _) = proxy(Rules::default());
    let timeout = Duration::from_millis(50);
    // Stands still, so on the system's clock its deadlines are soon past.
    let clock = HandClock::new();
    // real-time: this has to pass there.
    std::thread::sleep(timeout * 2);
    let c = BlockingClient::try_new(Config {
        clock: Some(clock.handle()),
        ..config(explicit(&format!("http://{addr}")), timeout)
    })
    .unwrap();
    let url = format!("http://localhost:{}/", origin.port());
    let page = c.send(Request::get(&url).build().unwrap()).unwrap();
    assert_eq!(page.text().unwrap(), "origin");
}

/// The first proxy never answers. Its share of the time is a share of what
/// the client gives, not of the connector's own longer limit.
#[test]
fn a_silent_proxy_leaves_time_on_the_clients_clock() {
    let (origin, _) = http_origin();
    let origin = origin.address();
    let (live, _) = proxy(Rules::default());
    let clock = ahead();
    let begun = clock.time();
    let second = Duration::from_secs(1);
    let quiet = silent(&clock, second);
    let routes = [quiet.address(), live.address()]
        .map(|a| Route::Proxy(Proxy::parse(&format!("http://{a}")).unwrap()))
        .to_vec();
    let c = BlockingClient::try_new(Config {
        clock: Some(clock.handle()),
        ..config(Resolver::routes(routes), second * 2)
    })
    .unwrap();
    let url = format!("http://localhost:{}/", origin.port());
    let page = c.send(Request::get(&url).build().unwrap()).unwrap();
    assert_eq!(page.text().unwrap(), "origin");
    // It was asked, and had its share.
    assert_eq!((clock.time() - begun).unwrap(), second);
}

/// The time that ran out was the client's. The connector says so itself.
#[test]
fn a_deadline_of_the_client_is_reported_with_its_cause() {
    let clock = ahead();
    let second = Duration::from_secs(1);
    let silent = silent(&clock, second);
    let silent = silent.address();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    let routes = ProxyConnector::new(explicit(&format!("http://{silent}")))
        .on_failure(move |_, e| log.lock().unwrap().push(format!("{e:?}")));
    let c = BlockingClient::try_new(Config {
        clock: Some(clock.handle()),
        connector: straumr_base::Shared::new(Arc::new(HttpConnector::new(routes))),
        ..config(Resolver::direct(), second)
    })
    .unwrap();
    let error = c
        .send(Request::get("http://o.x/").build().unwrap())
        .err()
        .unwrap();
    assert_eq!(error.kind(), straumr_http::ErrorKind::ConnectTimeout);
    use straumr_proxy::{RouteStep, TimeLimit};
    assert!(matches!(
        own(&error),
        Some(straumr_proxy::RouteError::Timeout {
            step: RouteStep::Handshake,
            limit: TimeLimit::Caller,
            waiting: None,
        })
    ));
    assert_eq!(seen.lock().unwrap().len(), 1);
}

/// Two requests wait for one dial through a silent proxy, the second since half
/// a second later. A limit of the connector ends the wait of both. The deadline
/// of the first is only its own, and the second goes on to dial.
#[test]
#[expect(
    clippy::print_stderr,
    reason = "explain the forced exit before threads can hang"
)]
fn only_the_connectors_own_limit_ends_the_wait_of_others() {
    use straumr_http::{ErrorKind, ProtocolPolicy};
    let second = Duration::from_secs(1);
    for (own, client, dials) in [(second, second * 60, 1), (second * 60, second, 2)] {
        let held = Arc::new(Mutex::new(Vec::new()));
        let keep = Arc::clone(&held);
        let silent = serve(move |s| keep.lock().unwrap().push(s));
        let silent = silent.address();
        let until = |done: &dyn Fn() -> bool| {
            let give_up = SystemClock.now() + patience();
            while !done() {
                // Without a panic, which would wait for both threads.
                if SystemClock.now() > give_up {
                    eprintln!("a dial too few, or a request that does not end");
                    std::process::exit(1);
                }
                std::thread::yield_now();
            }
        };
        let accepted = |count| until(&|| held.lock().unwrap().len() >= count);
        let clock = HandClock::new();
        let routes = ProxyConnector::new(explicit(&format!("http://{silent}")));
        let c = BlockingClient::try_new(Config {
            clock: Some(clock.handle()),
            connector: straumr_base::Shared::new(Arc::new(HttpConnector::new(
                routes.with_timeout(straumr_base::time::Timeout::After(own)),
            ))),
            protocol: ProtocolPolicy::Http2PriorKnowledgeOnHttp,
            connect_timeout: straumr_base::time::Timeout::After(
                straumr_http::NonZeroDuration::new(client).unwrap(),
            ),
            ..Config::default()
        })
        .unwrap();
        let send = || {
            let request = Request::get("http://o.test/").build().unwrap();
            let error = c.send(request).err().unwrap();
            assert_eq!(error.kind(), ErrorKind::ConnectTimeout);
            // It is the connector's in both, and not that of the wait.
            assert!(std::error::Error::source(&error).is_some());
        };
        std::thread::scope(|s| {
            let first = s.spawn(send);
            accepted(1);
            clock.advance(second / 2);
            let other = s.spawn(send);
            // It has joined the dial before it waits.
            until(&|| clock.waiting(straumr_test_support::Wait::One(client)));
            clock.advance(second / 2);
            accepted(dials);
            if dials == 2 {
                clock.advance(second / 2);
            }
            until(&|| first.is_finished() && other.is_finished());
        });
        assert_eq!(held.lock().unwrap().len(), dials);
    }
}

/// Tokio's clock stands still, so on the system's its deadlines are past.
#[cfg(feature = "tokio")]
#[tokio::test]
async fn the_runtimes_clock_need_not_be_the_systems() {
    let (origin, _) = http_origin();
    let origin = origin.address();
    let (addr, _) = proxy(Rules::default());
    let timeout = Duration::from_millis(50);
    // Paused time goes on by itself when all are idle, but not while there is
    // blocking work. It ends with the sender, also if the test fails.
    let (held, hold) = std::sync::mpsc::channel::<()>();
    let blocker = tokio::task::spawn_blocking(move || hold.recv());
    tokio::time::pause();
    // real-time: this has to pass there.
    std::thread::sleep(timeout * 2);
    let c = straumr_http::Client::try_tokio(config(explicit(&format!("http://{addr}")), timeout))
        .unwrap();
    let url = format!("http://localhost:{}/", origin.port());
    let page = c.send(Request::get(&url).build().unwrap()).await.unwrap();
    assert_eq!(page.text().await.unwrap(), "origin");
    drop(held);
    assert!(blocker.await.unwrap().is_err());
}
