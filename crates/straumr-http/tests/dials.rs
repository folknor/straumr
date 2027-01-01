//! The process observer sees the dial in separately spawned Tokio tasks.
//! A caller's thread-local gathering scope does not follow those tasks.
//! What is told of the dials of a pool, and by which number the caller finds it.

use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};
use straumr_base::ids::ClientConnection;
use straumr_diagnostics::EventSubject;
use straumr_dial::{
    Connect, Connector, HttpProtocol, Resolve, Resolver, Target, socket::DialError,
};
use straumr_http::model::{
    HttpConnectionEnd, HttpDialStage as Stage, HttpFailure, HttpRetirement as Retirement,
};
use straumr_http::telemetry::Event;
use straumr_http::{Client, Config, ConnectStage, ErrorKind, Request};
use straumr_test_events::process_events;
use straumr_test_host::ClosedPort;
use straumr_test_support::HandClock;
use straumr_test_wait::{join_woken, patience, woken_within};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    sync::Semaphore,
};

fn told() -> Vec<Event> {
    process_events::drain()
        .iter()
        .map(|e| e.get().unwrap_or_else(|| panic!("{e:?}")))
        .collect()
}

fn client(change: impl FnOnce(&mut Config)) -> Client {
    let mut config = Config {
        total_timeout: straumr_base::time::Timeout::After(Duration::from_secs(10)),
        ..Config::default()
    };
    change(&mut config);
    Client::try_tokio(config).unwrap()
}

fn get(url: &str) -> Request {
    Request::get(url).build().unwrap()
}

straumr_test_wait::isolated_test!(a_dial_is_told_by_the_number_that_its_callers_get, exercise);

#[tokio::main(flavor = "current_thread")]
async fn exercise() {
    let _capture = process_events::listen();
    every_address_refuses().await;
    #[cfg(feature = "h2")]
    a_failure_that_two_share().await;
    a_dial_that_is_given_up().await;
    an_origin_that_makes_room().await;
}

struct Both(Vec<SocketAddr>);
impl Resolver for Both {
    fn resolve(&self, _: &str, _: u16) -> Resolve {
        let list = self.0.clone();
        Box::pin(async move { Ok(list) })
    }
}

async fn every_address_refuses() {
    let (one, two) = (ClosedPort::new(), ClosedPort::new());
    let both = Both(vec![one.address(), two.address()]);
    let client =
        client(|config| config.dial.resolver = Some(straumr_base::Shared::new(Arc::new(both))));
    let error = client.send(get("http://a.test/")).await.err().unwrap();
    assert_eq!(error.connect_stage(), Some(ConnectStage::Dial));
    let connection = error.connection().unwrap();
    let failed = Event::HttpDialFailed {
        connection,
        stage: Some(Stage::Dial),
        cause: error.diagnostic(),
    };
    assert!(matches!(
        error.diagnostic(),
        HttpFailure::Unreachable(straumr_base::IoCode {
            kind: std::io::ErrorKind::ConnectionRefused,
            raw: Some(_)
        })
    ));
    assert_eq!(
        failed.subject(),
        Some(EventSubject::Connection(connection.id))
    );
    let events = process_events::drain();
    assert_eq!(events.len(), 2);
    assert!(
        matches!((events[0].get(),events[1].get::<Event>()),(Some(straumr_dial::telemetry::Event::DialAlternateAddress {attempt,ipv6,..}),Some(last)) if attempt.ordinal.get()==2 && attempt.connection==connection && ipv6==two.address().is_ipv6() && last==failed)
    );
}

/// Fails once it is let go, and keeps the number that it was given.
struct Fails {
    go: Semaphore,
    given: Mutex<Vec<ClientConnection>>,
}
impl Connector for Fails {
    fn connect(&self, target: Target) -> Connect<'_> {
        self.given.lock().unwrap().push(target.context.connection());
        Box::pin(async move {
            self.go.acquire().await.unwrap().forget();
            let silent = DialError::Silent(std::io::ErrorKind::TimedOut.into());
            Err(straumr_dial::ConnectError::from_dial(
                straumr_dial::ConnectorStage::Dial,
                silent,
                target.deadline.end(),
            ))
        })
    }
}

fn failing() -> Arc<Fails> {
    Arc::new(Fails {
        go: Semaphore::new(0),
        given: Mutex::default(),
    })
}

#[cfg(feature = "h2")]
async fn a_failure_that_two_share() {
    let connector = failing();
    let client = client(|config| {
        config.connector = straumr_base::Shared::new(Arc::<Fails>::clone(&connector));
        config.protocol = straumr_http::ProtocolPolicy::Http2PriorKnowledgeOnHttp;
    });
    let (one, two, ()) = join_woken!(
        client.send(get("http://a.test/1")),
        client.send(get("http://a.test/2")),
        async { connector.go.add_permits(1) },
    );
    let [connection] = connector.given.lock().unwrap()[..] else {
        panic!("one dial for both")
    };
    for error in [one.err().unwrap(), two.err().unwrap()] {
        assert_eq!(error.kind(), ErrorKind::Connect);
        assert_eq!(error.connection(), Some(connection));
    }
    let failed = Event::HttpDialFailed {
        connection,
        stage: Some(Stage::Dial),
        cause: HttpFailure::Silent(std::io::ErrorKind::TimedOut.into()),
    };
    assert_eq!(
        told(),
        [failed, Event::HttpDialFailureReused { connection }]
    );
}

/// The same deadline ends both waits. Only a dial that sees it before its caller
/// gives up can report a failure.
async fn a_dial_that_is_given_up() {
    const TOTAL: Duration = Duration::from_secs(1);

    struct ExpiresDuringPoll(Arc<Fails>, Arc<HandClock>);
    impl Connector for ExpiresDuringPoll {
        fn connect(&self, target: Target) -> Connect<'_> {
            let pending = self.0.connect(target);
            Box::pin(async move {
                // The caller already checked the total at the start of this poll.
                self.1.advance(TOTAL);
                pending.await
            })
        }
    }

    for dial_first in [false, true] {
        let clock = HandClock::new();
        let connector = failing();
        let client = client(|config| {
            config.clock = Some(clock.handle());
            config.total_timeout = straumr_base::time::Timeout::After(TOTAL);
            config.connector = if dial_first {
                straumr_base::Shared::new(Arc::new(ExpiresDuringPoll(
                    Arc::clone(&connector),
                    Arc::clone(&clock),
                )))
            } else {
                straumr_base::Shared::new(Arc::<Fails>::clone(&connector))
            };
        });
        let mut send = Box::pin(woken_within(patience(), client.send(get("http://a.test/"))));
        if !dial_first {
            // Let the caller see the deadline at the start of the next poll.
            assert!(futures_lite::future::poll_once(&mut send).await.is_none());
            assert_eq!(connector.given.lock().unwrap().len(), 1);
            clock.advance(TOTAL);
        }
        let error = send.await.unwrap().err().unwrap();
        let [connection] = connector.given.lock().unwrap()[..] else {
            panic!("expected one dial")
        };
        assert_eq!(error.kind(), ErrorKind::TotalTimeout);
        assert_eq!(error.connect_stage(), Some(ConnectStage::Connector));
        assert_eq!(error.connection(), Some(connection));
        if dial_first {
            let failed = Event::HttpDialFailed {
                connection,
                stage: Some(Stage::Connector),
                cause: HttpFailure::Timeout,
            };
            assert_eq!(told(), [failed]);
        } else {
            assert_eq!(told(), []);
        }
    }
}

async fn an_origin_that_makes_room() {
    let client =
        client(|config| config.limits.origins = straumr_http::OriginCount::new(1).unwrap());
    let mut first = None;
    for _ in 0..2 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let server = async {
            let (mut peer, _) = listener.accept().await.unwrap();
            straumr_test_host::read_head_async(async |buf| peer.read(buf).await).await;
            let reply = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
            peer.write_all(reply).await.unwrap();
            peer
        };
        let (response, peer) = join_woken!(client.send(get(&url)), server);
        assert!(response.unwrap().bytes().await.unwrap().is_empty());
        let mut events = told();
        let is_opened = |event: &Event| matches!(event, Event::HttpConnectionOpened { .. });
        let at = events.iter().position(is_opened).unwrap();
        let Event::HttpConnectionOpened {
            connection,
            preferred: HttpProtocol::Http1,
            protocol: HttpProtocol::Http1,
        } = events.remove(at)
        else {
            panic!("HTTP/1.1 was asked for")
        };
        assert_ne!(Some(connection), first);
        if let Some(first) = first {
            // The connection of before ends in a task of its own.
            let both = async {
                while events.len() < 3 {
                    tokio::task::yield_now().await;
                    events.extend(told());
                }
            };
            woken_within(patience(), both).await.unwrap();
            let retired = Event::HttpConnectionRetired {
                connection: first,
                protocol: straumr_http::model::HttpRetiredProtocol::Http1,
                requests: 1,
                end: HttpConnectionEnd::Retired(Retirement::EvictedForOriginLimit),
            };
            let evicted = Event::HttpOriginEvicted {
                purpose: straumr_base::ids::ClientPurpose::Application,
                connections: 1,
            };
            let closed = Event::HttpTransportClosed {
                connection: first,
                farewell: false,
                outcome: straumr_http::model::HttpShutdown::Complete,
            };
            assert_eq!(events, [evicted, retired, closed]);
        } else {
            first = Some(connection);
            assert_eq!(events, []);
        }
        // It stays, so that nothing but the limit ends the connection.
        tokio::spawn(async move {
            let mut peer = peer;
            drop(peer.read_u8().await);
        });
    }
}
