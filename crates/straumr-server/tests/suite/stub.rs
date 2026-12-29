#![cfg(feature = "stub")]
use std::io::{Read, Write};
use straumr_server::{
    Response,
    stub::{Reply, Rule, Stub},
};
use straumr_test_support::{HandClock, Peer, eventually, patience, read_head};

use crate::support;
use support::connect;

#[test]
fn retry_fixtures() {
    let server = Stub::start(vec![
        Rule::new(
            1,
            |r| r.head.view().query() == Some("q=3"),
            |_| {
                Response::new(straumr_server::FinalStatus::TOO_MANY_REQUESTS)
                    .header("retry-after", "1")
            },
        ),
        Rule::new(
            1,
            |_| true,
            |_| Response::text(straumr_server::FinalStatus::OK, "ok"),
        ),
    ])
    .unwrap();
    assert!(!server.verified());
    for status in [429, 200] {
        let mut s = connect(server.addr);
        s.write_all(b"GET /fetch?q=3 HTTP/1.1\r\nHost: stub\r\n\r\n")
            .unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).unwrap();
        assert!(out.starts_with(&format!("HTTP/1.1 {status}")));
    }
    assert_eq!(server.calls().len(), 2);
    assert!(server.verified());
}

#[test]
fn retention_limit_preserves_rule_matching() {
    let stub = Stub::start_with_retention(
        vec![Rule::new(
            2,
            |_| true,
            |_| Response::new(straumr_server::FinalStatus::NO_CONTENT),
        )],
        Default::default(),
        1,
    )
    .unwrap();
    for path in ["/first", "/second"] {
        let mut client = connect(stub.addr);
        write!(client, "GET {path} HTTP/1.1\r\nHost: stub\r\n\r\n").unwrap();
        let mut reply = String::new();
        client.read_to_string(&mut reply).unwrap();
        assert!(reply.starts_with("HTTP/1.1 204"));
    }
    let calls = stub.calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].head.view().path(), "/first");
    assert!(stub.verified());
}

#[test]
fn failed_fixture_is_not_a_completed_expectation() {
    for matcher in [false, true] {
        let stub = Stub::start(vec![Rule::new(
            1,
            move |_| {
                assert!(!matcher, "fixture matcher failed");
                true
            },
            |_| panic!("fixture reply failed"),
        )])
        .unwrap();
        let mut s = connect(stub.addr);
        s.write_all(b"GET / HTTP/1.1\r\nHost: stub\r\n\r\n")
            .unwrap();
        drop(support::until_over(&mut s));
        assert!(!stub.verified());
        assert_eq!(stub.calls().len(), 1);
        assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(stub))).is_err());
    }
}

#[test]
fn streamed_and_cut_off_responses() {
    for (length, cut, framing, payload) in [
        (Some(6), None, "content-length: 6", "abcdef"),
        (Some(6), Some(4), "content-length: 6", "abcd"),
        (
            None,
            None,
            "transfer-encoding: chunked",
            "3\r\nabc\r\n3\r\ndef\r\n0\r\n\r\n",
        ),
        (
            None,
            Some(4),
            "transfer-encoding: chunked",
            "3\r\nabc\r\n1\r\nd\r\n",
        ),
        (None, Some(0), "transfer-encoding: chunked", ""),
    ] {
        let stub = Stub::start(vec![Rule::scripted(
            1,
            |call| {
                call.head.view().query() == Some("q=3")
                    && call.head.view().header("X-Test") == Some(&b"yes"[..])
                    && call.body == b"data"
            },
            move |_| {
                let reply = Reply::new(Response::new(straumr_server::FinalStatus::OK))
                    .stream(length, [b"abc".to_vec(), b"def".to_vec()]);
                match cut {
                    Some(n) => reply.cut_off(n),
                    None => reply,
                }
            },
        )])
        .unwrap();
        let mut client = connect(stub.addr);
        client
            .write_all(b"POST /?q=3 HTTP/1.1\r\nHost: stub\r\nX-Test: yes\r\nContent-Length: 4\r\n\r\ndata")
            .unwrap();
        let mut wire = String::new();
        client.read_to_string(&mut wire).unwrap();
        let (head, body) = wire.split_once("\r\n\r\n").unwrap();
        assert!(head.lines().any(|line| line.eq_ignore_ascii_case(framing)));
        assert_eq!(body, payload);
        let deliveries = stub.verification().deliveries;
        assert_eq!(deliveries.scripted_close, usize::from(cut.is_some()));
        assert_eq!(deliveries.failed, 0);
        assert_eq!(stub.calls()[0].body, b"data");
        assert!(stub.verified());
    }
}

#[test]
fn disconnect_before_reply() {
    let stub = Stub::start(vec![Rule::scripted(1, |_| true, |_| Reply::disconnect())]).unwrap();
    let mut client = connect(stub.addr);
    client
        .write_all(b"GET / HTTP/1.1\r\nHost: stub\r\n\r\n")
        .unwrap();
    assert_eq!(client.read(&mut [0]).unwrap(), 0);
    assert_eq!(stub.calls().len(), 1);
    assert!(stub.verified());
}

#[test]
fn reset_instead_of_a_fin() {
    for cut in [None, Some(4)] {
        let stub = Stub::start(vec![Rule::scripted(
            1,
            |_| true,
            move |_| match cut {
                None => Reply::disconnect().reset(),
                Some(n) => Reply::new(Response::new(straumr_server::FinalStatus::OK))
                    .stream(Some(6), [b"abcdef".to_vec()])
                    .cut_off(n)
                    .reset()
                    .into(),
            },
        )])
        .unwrap();
        let mut client = connect(stub.addr);
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: stub\r\n\r\n")
            .unwrap();
        let mut wire = Vec::new();
        let error = client.read_to_end(&mut wire).unwrap_err();
        assert_eq!(
            error.kind(),
            std::io::ErrorKind::ConnectionReset,
            "{wire:?}"
        );
        // The reset may overtake what was sent before it, never add to it.
        match cut {
            None => assert!(wire.is_empty()),
            Some(_) => assert!(!wire.ends_with(b"e") && !wire.ends_with(b"f")),
        }
        assert!(stub.verified());
    }
}

/// Observe the actual sleep before checking the wire. A worker that has yet
/// to run would also leave the socket empty.
fn advance_delay(clock: &HandClock, client: &mut Peer, delay: std::time::Duration) {
    eventually("the scripted wait", || clock.waits(delay));
    client.set_read_timeout(Some(std::time::Duration::ZERO));
    let error = client.peek(&mut [0]).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
    client.set_read_timeout(Some(patience()));
    clock.advance(delay);
}

#[test]
fn delays_head_and_each_chunk() {
    use std::time::Duration;
    use straumr_server::blocking::Config;

    let clock = HandClock::new();
    let mut config = Config::default();
    config.transport.clocks.monotonic = Some(clock.handle());
    let head = Duration::from_millis(37);
    let chunk = Duration::from_millis(53);
    let rule = Rule::scripted(
        1,
        |_| true,
        move |_| {
            Reply::new(Response::new(straumr_server::FinalStatus::OK))
                .complete_stream([vec![b'a'], vec![b'b']])
                .head_delay(head)
                .chunk_delay(chunk)
        },
    );
    let stub = Stub::start_with_config(vec![rule], config).unwrap();
    let mut client = connect(stub.addr);
    client
        .write_all(b"GET / HTTP/1.1\r\nHost: stub\r\n\r\n")
        .unwrap();

    advance_delay(&clock, &mut client, head);
    assert!(read_head(&mut client).starts_with("HTTP/1.1 200 "));
    for &expected in b"ab" {
        advance_delay(&clock, &mut client, chunk);
        let mut byte = [0];
        client.read_exact(&mut byte).unwrap();
        assert_eq!(byte, [expected]);
    }
    assert_eq!(client.read(&mut [0]).unwrap(), 0);
}

#[test]
fn configured_head_errors_apply_before_fixture_matching() {
    use std::time::Duration;
    use straumr_server::{HeadErrors, blocking::Config};
    for head_errors in [HeadErrors::Detailed, HeadErrors::Empty] {
        let ask = |input: &[u8]| {
            let config = Config {
                exchange: straumr_server::ExchangeConfig {
                    head_errors,
                    head_timeouts: straumr_server::HeadTimeouts {
                        head: Duration::from_millis(100),
                        idle: None,
                    },
                    ..Default::default()
                },
                ..Config::default()
            };
            let stub = Stub::start_with_config(vec![], config).unwrap();
            let mut client = connect(stub.addr);
            client.write_all(input).unwrap();
            let mut out = String::new();
            client.read_to_string(&mut out).unwrap();
            assert!(stub.calls().is_empty());
            out
        };
        let malformed = ask(b"GET / HTTP/1.1\r\n\r\n");
        assert!(malformed.starts_with("HTTP/1.1 400"));
        assert_eq!(
            malformed.ends_with("\r\n\r\n"),
            head_errors == HeadErrors::Empty
        );
        let partial = ask(b"G");
        match head_errors {
            HeadErrors::Detailed => assert!(partial.starts_with("HTTP/1.1 408")),
            HeadErrors::Empty => assert!(partial.is_empty()),
        }
    }
}

#[test]
fn close_delimited_stream_and_invalid_head_use_only_the_selected_body() {
    use straumr_server::{BodyLimit, blocking::Config};
    let stub = Stub::start_with_config(
        vec![Rule::scripted(
            2,
            |call| call.body == b"ok",
            |call| {
                let mut response = Response::new(straumr_server::FinalStatus::OK);
                if call.head.view().path() == "/bad" {
                    response = response.header("content-length", "7");
                }
                Reply::new(response).stream(None, [b"payload".to_vec()])
            },
        )],
        Config {
            collection_limit: BodyLimit(2),
            ..Config::default()
        },
    )
    .unwrap();
    for (path, status, expected) in [("/", 200, "payload"), ("/bad", 500, "Invalid response")] {
        let mut peer = connect(stub.addr);
        write!(peer, "POST {path} HTTP/1.0\r\nContent-Length: 2\r\n\r\nok").unwrap();
        let mut out = String::new();
        peer.read_to_string(&mut out).unwrap();
        let (head, body) = out.split_once("\r\n\r\n").unwrap();
        assert!(head.starts_with(&format!("HTTP/1.1 {status}")));
        assert!(head.contains("connection: close"));
        assert!(!head.contains("transfer-encoding:"));
        assert_eq!(body, expected);
    }
    let deliveries = stub.verification().deliveries;
    assert_eq!((deliveries.sent, deliveries.failed), (1, 1));
    let failure = deliveries.first_failure.unwrap();
    assert_eq!(failure.phase, straumr_server::Phase::Response);
    assert_eq!(failure.cause, straumr_diagnostics::ServerCause::Application);
    assert!(stub.verified());
}

#[test]
fn stub_uses_driver_expectation_policy_and_date() {
    use straumr_server::{Clocks, blocking::Config};
    for route in [false, true] {
        let rules = if route {
            vec![Rule::new(
                1,
                |r| r.head.view().has_unknown_expectation(),
                |_| Response::new(straumr_server::FinalStatus::NO_CONTENT),
            )]
        } else {
            Vec::new()
        };
        let stub = Stub::start_with_config(
            rules,
            Config {
                exchange: straumr_server::ExchangeConfig {
                    route_unknown_expectations: route,
                    ..Default::default()
                },
                transport: straumr_server::TransportConfig {
                    clocks: Clocks {
                        wall: HandClock::dated(std::time::Duration::ZERO),
                        ..Clocks::default()
                    },
                    ..Default::default()
                },
                ..Config::default()
            },
        )
        .unwrap();
        let mut client = connect(stub.addr);
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: test\r\nExpect: custom\r\n\r\n")
            .unwrap();
        let mut wire = String::new();
        client.read_to_string(&mut wire).unwrap();
        let status = if route { 204 } else { 417 };
        assert!(wire.starts_with(&format!("HTTP/1.1 {status}")), "{wire}");
        assert!(wire.contains("Thu, 01 Jan 1970 00:00:00 GMT"), "{wire}");
        assert_eq!(stub.calls().len(), usize::from(route));
    }
}

#[test]
fn stub_keeps_alive_and_sends_continue_before_collection() {
    use straumr_server::blocking::Config;
    let stub = Stub::start_with_config(
        vec![Rule::new(
            2,
            |_| true,
            |_| Response::new(straumr_server::FinalStatus::NO_CONTENT),
        )],
        Config {
            exchange: straumr_server::ExchangeConfig {
                keep_alive: true,
                ..Default::default()
            },
            ..Config::default()
        },
    )
    .unwrap();
    let mut client = connect(stub.addr);
    client
        .write_all(
            b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\nExpect: 100-continue\r\n\r\n",
        )
        .unwrap();
    let interim = b"HTTP/1.1 100 Continue\r\n\r\n";
    let mut head = [0; 25];
    client.read_exact(&mut head).unwrap();
    assert_eq!(&head, interim);
    client
        .write_all(b"abcGET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut wire = String::new();
    client.read_to_string(&mut wire).unwrap();
    assert_eq!(wire.matches("HTTP/1.1 204").count(), 2, "{wire}");
    assert_eq!(stub.calls()[0].body, b"abc");
    assert!(stub.verified());
}

#[test]
fn connection_deadline_bounds_scripted_delay() {
    use std::time::Duration;
    use straumr_server::blocking::Config;
    let (clock, total) = (HandClock::new(), Duration::from_millis(100));
    let mut config = Config::default();
    config.transport.connection_timeout = total;
    config.transport.clocks.monotonic = Some(clock.handle());
    let stub = Stub::start_with_config(
        vec![Rule::scripted(
            1,
            |_| true,
            move |_| {
                Reply::new(Response::new(straumr_server::FinalStatus::NO_CONTENT))
                    .head_delay(total * 3)
            },
        )],
        config,
    )
    .unwrap();
    let mut client = connect(stub.addr);
    client
        .write_all(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")
        .unwrap();
    eventually("the request", || stub.verified());
    advance_delay(&clock, &mut client, total);
    assert_eq!(client.read(&mut [0]).unwrap(), 0);
}

#[test]
fn web_contract_inspection_does_not_block_the_next_call() {
    let stub = Stub::start(vec![Rule::new(
        1,
        |_| true,
        |_| Response::new(straumr_server::FinalStatus::NO_CONTENT),
    )])
    .unwrap();
    let before = stub.calls();
    let mut client = connect(stub.addr);
    client
        .write_all(b"GET / HTTP/1.1\r\nHost: stub\r\n\r\n")
        .unwrap();
    let mut wire = String::new();
    client.read_to_string(&mut wire).unwrap();
    assert!(wire.starts_with("HTTP/1.1 204"));
    assert!(before.is_empty());
    assert_eq!(stub.calls().len(), 1);
}

#[test]
fn web_contract_zero_cut_off_closes_even_without_a_payload() {
    let stub = Stub::start_with_config(
        vec![Rule::scripted(
            1,
            |_| true,
            |_| Reply::new(Response::new(straumr_server::FinalStatus::OK)).cut_off(0),
        )],
        straumr_server::blocking::Config {
            exchange: straumr_server::ExchangeConfig {
                keep_alive: true,
                ..Default::default()
            },
            ..Default::default()
        },
    )
    .unwrap();
    let mut client = connect(stub.addr);
    client
        .write_all(b"GET / HTTP/1.1\r\nHost: stub\r\n\r\n")
        .unwrap();
    let mut wire = String::new();
    client.read_to_string(&mut wire).unwrap();
    assert!(wire.starts_with("HTTP/1.1 200"));
}

/// Neither the clock of the server, which nobody moves, nor the delay keeps the stub.
#[test]
fn a_stub_is_dropped_during_a_scripted_delay() {
    use std::time::Duration;
    use straumr_server::{Clocks, blocking::Config};
    use straumr_test_support::watched;
    const HOUR: Duration = Duration::from_secs(3600);
    for stands_still in [false, true] {
        watched(patience(), move || {
            let clock = HandClock::new();
            let mut config = Config::default();
            config.transport.write_timeout = Duration::MAX;
            config.transport.connection_timeout = Duration::MAX;
            if stands_still {
                config.transport.clocks = Clocks {
                    monotonic: Some(clock.handle()),
                    ..Clocks::default()
                };
            }
            let rule = Rule::scripted(
                1,
                |_| true,
                |_| {
                    let reply = Response::new(straumr_server::FinalStatus::NO_CONTENT);
                    Reply::new(reply).head_delay(HOUR)
                },
            );
            let stub = Stub::start_with_config(vec![rule], config).unwrap();
            let mut client = connect(stub.addr);
            client
                .write_all(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")
                .unwrap();
            eventually("the delay", || {
                stub.verified() && (!stands_still || clock.waits(HOUR))
            });
            drop(stub);
            let mut wire = String::new();
            client.read_to_string(&mut wire).unwrap();
            assert!(
                wire.starts_with("HTTP/1.1 204"),
                "stands_still={stands_still}: {wire}"
            );
        });
    }
}

/// RFC 9110, section 6.6.1.
#[test]
fn a_server_that_knows_no_time_sends_no_date() {
    use straumr_server::blocking::Config;
    for unix in [None, Some(std::time::Duration::ZERO)] {
        let clock = HandClock::new();
        clock.date(unix);
        let mut config = Config::default();
        config.transport.clocks.wall = clock;
        let rule = Rule::new(
            1,
            |_| true,
            |_| Response::new(straumr_server::FinalStatus::NO_CONTENT),
        );
        let stub = Stub::start_with_config(vec![rule], config).unwrap();
        let mut client = connect(stub.addr);
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
            .unwrap();
        let mut wire = String::new();
        client.read_to_string(&mut wire).unwrap();
        let dated = wire.to_ascii_lowercase().contains("\r\ndate:");
        assert_eq!(dated, unix.is_some(), "{wire}");
    }
}

#[test]
fn stub_listener_is_loopback_only_and_urls_follow_the_bound_family() {
    use std::net::TcpListener;
    let mut tested = 0;
    for address in ["127.0.0.1:0", "[::1]:0"] {
        let listener = match TcpListener::bind(address) {
            Ok(listener) => listener,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::AddrNotAvailable | std::io::ErrorKind::Unsupported
                ) =>
            {
                continue;
            }
            Err(error) => panic!("{address} failed {error}"),
        };
        let actual = listener.local_addr().unwrap();
        let stub = Stub::from_listener(listener, vec![], Default::default(), 0).unwrap();
        assert_eq!(stub.url(), format!("http://{actual}"));
        assert_eq!(stub.addr, actual);
        tested += 1;
    }
    assert!(tested > 0);
    let listener = TcpListener::bind(
        &[
            "0.0.0.0:0".parse::<std::net::SocketAddr>().unwrap(),
            "[::]:0".parse().unwrap(),
        ][..],
    )
    .unwrap();
    assert_eq!(
        Stub::from_listener(listener, vec![], Default::default(), 0)
            .err()
            .unwrap()
            .kind(),
        std::io::ErrorKind::InvalidInput
    );
}

#[test]
fn stub_verification_bounds_the_report_and_omits_extension_tokens() {
    let rules = (0..1024)
        .map(|_| Rule::new(1, |_| false, |_| unreachable!()))
        .collect();
    let stub = Stub::start_with_retention(rules, Default::default(), 0).unwrap();
    let mut client = connect(stub.addr);
    let method = "PRIVATE".repeat(128);
    write!(client, "{method} / HTTP/1.1\r\nHost: stub\r\n\r\n").unwrap();
    drop(support::until_over(&mut client));
    let report = stub.verification();
    assert_eq!(report.outstanding_rules, 1024);
    assert_eq!(report.sample, (1..=8).map(|i| (i, 1)).collect::<Vec<_>>());
    let first = report.first_unmatched.unwrap();
    assert_eq!(first.method, "extension");
    assert!(!first.retained);
    assert_eq!(stub.remaining(), vec![1; 1024]);
    let error = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| drop(stub))).unwrap_err();
    let text = error.downcast_ref::<String>().unwrap();
    assert!(!text.contains("PRIVATE"));
    assert!(text.len() < 512);
}

#[test]
fn stub_captures_before_matching_and_reserves_afterwards() {
    use std::sync::{Mutex, mpsc};
    use straumr_server::stub::Selection;
    let (entered, first) = mpsc::channel();
    let (release, gate) = mpsc::channel();
    let gate = Mutex::new(gate);
    let stub = Stub::start(vec![
        Rule::new(
            1,
            move |call| {
                if call.sequence == 1 {
                    entered.send(()).unwrap();
                    gate.lock().unwrap().recv_timeout(patience()).unwrap();
                }
                true
            },
            |_| Response::new(straumr_server::FinalStatus::NO_CONTENT),
        ),
        Rule::new(
            1,
            |_| true,
            |_| Response::new(straumr_server::FinalStatus::NOT_FOUND),
        ),
    ])
    .unwrap();
    let request = || {
        let mut client = connect(stub.addr);
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: stub\r\n\r\n")
            .unwrap();
        client
    };
    let mut earlier = request();
    first.recv_timeout(patience()).unwrap();
    let snapshot = stub.calls();
    assert_eq!(snapshot[0].selection(), None);
    drop(support::until_over(&mut request()));
    release.send(()).unwrap();
    drop(support::until_over(&mut earlier));
    assert_eq!(snapshot[0].selection(), Some(Selection::Rule(2)));
    assert_eq!(stub.calls()[1].selection(), Some(Selection::Rule(1)));
}

#[test]
fn stub_finish_returns_ownership_of_a_held_callback() {
    use std::{
        sync::{Mutex, mpsc},
        time::Duration,
    };
    let (entered, ready) = mpsc::channel();
    let (release, gate) = mpsc::channel();
    let gate = Mutex::new(gate);
    let mut config = straumr_server::blocking::Config::default();
    config.transport.clocks.monotonic = Some(HandClock::new().handle());
    config.admission.drain_timeout = Duration::MAX;
    let rule = Rule::new(
        1,
        |_| true,
        move |_| {
            entered.send(()).unwrap();
            gate.lock().unwrap().recv_timeout(patience()).unwrap();
            Response::new(straumr_server::FinalStatus::NO_CONTENT)
        },
    );
    let stub = Stub::start_with_config(vec![rule], config).unwrap();
    let mut client = connect(stub.addr);
    client
        .write_all(b"GET / HTTP/1.1\r\nHost: stub\r\n\r\n")
        .unwrap();
    ready.recv_timeout(patience()).unwrap();
    assert_eq!(stub.verification().running, 1);
    let pending = stub.finish(Duration::ZERO).unwrap_err();
    assert_eq!(pending.active, 1);
    assert!(pending.start_error.is_none());
    release.send(()).unwrap();
    drop(support::until_over(&mut client));
    let result = pending.wait();
    result.listener.unwrap();
    assert_eq!(result.verification.running, 0);
    assert_eq!(result.verification.incomplete, 0);
    assert_eq!(result.verification.deliveries.sent, 1);
}

#[test]
fn stub_finish_reports_a_bad_stream_length_without_a_drop_panic() {
    let stub = Stub::start(vec![Rule::scripted(
        1,
        |_| true,
        |_| {
            Reply::new(Response::new(straumr_server::FinalStatus::OK))
                .stream(Some(5), [b"abc".to_vec()])
        },
    )])
    .unwrap();
    let mut client = connect(stub.addr);
    client
        .write_all(b"GET / HTTP/1.1\r\nHost: stub\r\n\r\n")
        .unwrap();
    drop(support::until_over(&mut client));
    let result = stub
        .finish(patience())
        .unwrap_or_else(|_| panic!("fixture failed to finish"));
    result.listener.unwrap();
    assert_eq!(result.verification.outstanding_rules, 0);
    assert_eq!(result.verification.deliveries.failed, 1);
    assert_eq!(
        result.verification.deliveries.first_failure.unwrap().cause,
        straumr_diagnostics::ServerCause::Application
    );
}
