#![cfg(feature = "stub")]
use std::io::{Read, Write};
use straumr_server::{
    Response,
    stub::{Reply, Rule, Stub},
};
use straumr_test_host::{Peer, read_head};
use straumr_test_support::HandClock;
use straumr_test_wait::{eventually, patience};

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
                let reply = Reply::stream(
                    straumr_server::FinalStatus::OK,
                    length,
                    [b"abc".to_vec(), b"def".to_vec()],
                );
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
fn reset_instead_of_a_fin() {
    for cut in [None, Some(4)] {
        let stub = Stub::start(vec![Rule::scripted(
            1,
            |_| true,
            move |_| match cut {
                None => Reply::disconnect().reset(),
                Some(n) => Reply::stream(
                    straumr_server::FinalStatus::OK,
                    Some(6),
                    [b"abcdef".to_vec()],
                )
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
    eventually("the scripted wait", || {
        clock.waiting(straumr_test_support::Wait::One(delay))
    });
    client.set_read_timeout(straumr_base::time::Timeout::After(
        std::time::Duration::ZERO,
    ));
    let error = client.peek(&mut [0]).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
    client.set_read_timeout(straumr_base::time::Timeout::After(patience()));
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
            Reply::complete_stream(straumr_server::FinalStatus::OK, [vec![b'a'], vec![b'b']])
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
            let mut config = Config {
                exchange: straumr_server::ExchangeConfig {
                    head_errors,
                    head_timeouts: straumr_server::HeadTimeouts {
                        head: straumr_base::time::Timeout::After(Duration::from_millis(100)),
                        idle: None,
                    },
                    ..Default::default()
                },
                ..Config::default()
            };
            let (listener, mut client) = crate::queued_head(&mut config, input);
            let stub = Stub::from_listener(
                listener,
                vec![],
                config,
                straumr_server::stub::DEFAULT_RETAINED_CALLS,
            )
            .unwrap();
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
                let mut response = straumr_server::Head::new(straumr_server::FinalStatus::OK);
                if call.head.view().path() == "/bad" {
                    response = response.header("content-length", "7");
                }
                Reply::stream(response, None, [b"payload".to_vec()])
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
    assert_eq!(failure.cause, straumr_server::FailureCause::Application);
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
                    unknown_expectations: if route {
                        straumr_server::UnknownExpectations::Route
                    } else {
                        straumr_server::UnknownExpectations::Refuse
                    },
                    ..Default::default()
                },
                transport: straumr_server::TransportConfig {
                    clocks: Clocks {
                        wall: straumr_base::Shared::new(HandClock::dated(
                            straumr_base::time::UnixSecond::EPOCH,
                        )),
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
    config.transport.connection_timeout = straumr_base::time::Timeout::After(total);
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
    use straumr_test_wait::watched;
    const HOUR: Duration = Duration::from_secs(3600);
    for stands_still in [false, true] {
        watched(patience(), move || {
            let clock = HandClock::new();
            let mut config = Config::default();
            config.transport.write_timeout = straumr_base::time::Timeout::Off;
            config.transport.connection_timeout = straumr_base::time::Timeout::Off;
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
                stub.verified()
                    && (!stands_still || clock.waiting(straumr_test_support::Wait::One(HOUR)))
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
    for unix in [None, Some(straumr_base::time::UnixSecond::EPOCH.into())] {
        let clock = HandClock::new();
        clock.date(unix);
        let mut config = Config::default();
        config.transport.clocks.wall = straumr_base::Shared::new(clock);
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

mod accounting;
