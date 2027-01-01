//! Paired drivers and private invariants shared by both roles. The
//! driver needs Connection and its borrowed events. Only independent
//! wire operations belong in straumr-test-wire, which has no engine dependency.
use super::*;
use crate::h2::tests::{deliver, feed_all, sid};
use straumr_test_wire::http2 as wire;

pub(super) fn exchange(
    c: &mut ClientConn,
    s: &mut ServerConn,
    passes: usize,
    mut client: impl FnMut(&mut ClientConn),
    mut server: impl FnMut(&mut ServerConn),
) {
    for _ in 0..passes {
        let up = c.output().len();
        deliver(s, c.output(), usize::MAX, |s| {
            server(s);
            Ok(())
        })
        .unwrap();
        c.consume_output(up).unwrap();
        let down = s.output().len();
        deliver(c, s.output(), usize::MAX, |c| {
            client(c);
            Ok(())
        })
        .unwrap();
        s.consume_output(down).unwrap();
        // Consuming output can make a stream writable. Poll both sides
        // once more after the last transfer before declaring them idle.
        if up == 0 && down == 0 && c.output().is_empty() && s.output().is_empty() {
            return;
        }
    }
    panic!(
        "pump exhausted its pass budget ({passes}), {} client bytes pending, {} server bytes pending, {c:?} {s:?}",
        c.output().len(),
        s.output().len()
    )
}

pub(super) fn pair(server: Config) -> (ClientConn, ServerConn) {
    let mut c = ClientConn::new(Config::new());
    let mut s = ServerConn::new(server);
    exchange(
        &mut c,
        &mut s,
        64,
        |c| assert!(c.poll().unwrap().is_none()),
        |s| assert!(s.poll().unwrap().is_none()),
    );
    assert!(c.settings_acked() && s.settings_acked());
    (c, s)
}

pub(super) fn get(path: &str) -> RequestParts<'_> {
    with_method(crate::Method::GET, path)
}
pub(super) fn with_method(method: crate::Method, path: &str) -> RequestParts<'_> {
    RequestParts {
        target: crate::h2::conn::RequestTarget::origin(
            method,
            Scheme::Https,
            crate::Authority::parse("example.com").unwrap(),
            crate::OriginForm::parse(path).unwrap(),
        )
        .unwrap(),
        fields: &[],
        marks: RequestMarks::default(),
    }
}

fn acknowledge<R: Role>(conn: &mut Connection<R>, payload: &[u8]) {
    feed_all(conn, &wire::built(wire::PING, wire::ACK, 0, payload));
    assert!(conn.poll().unwrap().is_none());
    assert!(conn.pending_ping().is_none());
}

fn take<R: Role>(conn: &mut Connection<R>) -> Vec<u8> {
    let out = conn.output().to_vec();
    conn.consume_output(out.len()).unwrap();
    out
}

fn probe<R: Role>(conn: &mut Connection<R>, sequence: u64) {
    assert_eq!(conn.ping(), Probe::Queued);
    assert_eq!(conn.ping(), Probe::Outstanding);
    assert!(conn.pending_ping().is_some());
    let out = take(conn);
    assert_eq!(out, wire::built(wire::PING, 0, 0, &sequence.to_be_bytes()));
    acknowledge(conn, &sequence.to_be_bytes());
}

#[test]
fn matching_acks_are_exempt_once() {
    fn check<R: Role>(mut c: Connection<R>) {
        let budget = c.config.get_control_budget();
        let count = u64::from(budget.burst) + 100;
        for n in 1..=count {
            probe(&mut c, n);
        }
        let ack = wire::built(wire::PING, wire::ACK, 0, &count.to_be_bytes());
        feed_all(&mut c, &ack.repeat(budget.burst as usize + 1));
        assert_eq!(
            c.poll().unwrap_err().budget(),
            Some(ConnectionBudget::Control(budget))
        );
        assert_eq!(c.ping(), Probe::Finished);
    }
    let (c, s) = pair(Config::new());
    check(c);
    check(s);
}

#[test]
fn probe_payloads_stay_clear_of_the_reserved_ones() {
    for reserved in [SHUTDOWN_PING, BDP_PING] {
        assert_ne!(reserved[0], 0);
    }
    fn check<R: Role>(mut c: Connection<R>) {
        c.probes.sequence.0 = u64::MAX >> 8;
        probe(&mut c, 0);
    }
    let (c, s) = pair(Config::new());
    check(c);
    check(s);
}

#[test]
fn shutdown_is_idempotent_and_only_the_server_waits_for_confirmation() {
    fn check<R: Role>(mut c: Connection<R>, server: bool) {
        c.shutdown();
        c.shutdown();
        assert!(c.pending_ping().is_none());
        let mut out = take(&mut c);
        if server {
            let first = wire::frame(&out).unwrap();
            assert_eq!(first.kind, wire::GOAWAY);
            assert_eq!(wire::number(first.payload), Some(StreamId::MAX.value()));
            assert_eq!(
                out[first.len..],
                wire::built(wire::PING, 0, 0, &SHUTDOWN_PING)
            );
            assert!(!c.is_done());
            acknowledge(&mut c, &SHUTDOWN_PING);
            out = take(&mut c);
        }
        assert_eq!(out, wire::built(wire::GOAWAY, 0, 0, &[0; 8]));
        assert!(c.is_done());
        if server {
            probe(&mut c, 1);
            assert!(c.is_done());
        } else {
            assert_eq!(c.ping(), Probe::Finished);
        }
        c.close(ErrorCode::NO_ERROR);
        assert_eq!(c.ping(), Probe::Finished);
    }
    let (c, s) = pair(Config::new());
    check(c, false);
    check(s, true);
}

#[test]
fn window_credit_is_bounded_even_after_useful_work() {
    fn check<R: Role>(mut c: Connection<R>, stream: u32) {
        let budget = c.config.get_control_budget();
        c.reset(sid(3), ErrorCode::CANCEL);
        for _ in 0..budget.burst * 2 {
            let _paid = c.ledger.work();
        }
        let update = wire::built(wire::WINDOW, 0, stream, &1u32.to_be_bytes());
        feed_all(&mut c, &update.repeat(budget.burst as usize + 1));
        loop {
            match c.poll() {
                Err(e) => {
                    assert_eq!(e.budget(), Some(ConnectionBudget::Control(budget)));
                    break;
                }
                Ok(Some(Event::Writable { .. })) => {}
                other => panic!("{other:?}"),
            }
        }
    }
    for stream in [0, 1, 3] {
        let (mut c, mut s) = pair(Config::new());
        for n in [1, 3] {
            assert_eq!(
                c.send_request(&get("/"), AfterHeaders::End).unwrap(),
                sid(n)
            );
        }
        feed_all(&mut s, &take(&mut c));
        for _ in 0..2 {
            assert!(matches!(s.poll().unwrap(), Some(Event::Request { .. })));
        }
        check(c, stream);
        check(s, stream);
    }
}

#[test]
fn settings_partial_feed() {
    let cfg = Config::new();
    let cap = crate::h2::tuning::input_capacity(cfg.get_max_frame_size());
    let mut conn = ClientConn::new(cfg);
    assert_eq!(conn.feed(&vec![0; cap - 1]), cap - 1);
    assert_eq!(conn.feed(&[1, 2]), 1);
    assert_eq!(conn.feed(&[3]), 0);
}
