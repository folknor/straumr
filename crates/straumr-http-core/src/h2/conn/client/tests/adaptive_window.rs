use super::*;
use std::time::Duration;

/// Moves the client's output into the server, and drains the server.
fn to_server(c: &mut ClientConn, s: &mut ServerConn) {
    let out = c.output().to_vec();
    let n = s.feed(&out);
    c.consume_output(n);
    drain_server(s);
}
/// Moves all the server's output into the client; returns the body bytes.
fn to_client(s: &mut ServerConn, c: &mut ClientConn, now: Option<Instant>) -> usize {
    let mut body = 0;
    loop {
        let out = s.output().to_vec();
        if out.is_empty() {
            return body;
        }
        let n = c.feed(&out);
        s.consume_output(n);
        for e in drain_client_at(c, now) {
            match e {
                C::Data { data, .. } => body += data.len(),
                C::Error(e) => panic!("{e:?}"),
                _ => {}
            }
        }
    }
}

#[test]
fn adaptive_window_keeps_growing_across_samples() {
    let mut c = ClientConn::new(Config::new().try_stream_window(65_535).unwrap());
    let mut s = ServerConn::new(Config::new().try_max_output(1 << 26).unwrap());
    let mut now = Instant::now();
    pump(&mut c, &mut s);
    let stream = c.send_request(&get("/big"), true).unwrap();
    to_server(&mut c, &mut s);
    assert_eq!(
        s.send_headers(stream, crate::status::OK, &[], false),
        Ok(ResponsePlan::Body)
    );
    let chunk = vec![7u8; 1 << 20];
    let mut windows = vec![c.config.stream_window];
    let mut per_trip = vec![];
    for _ in 0..12 {
        // One round trip: the server fills what window it has, the client
        // reads it and pings, and the answer comes back 100 ms later.
        now += Duration::from_secs(11);
        while s.send_data(stream, &chunk, false).unwrap() > 0 {}
        per_trip.push(to_client(&mut s, &mut c, Some(now)));
        to_server(&mut c, &mut s);
        now += Duration::from_millis(100);
        to_client(&mut s, &mut c, Some(now));
        to_server(&mut c, &mut s);
        windows.push(c.config.stream_window);
    }
    // Growth does not stop after the first sample, and it reaches the cap.
    let grown = windows.windows(2).filter(|w| w[1] > w[0]).count();
    assert!(grown >= 5, "{windows:?}");
    assert_eq!(
        windows.last(),
        Some(&crate::tuning::WIDEST_WINDOW),
        "{windows:?}"
    );
    assert!(c.config.connection_window >= crate::tuning::WIDEST_WINDOW);
    // And the server could use it: a round trip carries the window.
    assert!(
        per_trip.last().is_some_and(|n| *n > 8 << 20),
        "{per_trip:?}"
    );

    // Without the time nothing pings and nothing grows.
    let mut c = ClientConn::new(Config::new().try_stream_window(65_535).unwrap());
    let mut s = ServerConn::new(Config::new());
    pump(&mut c, &mut s);
    let stream = c.send_request(&get("/big"), true).unwrap();
    to_server(&mut c, &mut s);
    assert_eq!(
        s.send_headers(stream, crate::status::OK, &[], false),
        Ok(ResponsePlan::Body)
    );
    while s.send_data(stream, &chunk, false).unwrap() > 0 {}
    to_client(&mut s, &mut c, None);
    assert!(!c.output().windows(8).any(|w| w == BDP_PING));
    assert_eq!(c.config.stream_window, 65_535);
}

#[test]
fn adaptive_window_grows_when_the_connection_limits_the_stream() {
    let config = Config::new()
        .try_connection_window(65_535)
        .unwrap()
        .auto_release(true);
    let mut c = ClientConn::new(config);
    let mut s = ServerConn::new(Config::new());
    let now = Instant::now();
    pump(&mut c, &mut s);
    let stream = c.send_request(&get("/big"), true).unwrap();
    to_server(&mut c, &mut s);
    assert_eq!(
        s.send_headers(stream, crate::status::OK, &[], false),
        Ok(ResponsePlan::Body)
    );
    assert_eq!(s.send_data(stream, &vec![7; 100_000], false), Ok(65_535));
    assert_eq!(to_client(&mut s, &mut c, Some(now)), 65_535);
    to_server(&mut c, &mut s);
    to_client(&mut s, &mut c, Some(now + Duration::from_millis(100)));
    to_server(&mut c, &mut s);
    assert_eq!(s.connection_send_window(), 2 * 65_535);
    assert_eq!(s.stream_send_window(stream), 256 * 1024 - 65_535);
}

/// An answer of which nobody knows when it came says nothing about the round trip. It is
/// ours all the same, so it costs the peer nothing, and it does not keep the next sample
/// from beginning.
#[test]
fn a_sample_whose_answer_has_no_time_is_dropped() {
    let config = Config::new()
        .try_stream_window(65_535)
        .unwrap()
        .auto_release(true);
    let mut c = ClientConn::new(config);
    let mut s = ServerConn::new(Config::new());
    let now = Instant::now();
    pump(&mut c, &mut s);
    // From here on a control frame that is not paid for would end the connection.
    c.config = c.config.control_budget(0, 0);
    c.ledger = Ledger::new(&c.config);
    let stream = c.send_request(&get("/big"), true).unwrap();
    to_server(&mut c, &mut s);
    let head = s.send_headers(stream, crate::status::OK, &[], false);
    assert_eq!(head, Ok(ResponsePlan::Body));
    let pings = |c: &ClientConn| c.output().windows(8).filter(|w| *w == BDP_PING).count();
    // Two full frames are half a window, so the credit for them is all given back.
    let body = vec![7; 45_000];
    for (sent, pinged, answered, window) in [
        (32_768, Some(now), None, 65_535),
        (32_768, None, None, 65_535),
        (
            45_000,
            Some(now),
            Some(now + Duration::from_millis(100)),
            90_000,
        ),
    ] {
        assert_eq!(s.send_data(stream, &body[..sent], false), Ok(sent));
        assert_eq!(to_client(&mut s, &mut c, pinged), sent);
        assert_eq!(pings(&c), usize::from(pinged.is_some()));
        to_server(&mut c, &mut s);
        to_client(&mut s, &mut c, answered);
        assert_eq!(c.config.stream_window, window);
        to_server(&mut c, &mut s);
    }
}
