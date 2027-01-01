use super::*;

/// Shuts the socket down if `work` waits too long.
fn with_shutdown(near: TimedSocket, work: impl FnOnce(TimedSocket)) {
    let clone = near.get_ref().try_clone().unwrap();
    let shut = move || clone.shutdown(std::net::Shutdown::Both).unwrap();
    straumr_test_wait::guarded(shut, || work(near));
}

const TICK: Duration = Duration::from_millis(60);

fn pings(interval: Duration) -> Keepalive {
    Keepalive::new().with_ping_interval(straumr_ws::NonZeroDuration::new(interval).unwrap())
}

/// The only thing set is the keepalive, and one call of `read` does it all.
#[test]
fn test_blocking_keepalive_runs_while_a_read_waits() {
    let (near, mut far) = unlimited();
    let peer = thread::spawn(move || {
        let mut heard = Vec::new();
        far.read_to_end(&mut heard).unwrap();
        heard
    });
    with_shutdown(near, |near| {
        let conn = straumr_ws::ConnectionOptions::new()
            .with_keepalive(pings(TICK).with_idle_timeout(TICK * 3))
            .server();
        let mut ws = WebSocket::from_upgraded(near, &[], conn);
        let begun = Instant::now();
        assert!(matches!(
            ws.read(),
            Err(Error::Protocol(WsError::IdleTimeout))
        ));
        assert!(begun.elapsed() >= TICK * 3);
        ws.get_ref()
            .get_ref()
            .shutdown(std::net::Shutdown::Write)
            .unwrap();
        let heard = straumr_test_wait::joined("the peer", straumr_test_wait::patience(), peer);
        assert_eq!(heard[..2], [0x89, 8], "a Ping");
        assert_eq!(heard[10..], server_frame(8, true, &close_payload(1001, "")));
    });
}

/// The defaults protect without a read timeout too, here with shorter times.
#[test]
fn test_blocking_message_and_close_timeouts_need_no_read_timeout() {
    let (near, mut far) = unlimited();
    far.write_all(&client_frame(1, false, b"never finished"))
        .unwrap();
    with_shutdown(near, |near| {
        let conn = straumr_ws::ConnectionOptions::new()
            .with_keepalive(Keepalive::new().with_message_timeout(TICK))
            .server();
        let mut ws = WebSocket::from_upgraded(near, &[], conn);
        assert!(matches!(
            ws.read(),
            Err(Error::Protocol(WsError::MessageTimeout))
        ));
    });
    let (near, _far) = unlimited();
    with_shutdown(near, |near| {
        let conn = straumr_ws::ConnectionOptions::new()
            .with_keepalive(Keepalive::new().with_close_timeout(TICK))
            .server();
        let mut ws = WebSocket::from_upgraded(near, &[], conn);
        assert!(matches!(
            ws.finish(),
            Err(Error::Protocol(WsError::CloseTimeout))
        ));
    });
}

/// It is there once although a Ping goes out meanwhile, and whole again in the next call.
#[test]
fn test_blocking_read_timeout_is_kept_across_a_ping() {
    let (mut near, _far) = unlimited();
    near.set_read_timeout(straumr_base::time::Timeout::After(TICK * 3));
    with_shutdown(near, |near| {
        let conn = straumr_ws::ConnectionOptions::new()
            .with_keepalive(pings(TICK))
            .server();
        let mut ws = WebSocket::from_upgraded(near, &[], conn);
        for _ in 0..2 {
            let begun = Instant::now();
            assert!(ws.read().unwrap_err().is_timeout());
            assert!(begun.elapsed() >= TICK * 3);
            assert_eq!(ws.connection().stats().bytes_out, 10, "one Ping");
        }
    });
}

/// It counts from the call that sets it.
#[test]
fn test_blocking_keepalive_can_be_changed() {
    let time = HandClock::new();
    let mut script = Script::default();
    for _ in 0..3 {
        script
            .reads
            .push_back(Err(io::ErrorKind::WouldBlock.into()));
    }
    let mut ws = WebSocket::from_upgraded_with_clock(
        script,
        &[],
        Connection::server(),
        straumr_host::BlockingClock::new(time.handle()).unwrap(),
    );
    let second = Duration::from_secs(1);
    assert!(ws.read().unwrap_err().is_timeout());
    time.advance(second * 100);
    ws.set_keepalive(Keepalive::new().with_idle_timeout(second * 5));
    time.advance(second * 4);
    assert!(ws.read().unwrap_err().is_timeout());
    time.advance(second);
    assert!(matches!(
        ws.read(),
        Err(Error::Protocol(WsError::IdleTimeout))
    ));
}

/// The peer reads nothing, and the socket has no write timeout.
#[test]
fn test_blocking_write_timeout_ends_a_send() {
    let (near, _far) = unlimited();
    with_shutdown(near, |near| {
        let conn = straumr_ws::ConnectionOptions::new()
            .with_write_timeout(TICK * 2)
            .server();
        let mut ws = WebSocket::from_upgraded(near, &[], conn);
        let block = vec![7; 100_000];
        let (error, took) = loop {
            let begun = Instant::now();
            if let Err(error) = ws.send_binary(&block) {
                break (error, begun.elapsed());
            }
        };
        assert!(
            matches!(error, Error::Protocol(WsError::WriteTimeout)),
            "{error:?}"
        );
        assert!(took >= TICK * 2, "{took:?}");
        // It stays that, and is told to whoever reads as well.
        for result in [ws.send_text("x"), ws.flush(), ws.read().map(drop)] {
            assert!(matches!(
                result,
                Err(Error::Protocol(WsError::WriteTimeout))
            ));
        }
        assert!(matches!(ws.read(), Err(Error::Closed)));
    });
}

/// The Pong of a read finds no room, nor does anything else.
#[cfg(unix)]
#[test]
fn test_blocking_write_timeout_covers_what_a_read_sends() {
    let straumr_test_base::Connection { near, mut far, .. } = straumr_test_base::Connection::held();
    let near = TimedSocket::new(near).unwrap();
    far.write_all(&client_frame(9, true, &[1; 100])).unwrap();
    straumr_test_base::fill(near.get_ref());
    with_shutdown(near, |near| {
        let conn = straumr_ws::ConnectionOptions::new()
            .with_write_timeout(TICK * 2)
            .server();
        let mut ws = WebSocket::from_upgraded(near, &[], conn);
        let begun = Instant::now();
        let error = loop {
            match ws.read() {
                Ok(message) => assert!(matches!(message, Message::Ping(_))),
                Err(error) => break error,
            }
        };
        assert!(
            matches!(error, Error::Protocol(WsError::WriteTimeout)),
            "{error:?}, {:?}",
            ws.connection().stats()
        );
        assert!(begun.elapsed() >= TICK * 2);
        let stats = ws.connection().stats();
        assert_eq!(
            (stats.pings_in, stats.bytes_out),
            (1, 0),
            "the Pong found room"
        );
    });
}

#[test]
fn keepalive_reset_preserves_the_fractional_start() {
    let origin = Instant::now();
    let clock = HandClock::at(origin);
    let mut ws = WebSocket::from_upgraded_with_clock(
        Script::default(),
        &[],
        Connection::server(),
        straumr_host::BlockingClock::new(clock.handle()).unwrap(),
    );
    clock.set(origin + Duration::from_micros(1900));
    ws.set_keepalive(pings(Duration::from_millis(10)));
    assert_eq!(
        ws.connection().next_deadline(),
        Some(straumr_ws::Moment::since_origin(Duration::from_micros(
            11900
        )))
    );
}
