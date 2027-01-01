use super::*;

#[test]
fn a_second_settings_ack_needs_the_window_increase_to_have_left() {
    let (mut conn, _) = open(Config::new().window_growth(WindowGrowth::DEFAULT));
    conn.grow_window(512 * 1024);
    assert!(!conn.output().is_empty());
    let ack = Client::bare()
        .frame(&Frame::Settings(Settings::ack()))
        .take();
    run_ok(&mut conn, &ack);
    assert!(!conn.settings_acked());
    assert_eq!(
        run(&mut conn, &ack),
        [Ev::Error(ConnErrorKind::Protocol(
            Violation::UnsolicitedSettingsAck
        ))]
    );
}

#[test]
fn test_body_flow_control_and_release() {
    let (mut conn, mut reader) = open(
        Config::new()
            .try_stream_window(65_535)
            .unwrap()
            .try_connection_window(65_535)
            .unwrap(),
    );
    let mut c = Client::bare();
    let _ = c.post(1, &[]);
    let chunk = vec![7u8; 16_384];
    for _ in 0..3 {
        let _ = c.data(1, &chunk, false);
    }
    let evs = run(&mut conn, &c.take());
    assert_eq!(evs.len(), 4);
    // Nothing released yet: no window updates.
    assert!(reader.read(&mut conn).is_empty());
    conn.release(sid(1), 3 * 16_384);
    assert_eq!(
        reader.read(&mut conn),
        [
            Out::Window {
                stream: 1,
                inc: 3 * 16_384
            },
            Out::Window {
                stream: 0,
                inc: 3 * 16_384
            }
        ]
    );
    // Past the window: a flow-control error.
    let mut c = Client::bare();
    for _ in 0..5 {
        let _ = c.data(1, &chunk, false);
    }
    let evs = run(&mut conn, &c.take());
    assert_eq!(evs.last(), Some(&Ev::Error(ConnErrorKind::FlowControl)));
}

#[test]
fn test_send_window_and_writable() {
    let (mut conn, mut reader) = open(Config::new());
    run_ok(&mut conn, &Client::bare().get(1, "/big").take());
    assert_eq!(
        conn.send_headers(sid(1), crate::status::OK, &[], AfterHeaders::More),
        Ok(ResponsePlan::Body)
    );
    let body = vec![1u8; 100_000];
    // The peer's initial windows are 65,535.
    assert_eq!(
        conn.send_data(sid(1), DataOffer::End(&body)),
        Ok(SendProgress::Partial(65_535))
    );
    assert_eq!(
        conn.send_data(sid(1), DataOffer::End(&body[65_535..])),
        Ok(SendProgress::Partial(0))
    );
    let out = reader.read(&mut conn);
    assert_eq!(
        out.iter().filter(|o| matches!(o, Out::Data { .. })).count(),
        4
    );
    let mut c = Client::bare();
    let _ = c
        .frame(&Frame::WindowUpdate {
            stream: FlowTarget::Connection,
            increment: Increment::new(100_000).unwrap(),
        })
        .frame(&Frame::WindowUpdate {
            stream: FlowTarget::Stream(sid(1)),
            increment: Increment::new(100_000).unwrap(),
        });
    let evs = run(&mut conn, &c.take());
    assert_eq!(evs, [Ev::Writable(1)]);
    assert_eq!(
        conn.send_data(sid(1), DataOffer::End(&body[65_535..])),
        Ok(SendProgress::Ended(100_000 - 65_535))
    );
    assert_eq!(conn.open_streams(), 0);
}

#[test]
fn test_peer_initial_window_change_applies_to_open_streams() {
    let (mut conn, _) = open(Config::new());
    run_ok(&mut conn, &Client::bare().get(1, "/").take());
    assert_eq!(
        conn.send_headers(sid(1), crate::status::OK, &[], AfterHeaders::More),
        Ok(ResponsePlan::Body)
    );
    let mut c = Client::bare();
    let _ = c.frame(&Frame::Settings(
        Settings::from_payload(&[0, 4, 0, 0, 0, 10]).unwrap(),
    ));
    run_ok(&mut conn, &c.take());
    // The window shrank to 10.
    assert_eq!(
        conn.send_data(sid(1), DataOffer::More(&[0; 100]))
            .map(SendProgress::accepted),
        Ok(10)
    );
    // An update that would take an open stream's window over 2^31 - 1.
    let mut c = Client::bare();
    let _ = c.frame(&Frame::Settings(
        Settings::from_payload(&[0, 4, 0x7f, 0xff, 0xff, 0xff]).unwrap(),
    ));
    let _ = c.frame(&Frame::WindowUpdate {
        stream: FlowTarget::Stream(sid(1)),
        increment: Increment::new(100).unwrap(),
    });
    let evs = run(&mut conn, &c.take());
    assert!(
        evs.contains(&Ev::Reset {
            stream: 1,
            outcome: ResetOutcome::Other(ResetCause::Local(StreamError::FlowControl)),
        }),
        "{evs:?}"
    );
}

#[test]
fn draining_output_wakes_a_partial_write() {
    let (mut conn, mut reader) = open(Config::new().try_max_output(12).unwrap());
    run_ok(&mut conn, &Client::bare().get(1, "/").take());
    assert_eq!(
        conn.send_headers(sid(1), crate::status::OK, &[], AfterHeaders::More),
        Ok(ResponsePlan::Body)
    );
    let _ = reader.read(&mut conn);
    assert_eq!(
        conn.send_data(sid(1), DataOffer::End(b"abcdef"))
            .map(SendProgress::accepted),
        Ok(3)
    );
    assert_eq!(conn.output().len(), 12);
    conn.consume_output(9).unwrap();
    assert!(conn.poll().unwrap().is_none());
    conn.consume_output(1).unwrap();
    assert!(matches!(conn.poll().unwrap(), Some(Event::Writable { stream }) if stream == sid(1)));
    assert!(conn.poll().unwrap().is_none());
    conn.consume_output(2).unwrap();
    assert_eq!(
        conn.send_data(sid(1), DataOffer::End(b"def"))
            .map(SendProgress::accepted),
        Ok(3)
    );
    assert_eq!(conn.open_streams(), 0);
}

/// The connection has them back, the stream does not.
#[test]
fn bytes_that_are_let_go_of_leave_the_window_of_their_stream_alone() {
    let config = Config::new()
        .try_stream_window(65_535)
        .unwrap()
        .try_connection_window(65_535)
        .unwrap();
    let (mut conn, mut reader) = open(config);
    let mut c = Client::bare();
    let _ = c.post(1, &[]);
    run_ok(&mut conn, &c.take());
    let block = [0; 16_384];
    for _ in 0..2 {
        run_ok(&mut conn, &c.data(1, &block, false).take());
    }
    assert!(reader.read(&mut conn).is_empty());
    conn.discard(sid(1), usize::MAX);
    let window = |stream, inc| Out::Window { stream, inc };
    assert_eq!(reader.read(&mut conn), [window(0, 32_768)]);
    // They count once.
    conn.discard(sid(1), 1);
    conn.release(sid(1), 1);
    conn.reset(sid(1), ErrorCode::NO_ERROR);
    assert_eq!(reader.read(&mut conn).len(), 1);
}

/// What nobody reads for now leaves the connection's window alone, and is paid
/// back once, whenever it is read.
#[test]
fn a_parked_body_counts_against_its_own_window_alone() {
    let window = |stream, inc| Out::Window { stream, inc };
    let config = Config::new()
        .try_stream_window(65_535)
        .unwrap()
        .try_connection_window(65_535)
        .unwrap();
    let block = [0; 16_384];
    let (mut conn, mut reader) = open(config);
    let mut c = Client::bare();
    run_ok(&mut conn, &c.post(1, &[]).post(3, &[]).take());
    run_ok(
        &mut conn,
        &c.data(1, &block, false).data(1, &block, false).take(),
    );
    assert!(reader.read(&mut conn).is_empty());
    // What there is goes back, once, and what still comes.
    conn.set_parked(sid(1), true);
    assert_eq!(reader.read(&mut conn), [window(0, 32_768)]);
    conn.set_parked(sid(1), true);
    run_ok(
        &mut conn,
        &c.data(1, &block, false).data(1, &block[1..], false).take(),
    );
    assert_eq!(reader.read(&mut conn), [window(0, 32_767)]);
    // The other stream has the whole window, and nobody else holds any of it.
    for _ in 0..3 {
        run_ok(&mut conn, &c.data(3, &block, false).take());
    }
    run_ok(&mut conn, &c.data(3, &block[1..], false).take());
    assert_eq!(
        (conn.recv_window.left(), conn.recv_window.pending()),
        (0, 0)
    );
    conn.release(sid(3), usize::MAX);
    let _ = reader.read(&mut conn);
    // Read later, it opens the window of its stream and no other.
    conn.set_parked(sid(1), false);
    conn.release(sid(1), 40_000);
    assert_eq!(reader.read(&mut conn), [window(1, 40_000)]);
    // One read over what was parked and what came since.
    run_ok(&mut conn, &c.data(1, &block, true).take());
    let before = conn.recv_window.pending();
    conn.release(sid(1), 25_535 + 16_384);
    assert_eq!(conn.recv_window.pending(), before + 16_384);
    conn.release(sid(1), usize::MAX);
    conn.discard(sid(1), usize::MAX);
    assert_eq!(conn.recv_window.pending(), before + 16_384);

    // It is gone, and only what was not parked is given back for that.
    for reset_by_peer in [false, true] {
        let (mut conn, mut reader) = open(config);
        let mut c = Client::bare();
        run_ok(&mut conn, &c.post(1, &[]).data(1, &block, false).take());
        conn.set_parked(sid(1), true);
        conn.set_parked(sid(1), false);
        run_ok(&mut conn, &c.data(1, &[0; 100], false).take());
        assert_eq!(conn.recv_window.pending(), 16_384);
        if reset_by_peer {
            run_ok(&mut conn, &rst(1));
        } else {
            conn.reset(sid(1), ErrorCode::CANCEL);
            run_ok(&mut conn, &c.data(1, &[0; 50], true).take());
        }
        let late = if reset_by_peer { 0 } else { 50 };
        assert_eq!(conn.recv_window.pending(), 16_484 + late);
        conn.set_parked(sid(1), true);
        conn.release(sid(1), 1);
        assert_eq!(conn.recv_window.pending(), 16_484 + late);
        let _ = reader.read(&mut conn);
    }
}

/// Three uploads that nobody reads hold most of the connection window. The
/// fourth is read, and needs what it gives back.
#[test]
fn freed_credit_is_announced_while_other_streams_hold_the_window() {
    let (mut conn, mut reader) = open(Config::new());
    let mut c = Client::bare();
    let block = [0; 16_384];
    for id in [1, 3, 5] {
        let _ = c.post(id, &[]);
        for _ in 0..16 {
            let _ = c.data(id, &block, false);
        }
    }
    run_ok(&mut conn, &c.take());
    assert!(reader.read(&mut conn).is_empty());
    run_ok(&mut conn, &c.post(7, &[]).take());
    for _ in 0..8 {
        run_ok(&mut conn, &c.data(7, &block, false).take());
        conn.release(sid(7), block.len());
    }
    assert!(reader.read(&mut conn).contains(&Out::Window {
        stream: 0,
        inc: 131_072
    }));
}

/// Also if it was released before the client ran out.
#[test]
fn freed_credit_is_announced_to_a_stream_that_has_none_left() {
    let update = |inc| [Out::Window { stream: 1, inc }];
    for early in [false, true] {
        let (mut conn, mut reader) = open(Config::new().try_stream_window(65_535).unwrap());
        let mut c = Client::bare();
        run_ok(&mut conn, &c.post(1, &[]).take());
        for size in [16_384, 16_384, 16_384, 16_383] {
            assert!(reader.read(&mut conn).is_empty());
            run_ok(&mut conn, &c.data(1, &vec![0; size], false).take());
            if early && conn.streams[&sid(1)].recv_window.pending() == 0 && size == 16_384 {
                conn.release(sid(1), 10_000);
            }
        }
        if early {
            // The last frame itself brings it.
            assert_eq!(reader.read(&mut conn), update(10_000));
        } else {
            assert!(reader.read(&mut conn).is_empty());
            conn.release(sid(1), 0);
            assert!(reader.read(&mut conn).is_empty());
            conn.release(sid(1), 20_000);
            assert_eq!(reader.read(&mut conn), update(20_000));
        }
    }
}

#[test]
fn a_closed_connection_has_no_send_window() {
    let (mut conn, _) = open(Config::new());
    assert_eq!(conn.connection_send_window(), 65_535);
    conn.close(ErrorCode::NO_ERROR);
    assert_eq!(conn.connection_send_window(), 0);
}

#[test]
fn the_send_windows_are_told() {
    let (mut conn, _) = open(Config::new());
    run_ok(&mut conn, &Client::bare().get(1, "/").take());
    let windows = |conn: &ServerConn| {
        let stream = conn.stream_send_window(sid(1));
        (stream, conn.connection_send_window())
    };
    assert_eq!(windows(&conn), (65_535, 65_535));
    let sent = conn.send_headers(sid(1), crate::status::OK, &[], AfterHeaders::More);
    assert_eq!(sent, Ok(ResponsePlan::Body));
    assert_eq!(
        conn.send_data(sid(1), DataOffer::End(&[0; 100]))
            .map(SendProgress::accepted),
        Ok(100)
    );
    assert_eq!(windows(&conn), (0, 65_435));
}

#[test]
fn writable_accounts_for_other_streams_between_polls() {
    let (mut conn, mut reader) = open(Config::new().try_max_output(10).unwrap());
    run_ok(&mut conn, &Client::bare().get(1, "/a").get(3, "/b").take());
    for id in [1, 3] {
        let _ = reader.read(&mut conn);
        assert_eq!(
            conn.send_headers(sid(id), crate::status::OK, &[], AfterHeaders::More),
            Ok(ResponsePlan::Body)
        );
        assert_eq!(
            conn.send_data(sid(id), DataOffer::End(b"x"))
                .map(SendProgress::accepted),
            Ok(0)
        );
    }
    let _ = reader.read(&mut conn);
    assert_eq!(run(&mut conn, &[]), [Ev::Writable(1), Ev::Writable(3)]);
    assert_eq!(
        conn.send_data(sid(1), DataOffer::More(b"xy"))
            .map(SendProgress::accepted),
        Ok(1)
    );
    assert_eq!(
        conn.send_data(sid(3), DataOffer::End(b"x"))
            .map(SendProgress::accepted),
        Ok(0)
    );
    let _ = reader.read(&mut conn);
    assert!(matches!(conn.poll().unwrap(), Some(Event::Writable { stream }) if stream == sid(1)));
    assert_eq!(
        conn.send_data(sid(1), DataOffer::End(b"y"))
            .map(SendProgress::accepted),
        Ok(1)
    );
    assert!(conn.poll().unwrap().is_none());
    let _ = reader.read(&mut conn);
    assert_eq!(run(&mut conn, &[]), [Ev::Writable(3)]);
}

#[test]
fn an_early_response_closes_only_the_send_window() {
    let (mut conn, _) = open(Config::new());
    let mut c = Client::bare();
    run_ok(&mut conn, &c.post(1, &[]).take());
    assert_eq!(
        conn.send_headers(sid(1), crate::status::NO_CONTENT, &[], AfterHeaders::End),
        Ok(ResponsePlan::Ended)
    );
    assert_eq!(conn.open_streams(), 1);
    assert_eq!(conn.stream_send_window(sid(1)), 0);
    let _ = c.frame(&Frame::WindowUpdate {
        stream: FlowTarget::Stream(sid(1)),
        increment: Increment::new(1).unwrap(),
    });
    assert!(run(&mut conn, &c.take()).is_empty());
    assert_eq!(conn.stream_send_window(sid(1)), 0);
    assert_eq!(
        run(&mut conn, &c.data(1, b"x", true).take()),
        [Ev::Data {
            stream: 1,
            data: b"x".to_vec(),
            end: true,
        }]
    );
}
