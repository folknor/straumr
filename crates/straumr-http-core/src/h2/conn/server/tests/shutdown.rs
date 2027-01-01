use super::*;

#[test]
fn test_graceful_shutdown() {
    let (mut conn, mut reader) = open(Config::new());
    run_ok(&mut conn, &Client::bare().get(1, "/").take());
    conn.shutdown();
    assert_eq!(
        reader.read(&mut conn),
        [
            Out::GoAway {
                last: StreamId::MAX.value(),
                code: ErrorCode::NO_ERROR
            },
            Out::Ping { ack: false }
        ]
    );
    // Stream 3 arrives before the client saw the GOAWAY: still served.
    let mut c = Client::bare();
    let _ = c.get(3, "/late").frame(&Frame::Ping {
        ack: true,
        payload: SHUTDOWN_PING,
    });
    let evs = run(&mut conn, &c.take());
    assert_eq!(
        evs,
        [Ev::Request {
            stream: 3,
            path: "/late".into(),
            end: true
        }]
    );
    assert_eq!(
        reader.read(&mut conn),
        [Out::GoAway {
            last: 3,
            code: ErrorCode::NO_ERROR
        }]
    );
    // Stream 5, after the final GOAWAY: ignored.
    assert!(run(&mut conn, &c.get(5, "/ignored").take()).is_empty());
    assert!(!conn.is_done());
    assert_eq!(
        conn.send_headers(sid(1), crate::status::NO_CONTENT, &[], AfterHeaders::End),
        Ok(ResponsePlan::Ended)
    );
    assert_eq!(
        conn.send_headers(sid(3), crate::status::NO_CONTENT, &[], AfterHeaders::End),
        Ok(ResponsePlan::Ended)
    );
    assert!(conn.is_done());
    // The client may have sent stream 5 elsewhere, and nobody takes it back.
    conn.close(ErrorCode::INTERNAL_ERROR);
    let last = reader.read(&mut conn).pop();
    assert_eq!(
        last,
        Some(Out::GoAway {
            last: 3,
            code: ErrorCode::INTERNAL_ERROR
        })
    );
}

#[test]
fn test_close_with_a_code() {
    let (mut conn, mut reader) = open(Config::new());
    conn.close(ErrorCode::SETTINGS_TIMEOUT);
    assert_eq!(
        reader.read(&mut conn),
        [Out::GoAway {
            last: 0,
            code: ErrorCode::SETTINGS_TIMEOUT
        }]
    );
    assert!(conn.is_done());
    assert_eq!(conn.poll().unwrap_err().code(), ErrorCode::SETTINGS_TIMEOUT);
}

#[test]
fn shutdown_during_partial_preface_keeps_reading_it() {
    let mut conn = ServerConn::new(Config::new());
    let wire = Client::new().get(1, "/").take();
    assert!(run(&mut conn, &wire[..7]).is_empty());
    conn.shutdown();
    assert!(matches!(
        run(&mut conn, &wire[7..]).as_slice(),
        [Ev::Request { stream: 1, .. }]
    ));
}

#[test]
fn drain_discards_whole_exchanges_above_the_cutoff() {
    let (mut conn, mut reader) = open(Config::new().try_connection_window(65535).unwrap());
    let mut c = Client::bare();
    run_ok(&mut conn, &c.get(1, "/").take());
    conn.shutdown();
    conn.consume_output(conn.output().len()).unwrap();
    let _ = c.frame(&Frame::Ping {
        ack: true,
        payload: SHUTDOWN_PING,
    });
    let _ = c
        .post(3, &[])
        .data(3, &[1; 16384], false)
        .data(3, &[2; 16384], false)
        .headers(3, &[(b"x-trailer", b"value")], true);
    assert!(run(&mut conn, &c.take()).is_empty());
    assert!(reader.read(&mut conn).contains(&Out::Window {
        stream: 0,
        inc: 32768
    }));
    assert_eq!(
        conn.send_headers(sid(1), crate::status::OK, &[], AfterHeaders::End),
        Ok(ResponsePlan::Ended)
    );
    assert!(conn.is_done());
}

/// The client has not read the final `GOAWAY` yet, and its upload can be in
/// more frames than there is credit for.
#[test]
fn data_on_its_way_beyond_the_final_goaway_is_no_flood() {
    let (mut conn, _) = open(Config::new().try_connection_window(65_535).unwrap());
    let mut c = Client::bare();
    run_ok(&mut conn, &c.get(1, "/").take());
    conn.shutdown();
    conn.consume_output(conn.output().len()).unwrap();
    let _ = c.frame(&Frame::Ping {
        ack: true,
        payload: SHUTDOWN_PING,
    });
    run_ok(&mut conn, &c.post(3, &[]).take());
    let wire = c.data(3, b"x", false).take().repeat(2000);
    assert!(run(&mut conn, &wire).is_empty());
    for _ in 0..3 {
        let _ = c.data(3, &[0; 16_384], false);
    }
    let left = vec![0u8; 65_535 - 2000 - 3 * 16_384];
    assert!(run(&mut conn, &c.data(3, &left, false).take()).is_empty());
    assert_eq!(conn.side.excluded_window.left(), 0);
    // Past that window it has read the GOAWAY, or is at fault.
    let wire = c.data(3, b"x", false).take().repeat(1001);
    assert_eq!(
        run(&mut conn, &wire),
        [Ev::Error(ConnErrorKind::Budget(ConnectionBudget::Control(
            ServerConfig::new().get_control_budget()
        )))]
    );
}

/// A server that has nothing left to serve can still ask if the client has read
/// everything, until the connection is closed.
#[test]
fn a_server_that_is_done_can_probe() {
    let (mut conn, _) = open(Config::new());
    let answer = |conn: &mut ServerConn| {
        let sent = conn.output().to_vec();
        conn.consume_output(sent.len()).unwrap();
        // A PING is the last frame.
        let payload: [u8; 8] = sent[sent.len() - 8..].try_into().unwrap();
        run_ok(
            conn,
            &Client::bare()
                .frame(&Frame::Ping { ack: true, payload })
                .take(),
        );
    };
    conn.shutdown();
    assert!(conn.pending_ping().is_none());
    answer(&mut conn);
    assert!(conn.is_done());
    conn.consume_output(conn.output().len()).unwrap();
    assert_eq!(conn.ping(), Probe::Queued);
    assert_eq!(conn.ping(), Probe::Outstanding);
    assert!(conn.pending_ping().is_some() && conn.is_done());
    answer(&mut conn);
    assert!(conn.pending_ping().is_none());
    conn.close(ErrorCode::NO_ERROR);
    assert_eq!(conn.ping(), Probe::Finished);
}
