//! How an exchange ends, and what a stream gives back on the way there.
use super::*;

fn ping(payload: [u8; 8]) -> Vec<u8> {
    Client::bare()
        .frame(&Frame::Ping { ack: true, payload })
        .take()
}

#[test]
fn an_exchange_ends_only_behind_its_response() {
    let (mut conn, mut reader) = open(Config::new());
    let mut c = Client::bare();
    run_ok(&mut conn, &c.post(1, &[]).get(3, "/").take());
    let refused = |conn: &mut ServerConn, stream| {
        let before = (conn.output().len(), conn.open_streams());
        assert_eq!(conn.end_exchange(sid(stream)), Err(SendError::Unfinished));
        assert_eq!((conn.output().len(), conn.open_streams()), before);
    };
    // The request of the second is complete, which does not make its response so.
    for stream in [1, 3] {
        refused(&mut conn, stream);
        let interim = conn.send_headers(
            sid(stream),
            crate::status::EARLY_HINTS,
            &[],
            AfterHeaders::More,
        );
        assert_eq!(interim, Ok(ResponsePlan::Interim));
        refused(&mut conn, stream);
        let head = conn.send_headers(sid(stream), crate::status::OK, &[], AfterHeaders::More);
        assert_eq!(head, Ok(ResponsePlan::Body));
        let sent = conn.send_data(sid(stream), DataOffer::More(b"ab"));
        assert_eq!(sent, Ok(SendProgress::Taken(2)));
        refused(&mut conn, stream);
        let _ = reader.read(&mut conn);
        let sent = conn.send_data(sid(stream), DataOffer::End(b"c"));
        assert_eq!(sent, Ok(SendProgress::Ended(1)));
        assert_eq!(conn.end_exchange(sid(stream)), Ok(()));
        assert_eq!(conn.reply_end(), conn.output_end());
        let mut out = vec![Out::Data {
            stream,
            len: 1,
            end: true,
        }];
        if stream == 1 {
            out.push(Out::Rst {
                stream,
                code: ErrorCode::NO_ERROR,
            });
        }
        // Again changes nothing.
        assert_eq!(conn.end_exchange(sid(stream)), Ok(()));
        assert_eq!(reader.read(&mut conn), out);
    }
    // Nor does one that is still to come, and it can come.
    assert_eq!(conn.end_exchange(sid(5)), Ok(()));
    assert!(matches!(
        run(&mut conn, &c.get(5, "/").take())[..],
        [Ev::Request { stream: 5, .. }]
    ));
}

/// The answer to the `PING` of the shutdown came before the reply, so it proves
/// nothing of that, nor of the reset behind it.
#[test]
fn the_reset_behind_a_reply_needs_a_confirmation_of_its_own() {
    let (mut conn, mut reader) = open(Config::new());
    run_ok(&mut conn, &Client::bare().post(1, &[]).take());
    conn.shutdown();
    let _ = reader.read(&mut conn);
    run_ok(&mut conn, &ping(SHUTDOWN_PING));
    assert!(conn.replies_confirmed());
    let head = conn.send_headers(sid(1), crate::status::OK, &[], AfterHeaders::End);
    assert_eq!(head, Ok(ResponsePlan::Ended));
    let reply = conn.output().len();
    assert_eq!(conn.end_exchange(sid(1)), Ok(()));
    assert!(conn.is_done() && !conn.replies_confirmed());
    // The client has the whole reply, and not the reset.
    conn.consume_output(reply).unwrap();
    conn.flushed();
    assert!(conn.reply_pending());
    assert_eq!(conn.ping(), Probe::Queued);
    let (probe, _) = conn.probes.normal.unwrap();
    let _ = reader.read(&mut conn);
    run_ok(&mut conn, &ping(probe));
    assert!(conn.replies_confirmed());
}

/// One frame leads to one update of each window at most, whatever it gives back,
/// and the round trip that it begins has what those allow in it.
#[test]
fn what_a_frame_gives_back_goes_out_together_and_ahead_of_the_sample() {
    let now = straumr_base::time::Reading::system();
    let small = Config::new()
        .try_stream_window(65_535)
        .and_then(|c| c.try_connection_window(65_535))
        .unwrap()
        .window_growth(WindowGrowth::DEFAULT);
    let padded = |end_stream| Frame::Data {
        stream: sid(1),
        end_stream,
        data: &[0; 16_000],
        padding: Some(100),
    };
    for end in [false, true] {
        let (mut conn, mut reader) = open(small.auto_release(true));
        let mut c = Client::bare();
        run_ok(&mut conn, &c.post(1, &[]).frame(&padded(false)).take());
        assert_eq!(reader.read(&mut conn), []);
        feed_all(&mut conn, &c.frame(&padded(end)).take());
        assert!(matches!(
            conn.poll_at(now).unwrap(),
            Some(Event::Data { data, .. }) if data.len() == 16_000
        ));
        let window = |stream| Out::Window {
            stream,
            inc: 2 * 16_101,
        };
        // A body that has ended needs no more of its own window.
        let mut out = vec![window(0), Out::Ping { ack: false }];
        if !end {
            out.insert(0, window(1));
        }
        assert_eq!(reader.read(&mut conn), out);
    }
}

/// The last frame of an upload whose reply is out gives back what the application
/// still has as well, once.
#[test]
fn the_last_frame_of_an_upload_returns_all_that_was_held() {
    for parked in [false, true] {
        let (mut conn, _) = open(Config::new());
        let mut c = Client::bare();
        run_ok(&mut conn, &c.post(1, &[]).data(1, &[0; 50], false).take());
        conn.set_parked(sid(1), parked);
        let before = conn.recv_window.pending();
        assert_eq!(before, if parked { 50 } else { 0 });
        let head = conn.send_headers(sid(1), crate::status::OK, &[], AfterHeaders::End);
        assert_eq!(head, Ok(ResponsePlan::Ended));
        run_ok(
            &mut conn,
            &c.frame(&Frame::Data {
                stream: sid(1),
                end_stream: true,
                data: &[0; 7],
                padding: Some(2),
            })
            .take(),
        );
        assert_eq!(conn.open_streams(), 0);
        assert_eq!(conn.recv_window.pending(), 50 + 7 + 3);
        conn.release(sid(1), 57);
        assert_eq!(conn.recv_window.pending(), 50 + 7 + 3);
    }
}

/// The client can have used up the window as it was when the last stream was
/// named. What the reset gives back is not part of that.
#[test]
fn the_end_of_reset_credit_freezes_the_window_before_anything_is_returned() {
    let (mut conn, _) = open(Config::new().reset_budget(ResetBudget {
        burst: 0,
        per_response: 0,
    }));
    let mut c = Client::bare();
    let _ = c
        .post(1, &[(b"content-length", b"10")])
        .data(1, &[0; 4], false);
    run_ok(&mut conn, &c.take());
    let events = run(&mut conn, &c.data(1, &[0; 20], false).take());
    assert!(
        matches!(events[..], [Ev::ResetsSpent, Ev::Reset { stream: 1, .. }]),
        "{events:?}"
    );
    assert_eq!(conn.side.excluded_window.pending(), 0);
    assert_eq!(conn.recv_window.pending(), 24);
}

/// An even ID can be beyond the last stream as well, and is looked at no more than
/// others there. Only a priority has to name a stream that a request could have.
#[test]
fn an_even_stream_beyond_the_final_goaway_is_left_out_like_others() {
    for priority in [false, true] {
        let (mut conn, _) = open(Config::new());
        let mut c = Client::bare();
        run_ok(&mut conn, &c.get(1, "/").take());
        conn.shutdown();
        conn.consume_output(conn.output().len()).unwrap();
        run_ok(&mut conn, &ping(SHUTDOWN_PING));
        if priority {
            let _ = c.frame(&Frame::PriorityUpdate {
                prioritized: sid(2),
                field: b"u=1",
            });
            let wrong = Violation::BadStreamId { stream: sid(2) };
            assert_eq!(
                run(&mut conn, &c.take()),
                [Ev::Error(ConnErrorKind::Protocol(wrong))]
            );
        } else {
            assert_eq!(run(&mut conn, &c.data(2, b"x", true).take()), []);
        }
    }
}

/// The answer to a `PING` between the two speaks of the reply alone.
#[test]
fn a_probe_ahead_of_the_reset_does_not_confirm_it() {
    let (mut conn, mut reader) = open(Config::new());
    run_ok(&mut conn, &Client::bare().post(1, &[]).take());
    let head = conn.send_headers(sid(1), crate::status::OK, &[], AfterHeaders::End);
    assert_eq!(head, Ok(ResponsePlan::Ended));
    let reply = conn.reply_end();
    assert_eq!(conn.ping(), Probe::Queued);
    let (probe, _) = conn.probes.normal.unwrap();
    assert_eq!(conn.end_exchange(sid(1)), Ok(()));
    let _ = reader.read(&mut conn);
    run_ok(&mut conn, &ping(probe));
    assert!(conn.acknowledged() >= reply && !conn.replies_confirmed());
}

/// Each update counts as an answer that the client has to read, so what one frame
/// gives back takes one place, however much of it there is from before.
#[test]
fn a_last_frame_leads_to_one_update_of_the_connection() {
    let small = Config::new()
        .try_connection_window(65_535)
        .and_then(|c| c.try_max_frame_size(32_768))
        .and_then(|c| c.try_max_unread_answers(2))
        .unwrap();
    let head = |conn: &mut ServerConn| {
        let sent = conn.send_headers(sid(1), crate::status::OK, &[], AfterHeaders::End);
        assert_eq!(sent, Ok(ResponsePlan::Ended));
    };
    let window = |inc| Out::Window { stream: 0, inc };

    // An earlier release becomes due with the frame that retires the stream.
    let (mut conn, mut reader) = open(small);
    let mut c = Client::bare();
    let _ = c.post(1, &[]).data(1, &[0; 30_000], false);
    run_ok(&mut conn, &c.data(1, &[0; 23_535], false).take());
    head(&mut conn);
    conn.release(sid(1), 10_000);
    let _ = reader.read(&mut conn);
    run_ok(&mut conn, &c.data(1, &[0; 3000], true).take());
    assert_eq!(conn.open_streams(), 0);
    assert_eq!(reader.read(&mut conn), [window(56_535)]);

    // A frame at fault, and what was held before it.
    let (mut conn, mut reader) = open(small);
    let mut c = Client::bare();
    let _ = c.post(1, &[(b"content-length", b"40000")]);
    run_ok(&mut conn, &c.data(1, &[0; 30_000], false).take());
    assert_eq!(reader.read(&mut conn), []);
    run_ok(&mut conn, &c.data(1, &[0; 30_000], false).take());
    let out = reader.read(&mut conn);
    assert!(
        matches!(
            out[..],
            [
                Out::Rst { stream: 1, .. },
                Out::Window {
                    stream: 0,
                    inc: 60_000
                }
            ]
        ),
        "{out:?}"
    );
}

/// What is over the limit was never handed out, so its credit is not that of bytes
/// which the application still has.
#[test]
fn a_body_over_its_limit_leaves_parked_bytes_alone() {
    let limit = crate::BodyLimit(16_384);
    let config = Config::new().message_limits(Limits::new().with_max_body(limit));
    let (mut conn, _) = open(config);
    let mut c = Client::bare();
    let block = [0; 16_384];
    run_ok(&mut conn, &c.post(1, &[]).data(1, &block, false).take());
    conn.set_parked(sid(1), true);
    conn.set_parked(sid(1), false);
    assert_eq!(conn.recv_window.pending(), 16_384);
    assert_eq!(
        run(&mut conn, &c.data(1, &block, false).take()),
        [Ev::Excess(1, limit, false)]
    );
    assert_eq!(conn.recv_window.pending(), 2 * 16_384);
    let of_stream = |conn: &ServerConn| conn.streams[&sid(1)].recv_window.pending();
    assert_eq!(of_stream(&conn), 0);
    // The earlier ones still open the window of their stream, and that alone.
    conn.release(sid(1), usize::MAX);
    assert_eq!(of_stream(&conn), 16_384);
    assert_eq!(conn.recv_window.pending(), 2 * 16_384);
}
