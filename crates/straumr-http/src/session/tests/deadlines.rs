use super::*;
use straumr_base::time::Timeout;

/// The pump was held up for as long as the peer may take, by a blocked
/// runtime for example. What the peer did in time counts.
#[test]
fn what_lies_ready_comes_before_the_verdict_on_the_peer() {
    for ready in [true, false] {
        let (mut p, mut call) = pumped(h1, Timeout::Off, Body::empty());
        p.run();
        p.pass(HEAD);
        if ready {
            p.push(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\na");
        }
        p.run();
        if !ready {
            assert_eq!(call.refusal(), ErrorKind::HeadTimeout);
            continue;
        }
        let (_, mut reader) = call.answer().unwrap();
        assert_eq!(take(&mut reader, 1).unwrap(), b"a");
        p.run();
        p.pass(IDLE);
        p.push(b"b");
        p.run();
        assert_eq!(take(&mut reader, 1).unwrap(), b"b");
        p.run();
        p.pass(IDLE);
        p.run();
        let error = take(&mut reader, 1).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::IdleTimeout);
    }
}

/// The time does not run while the caller has bytes to read. It takes the
/// last of them while the pump is between its tick and its verdict.
#[test]
fn a_read_during_a_step_starts_the_idle_time_again() {
    let (mut w, first) = wired(h1);
    let mut call = w.sent(first, Body::empty());
    w.received(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\na")
        .unwrap();
    let (_, mut reader) = call.answer().unwrap();
    let idle = IDLE;
    let late = w.now + idle * 2;
    let s = &mut w.work.session;
    s.tick(late).unwrap();
    assert!(
        !s.judge(PollInterval::at(late)).unwrap().acted,
        "not read yet"
    );
    assert_eq!(take(&mut reader, 1).unwrap(), b"a");
    assert!(
        !s.judge(PollInterval::at(late)).unwrap().acted,
        "read just now"
    );
    s.tick(late).unwrap();
    let verdict = s.judge(PollInterval::at(late)).unwrap();
    assert_eq!(verdict.next, Deadline::after(late, idle));
    assert!(!verdict.acted);
    let late = late + idle;
    assert!(s.judge(PollInterval::at(late)).unwrap().acted);
    let error = take(&mut reader, 1).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::IdleTimeout);
}

/// The total is no verdict on the peer.
#[test]
fn a_total_that_has_passed_is_the_reason_whatever_lies_ready() {
    for ready in [true, false] {
        let total = HEAD * 2;
        let (mut p, mut call) = pumped(h1, total, Body::empty());
        p.run();
        p.pass(total);
        if ready {
            p.push(b"HTTP/1.1 204 No Content\r\n\r\n");
        }
        p.run();
        assert_eq!(call.refusal(), ErrorKind::TotalTimeout);
    }
}

/// The largest DATA frame every peer may send does not fit in one read.
#[test]
#[cfg(feature = "h2")]
fn a_frame_that_takes_two_reads_is_ready_too() {
    let (mut p, mut call) = pumped(h2, Timeout::Off, Body::empty());
    p.push(&SETTINGS);
    p.run();
    p.push(&H2_HEAD);
    p.run();
    let (_, mut reader) = call.answer().unwrap();
    // Keep the wire length and expected payload independent of the codec.
    let mut frame = vec![0, 0x40, 0, 0, 0, 0, 0, 0, 1];
    frame.resize(9 + 16_384, b'x');
    assert!(frame.len() > READ_BLOCK);
    p.pass(IDLE);
    p.push(&frame);
    p.run();
    assert_eq!(take(&mut reader, 16_384).unwrap(), frame[9..]);
    p.run();
    p.pass(IDLE);
    p.run();
    let error = take(&mut reader, 1).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::IdleTimeout);
}

#[test]
#[cfg(feature = "h2")]
fn a_window_that_lies_ready_lets_the_upload_go_on() {
    for ready in [true, false] {
        let body = Body::bytes("abcdefg");
        let (mut p, mut call) = pumped(h2, Timeout::Off, body);
        // SETTINGS_INITIAL_WINDOW_SIZE = 3.
        p.push(&[0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 3]);
        p.run();
        assert!(p.output().ends_with(b"abc"));
        p.pass(IDLE);
        if ready {
            p.push(&[0, 0, 4, 8, 0, 0, 0, 0, 1, 0, 0, 0, 9]);
        }
        p.run();
        assert_eq!(p.output().windows(4).any(|w| w == b"defg"), ready);
        if ready {
            assert!(!call.pipe.finished());
        } else {
            assert_eq!(call.refusal(), ErrorKind::IdleTimeout);
        }
    }
}

/// The request may not become complete, and be acted on, after its caller
/// is told that it took too long.
#[test]
#[cfg(feature = "h2")]
fn a_request_without_an_answer_in_time_sends_no_more_of_its_body() {
    let body = Body::bytes("abcdefg");
    let (mut p, mut call) = pumped(h2, Timeout::Off, body);
    p.push(&[0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 3]);
    p.run();
    p.pass(HEAD);
    p.push(&[0, 0, 4, 8, 0, 0, 0, 0, 1, 0, 0, 0, 9]);
    p.run();
    assert!(!p.output().windows(4).any(|w| w == b"defg"));
    assert!(call.answer().is_err());
    assert_eq!(call.pipe.progress.dispatch(), Dispatch::MaybeSent);
}

#[test]
#[cfg(feature = "h2")]
fn an_answer_to_a_ping_that_lies_ready_counts() {
    for ready in [true, false] {
        let (mut p, mut call) = pumped(h2, Timeout::Off, Body::empty());
        p.push(&SETTINGS);
        p.run();
        let before = p.output();
        p.pass(IDLE);
        p.run();
        assert_eq!(
            p.output(),
            before,
            "the idle timeout is too soon for a probe"
        );
        p.pass(PING_INTERVAL - IDLE);
        p.run();
        let output = p.output();
        let mut ping = output[output.len() - 17..].to_vec();
        assert_eq!(ping[..5], [0, 0, 8, 6, 0]);
        ping[4] = 1;
        p.pass(PING_TIMEOUT);
        if ready {
            p.push(&ping[..5]);
            p.push(&ping[5..]);
        }
        p.run();
        if ready {
            assert!(!call.pipe.finished());
        } else {
            assert_eq!(call.refusal(), ErrorKind::PingTimeout);
        }
    }
}

/// The pump is held up in the very read that frees the window.
#[test]
#[cfg(feature = "h2")]
fn an_upload_does_not_go_on_past_the_total() {
    let body = Body::bytes("abcdefg");
    let (mut p, mut call) = pumped(h2, Duration::from_secs(5), body);
    p.push(&[0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 3]);
    p.run();
    assert!(p.output().ends_with(b"abc"));
    p.push(&[0, 0, 4, 8, 0, 0, 0, 0, 1, 0, 0, 0, 9]);
    p.script.0.lock().unwrap().stall = Duration::from_secs(6);
    p.run();
    assert!(!p.output().windows(4).any(|w| w == b"defg"));
    assert_eq!(call.refusal(), ErrorKind::TotalTimeout);
    assert_eq!(call.pipe.progress.dispatch(), Dispatch::MaybeSent);
}

/// The total runs out while the caller's own reader is asked.
#[test]
fn what_a_reader_gives_after_the_total_is_not_sent() {
    struct Slow(Arc<std::sync::OnceLock<Script>>, bool);
    impl AsyncRead for Slow {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            out: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            if std::mem::replace(&mut self.1, true) {
                return Poll::Ready(Ok(0));
            }
            self.0.get().unwrap().0.lock().unwrap().now += Duration::from_secs(6);
            out[0] = b'~';
            Poll::Ready(Ok(1))
        }
    }
    let script = Arc::default();
    let body = Body::stream(Slow(Arc::clone(&script), false), Some(1));
    let (mut p, mut call) = pumped(h1, Duration::from_secs(5), body);
    assert!(script.set(p.script.clone()).is_ok());
    p.run();
    assert_eq!(p.output(), b"", "nor is the head before it");
    assert_eq!(call.refusal(), ErrorKind::TotalTimeout);
    assert_eq!(call.pipe.progress.dispatch(), Dispatch::NotSent);
}

/// The time for the answer runs from when the ping is made, and again from
/// when it is written, also if the step that does it was held up.
#[test]
#[cfg(feature = "h2")]
fn a_new_ping_has_all_of_its_time() {
    let tick = Duration::from_millis(1);
    for written in [false, true] {
        let (mut p, mut call) = pumped(h2, Timeout::Off, Body::empty());
        p.push(&SETTINGS);
        p.run();
        p.pass(PING_INTERVAL);
        {
            let mut script = p.script.0.lock().unwrap();
            script.writes = written;
            if written {
                script.stall_write = PING_TIMEOUT + tick;
            } else {
                script.stall = PING_TIMEOUT + tick;
            }
        }
        p.run();
        p.pass(PING_TIMEOUT - tick);
        p.run();
        assert!(!call.pipe.finished());
        p.pass(tick);
        p.run();
        assert_eq!(call.refusal(), ErrorKind::PingTimeout);
    }
}

/// Nobody knows yet whether the peer is still there. The request waits for
/// that, and stays unsent if it is not. The time can also run out during
/// the step that finds the request.
#[test]
#[cfg(feature = "h2")]
fn no_request_goes_out_behind_an_overdue_ping() {
    for (ready, stall) in [
        (true, Duration::ZERO),
        (false, Duration::ZERO),
        (true, PING_TIMEOUT),
        (false, PING_TIMEOUT),
    ] {
        let (mut p, mut call) = pumped(h2, Timeout::Off, Body::empty());
        p.push(&SETTINGS);
        p.run();
        // `:status: 204`, and the end of the stream.
        p.push(&[0, 0, 1, 1, 5, 0, 0, 0, 1, 0x89]);
        p.run();
        drop(call.answer().unwrap());
        p.pass(PING_INTERVAL);
        p.run();
        let output = p.output();
        let mut ping = output[output.len() - 17..].to_vec();
        assert_eq!(ping[..5], [0, 0, 8, 6, 0]);
        ping[4] = 1;
        p.pass(PING_TIMEOUT - stall / 2);
        p.script.0.lock().unwrap().stall = stall;
        let second = p.entry.reserve(p.script.time()).unwrap();
        let mut call = queued(second, Deadline::Never, Body::empty());
        if ready {
            p.push(&ping);
        }
        p.run();
        let requests = frames(&p.output()).into_iter().filter(|f| f.0 == 1);
        assert_eq!(requests.count(), 1 + usize::from(ready));
        if ready {
            assert_eq!(call.place.stage(), Stage::Admitted);
        } else {
            assert_eq!(call.refusal(), ErrorKind::ConnectionClosed);
            assert_eq!(call.pipe.progress.dispatch(), Dispatch::NotSent);
        }
    }
}

/// The flush was still owed when the pump was held up.
#[test]
fn what_a_flush_makes_ready_comes_before_the_verdict() {
    let (mut p, mut call) = pumped(h1, Timeout::Off, Body::empty());
    p.script.0.lock().unwrap().flushes = false;
    p.run();
    p.pass(HEAD);
    {
        let mut script = p.script.0.lock().unwrap();
        script.flushes = true;
        script.behind_flush = Some(b"HTTP/1.1 204 No Content\r\n\r\n".to_vec());
    }
    p.run();
    assert_eq!(call.answer().unwrap().0.status.as_u16(), 204);
}

/// Others on the connection cannot keep a stream that stands still.
#[test]
#[cfg(feature = "h2")]
fn the_verdict_comes_even_if_there_is_always_more_to_read() {
    let (mut p, mut call) = pumped(h2, Timeout::Off, Body::empty());
    p.push(&SETTINGS);
    p.run();
    p.push(&H2_HEAD);
    p.run();
    let (_, mut reader) = call.answer().unwrap();
    p.pass(IDLE);
    for _ in 0..=PUMP_STEPS_PER_POLL {
        p.push(&[0, 0, 8, 6, 0, 0, 0, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0]);
    }
    p.turn();
    assert!(!p.script.0.lock().unwrap().input.is_empty());
    let error = take(&mut reader, 1).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::IdleTimeout);
}

/// The last read was ready, so the socket will not wake the pump.
#[test]
fn a_pump_that_stops_with_work_left_comes_back_by_itself() {
    let (mut p, mut call) = pumped(h1, Timeout::Off, Body::empty());
    p.run();
    let n = PUMP_STEPS_PER_POLL + 1;
    p.push(format!("HTTP/1.1 200 OK\r\nContent-Length: {n}\r\n\r\n").as_bytes());
    for _ in 0..n {
        p.push(b"x");
    }
    assert!(p.turn());
    assert!(!p.script.0.lock().unwrap().input.is_empty());
    p.run();
    let (_, mut reader) = call.answer().unwrap();
    assert_eq!(take(&mut reader, n).unwrap(), vec![b'x'; n]);
}

/// An interrupted read has not found the wire clear, so what lies behind it is not taken
/// for the answer to a request that goes out now.
#[test]
fn no_request_goes_out_on_the_word_of_an_interrupted_read() {
    let (mut p, mut call) = pumped(h1, Timeout::Off, Body::empty());
    p.run();
    p.push(b"HTTP/1.1 204 No Content\r\n\r\n");
    p.run();
    drop(call.answer().unwrap());
    let sent = p.output();
    let second = p.entry.reserve(p.script.time()).unwrap();
    let mut call = queued(second, Deadline::Never, Body::empty());
    p.interrupt(Interruptions {
        read: usize::MAX,
        ..Default::default()
    });
    for _ in 0..3 {
        assert!(p.turn());
        assert_eq!(p.interrupted().read, PUMP_STEPS_PER_POLL);
    }
    p.push(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    p.interrupt(Interruptions {
        read: 3,
        ..Default::default()
    });
    p.run();
    assert_eq!(p.output(), sent);
    assert!(call.answer().is_err());
    assert_eq!(call.pipe.progress.dispatch(), Dispatch::NotSent);
}

/// The same if the transport says `Pending` for it, as TLS and our sockets do. That can go
/// on for ever, and one read that finds nothing is enough afterwards.
#[test]
fn no_request_goes_out_on_the_word_of_a_read_that_was_put_off() {
    for surplus in [true, false] {
        let (mut p, mut call) = pumped(h1, Timeout::Off, Body::empty());
        p.run();
        p.push(b"HTTP/1.1 204 No Content\r\n\r\n");
        p.run();
        drop(call.answer().unwrap());
        let sent = p.output();
        let second = p.entry.reserve(p.script.time()).unwrap();
        let mut call = queued(second, Deadline::Never, Body::empty());
        p.put_off(usize::MAX);
        for _ in 0..PUMP_STEPS_PER_POLL * 3 {
            assert!(p.turn());
            assert_eq!(p.output(), sent);
        }
        if surplus {
            p.push(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        }
        p.put_off(3);
        p.run();
        if surplus {
            assert_eq!(p.output(), sent);
            assert!(call.answer().is_err());
            assert_eq!(call.pipe.progress.dispatch(), Dispatch::NotSent);
        } else {
            assert!(p.output().len() > sent.len());
        }
    }
}

/// A read that is put off is no silence. But the limits hold whatever else moves, or fails
/// to, between two of them.
#[test]
fn reads_that_are_put_off_come_before_the_verdict_and_do_not_put_it_off() {
    let overdue = || {
        let (mut p, call) = pumped(h1, Timeout::Off, Body::empty());
        p.run();
        p.pass(HEAD);
        (p, call)
    };
    let (mut p, mut call) = overdue();
    p.push(b"HTTP/1.1 204 No Content\r\n\r\n");
    p.put_off(3);
    p.run();
    assert_eq!(call.answer().unwrap().0.status.as_u16(), 204);

    let (mut p, mut call) = overdue();
    p.put_off(usize::MAX);
    for _ in 1..PUMP_STEPS_PER_POLL {
        assert!(p.turn());
        assert!(!call.pipe.finished());
    }
    p.turn();
    assert_eq!(call.refusal(), ErrorKind::HeadTimeout);

    // Each time one read finds nothing while the flush is interrupted, and the next is
    // put off while the flush waits.
    let (mut p, mut call) = pumped(h1, Timeout::Off, Body::empty());
    p.interrupt(Interruptions {
        flush: usize::MAX,
        ..Default::default()
    });
    p.turn();
    p.interrupted();
    p.pass(HEAD);
    for left in (0..PUMP_STEPS_PER_POLL / 2).rev() {
        assert!(!call.pipe.finished());
        p.interrupt(Interruptions {
            flush: 1,
            ..Default::default()
        });
        {
            let mut script = p.script.0.lock().unwrap();
            (script.put_off_after, script.flushes) = (Some(1), true);
        }
        assert!(p.turn() || left == 0);
        assert_eq!(p.interrupted().flush, 1);
    }
    assert_eq!(call.refusal(), ErrorKind::HeadTimeout);
}

/// The answer that explains a failed write can lie behind them, and the search ends.
#[test]
fn reads_that_are_put_off_after_a_failed_write_have_an_end() {
    for found in [true, false] {
        let (mut p, mut call) = pumped(h1, Timeout::Off, Body::empty());
        p.script.0.lock().unwrap().breaks = Some(Vec::new());
        assert!(!p.turn() && !p.done);
        p.put_off(if found { 5 } else { usize::MAX });
        p.push(b"HTTP/1.1 413 Content Too Large\r\nContent-Length: 0\r\n\r\n");
        if !found {
            for _ in 0..PUMP_STEPS_PER_POLL * 3 {
                assert!(p.turn());
            }
            p.script.0.lock().unwrap().now += LAST_ANSWER_TIME;
        }
        p.run();
        if found {
            assert_eq!(call.answer().unwrap().0.status.as_u16(), 413);
        } else {
            assert!(p.done);
            assert_eq!(call.refusal(), ErrorKind::Transport);
        }
    }
}

/// The peer has not been silent as far as anybody knows, but interruptions without end
/// do not keep it from being judged.
#[test]
fn interrupted_reads_come_before_the_verdict_and_do_not_put_it_off() {
    for endless in [false, true] {
        let (mut p, mut call) = pumped(h1, Timeout::Off, Body::empty());
        p.run();
        p.pass(HEAD);
        p.push(b"HTTP/1.1 204 No Content\r\n\r\n");
        p.interrupt(Interruptions {
            read: if endless { usize::MAX } else { 3 },
            ..Default::default()
        });
        p.turn();
        if endless {
            assert_eq!(call.refusal(), ErrorKind::HeadTimeout);
        } else {
            assert_eq!(call.answer().unwrap().0.status.as_u16(), 204);
        }
    }
}

/// Nothing has failed, and nothing has gone out.
#[test]
fn interrupted_writes_and_flushes_are_made_again() {
    for given_up in [true, false] {
        let (mut p, mut call) = pumped(h1, Timeout::Off, Body::empty());
        p.interrupt(Interruptions {
            write: usize::MAX,
            ..Default::default()
        });
        for _ in 0..3 {
            assert!(p.turn());
            assert!((1..=PUMP_STEPS_PER_POLL).contains(&p.interrupted().write));
        }
        if given_up {
            p.pump = Box::pin(std::future::pending());
            assert_eq!(evidence(&call).dispatch, Dispatch::NotSent);
            continue;
        }
        p.interrupt(Interruptions {
            write: 3,
            flush: 3,
            close: 5,
            ..Default::default()
        });
        p.run();
        let calls = p.interrupted();
        assert_eq!((calls.write, calls.flush), (3, 3));
        assert!(p.output().ends_with(b"\r\n\r\n"));
        p.push(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n");
        p.run();
        assert_eq!(call.answer().unwrap().0.status.as_u16(), 204);
        assert_eq!((p.done, p.closes(), p.interrupted().close), (true, 1, 5));
    }
}

/// Attempts that took nothing are no sign of the peer, and give it no more time.
/// What a connector says of an interruption is its own type, and goes unread.
#[test]
fn the_error_of_an_interruption_can_panic_as_it_is_dropped() {
    let (mut p, mut call) = pumped(h1, Timeout::Off, Body::empty());
    p.script.0.lock().unwrap().bombs = true;
    p.interrupt(Interruptions {
        read: 1,
        write: 1,
        flush: 1,
        close: 1,
    });
    p.run();
    p.push(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 1\r\n\r\na");
    p.run();
    assert_eq!(call.answer().unwrap().0.status.as_u16(), 200);
    assert!(p.done);
    assert_eq!(
        p.interrupted(),
        Interruptions {
            read: 1,
            write: 1,
            flush: 1,
            close: 1
        }
    );
}

#[test]
#[cfg(feature = "h2")]
fn a_ping_that_is_interrupted_does_not_put_off_its_limit() {
    let (mut p, mut call) = pumped(h2, Timeout::Off, Body::empty());
    p.push(&SETTINGS);
    p.run();
    p.interrupt(Interruptions {
        write: usize::MAX,
        ..Default::default()
    });
    p.pass(PING_INTERVAL);
    p.turn();
    assert!(p.interrupted().write > 0);
    p.pass(PING_TIMEOUT);
    p.turn();
    assert_eq!(call.refusal(), ErrorKind::PingTimeout);
}

/// The alert or the answer that explains a failed write can lie behind them. The search
/// for it ends all the same, whatever limits there are.
#[test]
fn interrupted_reads_after_a_failed_write_are_no_silence_and_have_an_end() {
    let (mut p, mut call) = pumped(h1, Timeout::Off, Body::empty());
    p.script.0.lock().unwrap().breaks = Some(Vec::new());
    assert!(!p.turn() && !p.done);
    p.interrupt(Interruptions {
        read: PUMP_STEPS_PER_POLL / 2,
        ..Default::default()
    });
    p.push(b"HTTP/1.1 413 Content Too Large\r\nContent-Length: 0\r\n\r\n");
    p.run();
    assert_eq!(call.answer().unwrap().0.status.as_u16(), 413);

    #[cfg(feature = "h2")]
    {
        let (mut p, mut call) = pumped(h2, Timeout::Off, Body::empty());
        p.script.0.lock().unwrap().breaks = Some(Vec::new());
        p.interrupt(Interruptions {
            read: usize::MAX,
            ..Default::default()
        });
        for _ in 0..3 {
            assert!(p.turn());
            assert_eq!(p.interrupted().read, PUMP_STEPS_PER_POLL);
        }
        assert!(p.script.0.lock().unwrap().broke);
        p.script.0.lock().unwrap().now += LAST_ANSWER_TIME;
        p.turn();
        assert_eq!(p.interrupted().read, PUMP_STEPS_PER_POLL);
        assert_eq!(call.refusal(), ErrorKind::Transport);
        p.run();
        assert!(p.done);
    }
}
