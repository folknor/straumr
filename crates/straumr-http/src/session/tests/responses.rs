use super::*;

/// A server that refuses an upload may answer and close. The write that
/// finds out comes after the read that found nothing yet.
#[test]
fn an_answer_that_came_before_the_connection_broke_is_read() {
    let refusal: &[&[u8]] = &[
        b"HTTP/1.1 413 Content Too Large\r\nContent-Length: 2\r\n\r\nn",
        b"o",
    ];
    let ending: &[&[u8]] = &[b"HTTP/1.1 413 Content Too Large\r\n\r\nno", b""];
    let torn: &[&[u8]] = &[refusal[0], b""];
    for (parts, whole) in [
        (refusal, true),
        (ending, true),
        (&refusal[..1], false),
        (torn, false),
    ] {
        let body = Body::bytes(vec![b'x'; UPLOAD_BLOCK * 4]);
        let (mut p, mut call) = pumped(h1, Duration::MAX, body);
        p.script.0.lock().unwrap().breaks = Some(parts.iter().map(|part| part.to_vec()).collect());
        p.search();
        let (head, mut reader) = call.answer().unwrap();
        assert_eq!(head.status.as_u16(), 413);
        if whole {
            assert_eq!(take(&mut reader, 2).unwrap(), b"no");
            assert_eq!(read(reader).1.unwrap(), 0);
        } else {
            assert_eq!(take(&mut reader, 1).unwrap(), b"n");
            let error = take(&mut reader, 1).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::Transport);
            let cause = std::error::Error::source(&error).unwrap();
            let cause = cause.downcast_ref::<io::Error>().unwrap();
            assert_eq!(cause.kind(), io::ErrorKind::BrokenPipe);
        }
        assert!(p.output().is_empty(), "nothing is written after a failure");
        assert_eq!(evidence(&call).dispatch, Dispatch::MaybeSent);
        assert!(p.entry.reserve().is_none());
    }
}

const REFUSAL: &[u8] = b"HTTP/1.1 413 Content Too Large\r\nContent-Length: 2\r\n\r\n";
/// Just within the time that an answer is waited for.
const ALMOST: Duration = LAST_ANSWER_TIME.saturating_sub(Duration::from_nanos(1));
fn later(p: &Pumped, by: Duration) {
    p.script.0.lock().unwrap().now += by;
}
/// The write has failed, and the pump sleeps with nothing to read.
fn broken(p: &mut Pumped) {
    p.script.0.lock().unwrap().breaks = Some(Vec::new());
    p.run();
    assert!(p.script.0.lock().unwrap().broke && !p.done);
}

/// A server can say that it reads no more, and what it thinks of the request only after that.
#[test]
fn an_answer_that_comes_after_a_failed_write_is_waited_for() {
    let (mut p, mut call) = pumped(h1, Duration::MAX, Body::bytes(vec![b'x'; UPLOAD_BLOCK * 4]));
    broken(&mut p);
    assert!(!call.pipe.finished());
    later(&p, ALMOST);
    p.push(REFUSAL);
    p.run();
    // It has begun, and each part of it has as long.
    for part in [b"n", b"o"] {
        later(&p, ALMOST);
        p.push(part);
        p.run();
    }
    let (head, mut reader) = call.answer().unwrap();
    assert_eq!(head.status.as_u16(), 413);
    assert_eq!(take(&mut reader, 2).unwrap(), b"no");
    assert_eq!(read(reader).1.unwrap(), 0);
    assert!(p.done && p.output().is_empty());

    // One that does not go on.
    let (mut p, mut call) = pumped(h1, Duration::MAX, Body::empty());
    broken(&mut p);
    p.push(&[REFUSAL, b"n"].concat());
    p.run();
    later(&p, ALMOST);
    p.run();
    assert!(!p.done);
    let (_, mut reader) = call.answer().unwrap();
    // What the caller takes of it is no sign of the server.
    assert_eq!(take(&mut reader, 1).unwrap(), b"n");
    p.run();
    assert!(!p.done);
    later(&p, Duration::from_nanos(1));
    p.run();
    assert!(p.done);
    let error = take(&mut reader, 1).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Transport);
}

/// Without any limit of the caller's own. Only a final head gives more time.
#[test]
fn the_wait_for_an_answer_after_a_failed_write_has_an_end() {
    for parts in [
        &[][..],
        &[&b"HTTP/1.1 4"[..], b"13 No\r\n"],
        &[b"HTTP/1.1 103 Early\r\n\r\n", b"HTTP/1.1 103 Early\r\n\r\n"],
    ] {
        let (mut w, first) = wired(h1);
        let mut cfg = Config::clone(&w.work.session.cfg);
        (cfg.head_timeout, cfg.idle_timeout) = (Duration::MAX, Duration::MAX);
        w.work.session.cfg = Arc::new(Settings::new(cfg).unwrap());
        let mut call = queued(first, Deadline::NEVER, Body::empty());
        let mut p = pump_of(w);
        broken(&mut p);
        for part in parts {
            later(&p, LAST_ANSWER_TIME / 4);
            p.push(part);
            p.run();
        }
        let asked = u32::try_from(parts.len()).unwrap();
        later(&p, ALMOST - LAST_ANSWER_TIME / 4 * asked);
        p.run();
        assert!(!p.done);
        later(&p, Duration::from_nanos(1));
        p.run();
        assert!(p.done);
        let error = call.answer().err().unwrap();
        assert_eq!(error.kind(), ErrorKind::Transport);
        let cause = std::error::Error::source(&error).unwrap();
        let cause = cause.downcast_ref::<io::Error>().unwrap();
        assert_eq!(cause.kind(), io::ErrorKind::BrokenPipe);
        assert_eq!(evidence(&call).dispatch, Dispatch::MaybeSent);
    }
}

/// A limit that is nearer still holds, but the failure is that of the write.
#[test]
fn a_failed_write_gives_a_request_no_more_time() {
    let (mut p, mut call) = pumped(h1, Duration::MAX, Body::empty());
    p.script.0.lock().unwrap().flushes = false;
    p.run();
    let half = LAST_ANSWER_TIME / 2;
    later(&p, Duration::from_secs(HEAD) - half);
    p.script.0.lock().unwrap().flushes = true;
    broken(&mut p);
    later(&p, half);
    p.run();
    assert!(p.done);
    assert_eq!(call.refusal(), ErrorKind::Transport);
}

/// The frames of the connection, and those for others, give a stream no more time.
#[test]
fn each_stream_waits_for_its_own_answer_after_a_failed_write() {
    let (mut p, mut first) = pumped(h2, Duration::MAX, Body::empty());
    p.push(&SETTINGS);
    p.run();
    p.entry.capacity().set_max(2);
    let mut second = queued(p.entry.reserve().unwrap(), Deadline::NEVER, Body::empty());
    broken(&mut p);
    p.push(&H2_HEAD);
    p.run();
    let half = LAST_ANSWER_TIME / 2;
    later(&p, half);
    p.push(&[0, 0, 1, 0, 0, 0, 0, 0, 1, b'a']);
    p.push(&[0, 0, 8, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    p.run();
    assert!(!second.pipe.finished());
    later(&p, half);
    p.run();
    assert_eq!(second.refusal(), ErrorKind::Transport);
    assert!(!p.done && !first.pipe.finished());
    p.push(&[0, 0, 1, 0, 1, 0, 0, 0, 1, b'b']);
    p.run();
    assert_eq!(read(first.answer().unwrap().1).0, b"ab");
    assert!(p.done);
}

/// It does not read, so that nothing comes is not the server's doing.
#[test]
fn the_wait_after_a_failed_write_stands_still_for_a_slow_caller() {
    let n = crate::limits::H1_READ_AHEAD * 2;
    let mut answer = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", n + 1).into_bytes();
    answer.resize(answer.len() + n, b'a');
    let (mut p, mut call) = pumped(h1, Duration::MAX, Body::empty());
    p.script.0.lock().unwrap().breaks = Some(vec![answer]);
    p.run();
    let (_, mut reader) = call.answer().unwrap();
    later(&p, LAST_ANSWER_TIME * 5);
    p.run();
    assert!(!p.done);
    for _ in 0..n {
        assert_eq!(take(&mut reader, 1).unwrap(), b"a");
        p.run();
    }
    // There is room now, and all of the time.
    later(&p, ALMOST);
    p.run();
    assert!(!p.done);
    later(&p, Duration::from_nanos(1));
    p.run();
    assert!(p.done);
    assert_eq!(
        take(&mut reader, 1).unwrap_err().kind(),
        ErrorKind::Transport
    );
}

#[test]
fn small_http1_body_reads_refill_in_blocks() {
    for limit in [2000, READ_BLOCK * 3] {
        let small = |cfg: &Settings, now| {
            let mut cfg = Config::clone(cfg);
            cfg.limits.h1_read_ahead = limit;
            h1(&Settings::new(cfg).unwrap(), now)
        };
        let (mut p, mut call) = pumped(small, Duration::MAX, Body::empty());
        p.run();
        let n = 2 * limit;
        p.push(format!("HTTP/1.1 200 OK\r\nContent-Length: {n}\r\n\r\n").as_bytes());
        p.push(&vec![b'x'; n]);
        p.run();
        let (_, mut reader) = call.answer().unwrap();
        let refill = (limit / 2).min(READ_BLOCK);
        for taken in 1..=refill {
            assert_eq!(take(&mut reader, 1).unwrap(), b"x");
            p.run();
            let expected = if taken == refill {
                limit
            } else {
                limit - taken
            };
            assert_eq!(call.pipe.buffered.load(SeqCst), expected);
        }
    }
}

#[test]
fn http1_read_ahead_never_exceeds_the_room_in_the_pipe() {
    for body in [
        "Content-Length: 6\r\n\r\nabcdef",
        "Transfer-Encoding: chunked\r\n\r\n2\r\nab\r\n4\r\ncdef\r\n0\r\n\r\n",
    ] {
        let small = |cfg: &Settings, now| {
            let mut cfg = Config::clone(cfg);
            cfg.limits.h1_read_ahead = 3;
            h1(&Settings::new(cfg).unwrap(), now)
        };
        let (mut p, mut call) = pumped(small, Duration::MAX, Body::empty());
        p.run();
        p.push(format!("HTTP/1.1 200 OK\r\n{body}").as_bytes());
        p.run();
        let (_, mut reader) = call.answer().unwrap();
        for byte in b"abc" {
            assert_eq!(call.pipe.buffered.load(SeqCst), 3);
            assert_eq!(take(&mut reader, 1).unwrap(), [*byte]);
            p.run();
        }
        assert_eq!(take(&mut reader, 3).unwrap(), b"def");
        p.run();
        assert_eq!(read(reader).1.unwrap(), 0);
        assert!(p.entry.idle());
    }
}

/// The caller sends again the moment it is told of the end, before the pump
/// has looked at what else the peer sent. The read stopped at the end of the
/// answer because there was no room for more.
#[test]
fn what_lies_behind_an_answer_is_never_that_to_the_next_request() {
    const ANSWER: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    struct Again(std::sync::Mutex<(Option<Reservation>, Option<Call>)>);
    impl std::task::Wake for Again {
        fn wake(self: Arc<Self>) {
            let mut next = self.0.lock().unwrap();
            if let Some(place) = next.0.take() {
                next.1 = Some(queued(place, Deadline::NEVER, Body::empty()));
            }
        }
    }
    for excess in [false, true] {
        let exact = |cfg: &Settings, now| {
            let mut cfg = Config::clone(cfg);
            cfg.limits.h1_read_ahead = ANSWER.len();
            h1(&Settings::new(cfg).unwrap(), now)
        };
        let (mut p, mut call) = pumped(exact, Duration::MAX, Body::empty());
        p.run();
        let sent = p.output().len();
        p.entry.capacity().set_max(2);
        let place = p.entry.reserve().unwrap();
        let again = Arc::new(Again(std::sync::Mutex::new((Some(place), None))));
        let waker = Arc::clone(&again).into();
        let mut cx = Context::from_waker(&waker);
        assert!(call.sending.as_mut().poll(&mut cx).is_pending());
        p.push(&ANSWER.repeat(1 + usize::from(excess)));
        p.run();
        assert_eq!(call.answer().unwrap().0.status.as_u16(), 200);
        let mut next = again.0.lock().unwrap().1.take().expect("sent again");
        if excess {
            assert_eq!(next.refusal(), ErrorKind::ConnectionClosed);
            assert!(evidence(&next).unprocessed);
            assert_eq!(p.output().len(), sent);
        } else {
            assert_eq!(next.place.stage(), Stage::Admitted);
            assert_eq!(p.output().len(), sent * 2);
        }
    }
}

/// With more of an answer than there is room for, the rest waits for the
/// caller, and each read of it wakes the pump.
#[test]
fn an_answer_on_a_broken_connection_waits_for_its_reader() {
    let n = crate::limits::H1_READ_AHEAD * 2;
    let mut answer = format!("HTTP/1.1 200 OK\r\nContent-Length: {n}\r\n\r\n").into_bytes();
    answer.resize(answer.len() + n, b'a');
    let (mut p, mut call) = pumped(h1, Duration::MAX, Body::empty());
    {
        let mut script = p.script.0.lock().unwrap();
        // The request is out, and only the flush fails.
        script.flushes = false;
    }
    p.run();
    {
        let mut script = p.script.0.lock().unwrap();
        script.flushes = true;
        script.breaks = Some(vec![answer]);
    }
    p.run();
    let (_, mut reader) = call.answer().unwrap();
    assert!(!p.script.0.lock().unwrap().input.is_empty());
    for _ in 0..n / 1024 {
        assert_eq!(take(&mut reader, 1024).unwrap(), [b'a'; 1024]);
        assert!(p.done || p.woken.0.load(SeqCst));
        p.run();
    }
    let (rest, end) = read(reader);
    assert_eq!((rest.len(), end.unwrap()), (n % 1024, n % 1024));
    assert_eq!(evidence(&call).dispatch, Dispatch::Sent);
}

/// Every stream gets what arrived for it.
#[test]
fn each_stream_of_a_broken_connection_ends_for_itself() {
    let (mut p, mut first) = pumped(h2, Duration::MAX, Body::bytes(b"abcdefg"));
    p.push(&[0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 3]);
    p.run();
    p.entry.capacity().set_max(3);
    let others = [(); 2].map(|()| p.entry.reserve().unwrap());
    let [mut second, mut late] = others.map(|place| queued(place, Deadline::NEVER, Body::empty()));
    // `:status: 200` for the first and no more, `:status: 204` for the
    // second, whose own HEADERS were in the write that failed.
    p.script.0.lock().unwrap().breaks = Some(vec![
        [&H2_HEAD[..], &[0, 0, 0, 0, 1, 0, 0, 0, 1]].concat(),
        vec![0, 0, 1, 1, 5, 0, 0, 0, 3, 0x89],
    ]);
    p.run();
    let (_, reader) = first.answer().unwrap();
    let error = Error::from_body(read(reader).1.unwrap_err());
    assert_eq!(error.kind(), ErrorKind::UploadCutShort);
    let cause = std::error::Error::source(&error).unwrap();
    let cause = cause.downcast_ref::<Error>().unwrap();
    assert_eq!(cause.kind(), ErrorKind::Transport);
    assert_eq!(second.answer().unwrap().0.status.as_u16(), 204);
    assert_eq!(late.refusal(), ErrorKind::ConnectionClosed);
    assert!(evidence(&late).unprocessed);
    assert!(!evidence(&second).unprocessed);
    assert_eq!(evidence(&second).reused, Some(true));
    assert_eq!(evidence(&first).reused, Some(false));
}
