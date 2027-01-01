use super::*;
use straumr_base::time::Timeout;

const REFUSED: TlsError = TlsError::AlertReceived(AlertDescription::CertificateRequired);

#[track_caller]
fn refused_by_the_peer(error: &Error) {
    assert_eq!(error.kind(), ErrorKind::OriginTls, "{error:?}");
    assert_eq!(error.tls(), Some((TlsPeer::Origin, &REFUSED)));
}

/// Submitted once the connection is gone.
fn told_late(reservation: Reservation) -> Error {
    let url = Url::parse("http://example.test/").unwrap();
    let request = Request::get(url.as_str()).build().unwrap();
    let host = OriginHost::from_url(url).unwrap();
    let late = reservation.start(
        request,
        host,
        Deadlines {
            connect: Deadline::Never,
            total: Deadline::Never,
        },
    );
    futures_lite::future::block_on(late).err().unwrap()
}

/// A server checks our certificate after our side of a TLS 1.3 handshake is
/// done, so its refusal can lie there before the first request does.
#[test]
fn an_alert_on_a_fresh_connection_is_told_to_its_request() {
    for submitted in [true, false] {
        let (w, first) = wired(h1);
        let (mut call, late) = if submitted {
            (Some(queued(first, Deadline::Never, Body::empty())), None)
        } else {
            (None, Some(first))
        };
        let mut p = pump_of(w);
        p.script.0.lock().unwrap().ends = Some(REFUSED);
        p.run();
        assert!(p.done);
        // The pool may have let go of it as well.
        drop(p);
        if let Some(call) = &mut call {
            refused_by_the_peer(&call.answer().err().unwrap());
            assert_eq!(call.pipe.progress.dispatch(), Dispatch::NotSent);
            assert!(evidence(call).unprocessed);
        }
        if let Some(late) = late {
            refused_by_the_peer(&told_late(late));
        }
    }
}

/// It has nothing to do with a request that never began on it.
#[test]
fn a_pooled_connection_that_fails_is_closed_to_the_next_request() {
    let (mut p, mut call) = pumped(h1, Timeout::Off, Body::empty());
    p.run();
    p.push(b"HTTP/1.1 204 No Content\r\n\r\n");
    p.run();
    drop(call.answer().unwrap());
    let next = p.entry.reserve(p.script.time()).unwrap();
    p.script.0.lock().unwrap().ends = Some(REFUSED);
    let mut next = queued(next, Deadline::Never, Body::empty());
    p.run();
    let error = next.answer().err().unwrap();
    assert_eq!(
        (error.kind(), error.tls()),
        (ErrorKind::ConnectionClosed, None)
    );
    refused_by_the_peer(source(&error).unwrap());
}

/// The HTTP/2 preface goes out before any request. If that fails, the peer
/// may have said why, behind other frames. Nothing else it does is worth more
/// than the failure.
#[test]
#[cfg(feature = "h2")]
fn a_failed_preface_waits_for_what_the_peer_said() {
    let mac = TlsError::BadRecordMac;
    for (input, ours, end) in [
        (&[][..], None, Some(REFUSED)),
        (&[&SETTINGS[..]], None, Some(REFUSED)),
        (&[], None, None),
        (&[&SETTINGS], None, None),
        // An end, a peer that breaks the rules, and another failure.
        (&[&[]], None, None),
        (&[&PING], None, None),
        (&[], None, Some(mac.clone())),
        // TLS itself failed first, and the alert is no better than that.
        (&[&[]], Some(mac.clone()), None),
        (&[], Some(mac.clone()), Some(REFUSED)),
    ] {
        for busy in [false, true] {
            let (w, first) = wired(h2);
            let mut p = pump_of(w);
            let mut parts = Vec::new();
            if busy {
                // More than one poll of the pump looks at.
                parts.push(SETTINGS.to_vec());
                parts.resize(PUMP_STEPS_PER_POLL + 2, PING.to_vec());
            }
            parts.extend(input.iter().map(|part| part.to_vec()));
            {
                let mut script = p.script.0.lock().unwrap();
                script.breaks = Some(parts);
                script.breaks_with = ours.clone();
                script.ends = end.clone();
            }
            let error = if busy {
                assert!(p.turn());
                let mut call = queued(first, Deadline::Never, Body::empty());
                assert!(p.entry.reserve(p.script.time()).is_none());
                p.search();
                call.answer().err().unwrap()
            } else {
                p.search();
                told_late(first)
            };
            assert!(p.done);
            if let Some(ours) = &ours {
                assert_eq!(error.kind(), ErrorKind::OriginTls);
                assert_eq!(error.tls(), Some((TlsPeer::Origin, ours)));
            } else if end == Some(REFUSED) {
                refused_by_the_peer(&error);
            } else {
                assert_eq!(error.kind(), ErrorKind::ConnectionClosed);
                assert_eq!(source(&error).unwrap().kind(), ErrorKind::Transport);
            }
        }
    }
}

/// The first reason that they cannot begin is the reason of them all.
#[test]
#[cfg(feature = "h2")]
fn a_failure_behind_a_goaway_is_nobodys_reason() {
    let (w, first) = wired(h2);
    w.entry.capacity().set_max(3);
    let others = [(); 2].map(|()| w.entry.reserve(w.now).unwrap());
    let mut p = pump_of(w);
    let [second, late] = others;
    let calls = [first, second].map(|r| queued(r, Deadline::Never, Body::empty()));
    p.push(&[&SETTINGS[..], &GOAWAY].concat());
    {
        let mut script = p.script.0.lock().unwrap();
        script.breaks = Some(Vec::new());
        script.breaks_with = Some(TlsError::BadRecordMac);
    }
    p.search();
    assert!(p.done);
    let told = calls.map(|mut call| call.answer().err().unwrap());
    for error in told.into_iter().chain([told_late(late)]) {
        assert_eq!(error.kind(), ErrorKind::ConnectionClosed);
        assert!(source(&error).is_none());
    }
}

/// Whatever ends an exchange, it learns of the last `GOAWAY` that counts, and one
/// that is over learns of none that comes later.
#[test]
#[cfg(feature = "h2")]
fn every_end_has_the_last_goaway_before_it() {
    let goaway = |last, code| [0, 0, 8, 7, 0, 0, 0, 0, 0, 0, 0, 0, last, 0, 0, 0, code];
    let known = |call: &Call| evidence(call).goaway.map(|goaway| goaway.code.value());
    type Parts = Vec<Vec<u8>>;
    let one = |frames: &[&[u8]]| vec![frames.concat()];
    for (input, breaks, wait, kind, code) in [
        // The write fails first, and what lies ready is read after it.
        (
            vec![],
            Some(one(&[&SETTINGS, &goaway(1, 11)])),
            LAST_ANSWER_TIME,
            ErrorKind::Transport,
            11,
        ),
        (
            one(&[&SETTINGS, &goaway(1, 11)]),
            None,
            HEAD,
            ErrorKind::HeadTimeout,
            11,
        ),
        // The later of two in one read, though a fault comes right behind it.
        (
            one(&[
                &SETTINGS,
                &goaway(3, 0),
                &goaway(1, 2),
                &[0, 0, 1, 6, 0, 0, 0, 0, 0, 0],
            ]),
            None,
            Duration::ZERO,
            ErrorKind::Protocol,
            2,
        ),
        // One that takes back what the first gave away does not count.
        (
            one(&[&SETTINGS, &goaway(1, 11), &goaway(3, 0)]),
            None,
            Duration::ZERO,
            ErrorKind::Protocol,
            11,
        ),
        (
            one(&[&SETTINGS, &goaway(0, 11)]),
            None,
            Duration::ZERO,
            ErrorKind::GoAway(straumr_http_core::h2::ErrorCode::ENHANCE_YOUR_CALM),
            11,
        ),
    ]
        as [(Parts, Option<Parts>, Duration, ErrorKind, u32); 5]
    {
        let (mut p, mut call) = pumped(h2, Timeout::Off, Body::empty());
        p.script.0.lock().unwrap().breaks = breaks;
        p.run();
        for part in input {
            p.push(&part);
        }
        p.run();
        p.pass(wait);
        p.run();
        assert_eq!(call.refusal(), kind);
        assert_eq!(known(&call), Some(code), "{kind:?}");
    }

    // Two that wait, and one of them is given up between two of them.
    let (w, first) = wired(h2);
    w.entry.capacity().set_max(3);
    let [second, third] = [(); 2].map(|()| w.entry.reserve(w.now).unwrap());
    let [early, late] = [&second, &third].map(Reservation::progress);
    let mut p = pump_of(w);
    let mut call = queued(first, Deadline::Never, Body::empty());
    p.push(&SETTINGS);
    p.run();
    let code = |progress: &Progress| {
        let evidence = progress.snapshot();
        evidence.goaway.map(|goaway| goaway.code.value())
    };
    p.push(&goaway(3, 0));
    p.run();
    assert_eq!(code(&early), None, "not over yet");
    drop(second);
    p.push(&goaway(1, 11));
    p.run();
    assert_eq!(told_late(third).kind(), ErrorKind::ConnectionClosed);
    assert_eq!((code(&early), code(&late)), (Some(0), Some(11)));
    // The answer is whole, and its reader is let go of behind another one.
    p.push(&H2_HEAD);
    p.push(&[0, 0, 0, 0, 1, 0, 0, 0, 1]);
    p.run();
    let answer = call.answer().unwrap();
    p.push(&goaway(1, 2));
    p.run();
    drop(answer);
    assert_eq!(known(&call), Some(11));
    // A redirect that led to no connection has none of the one before.
    let behind = crate::client::History::after_redirect(std::sync::Arc::clone(&call.pipe.progress));
    assert_eq!(behind.peer_goaway(), None);
}

/// The runtime can go away with the pump, or something of the caller's panic
/// in it.
#[test]
fn requests_are_told_that_the_task_is_gone() {
    let (w, first) = wired(h1);
    let mut call = queued(first, Deadline::Never, Body::empty());
    drop(pump_of(w).pump);
    let error = call.answer().err().unwrap();
    assert_eq!(error.kind(), ErrorKind::ConnectionClosed);
    let task = ErrorKind::Local(LocalKind::Task);
    assert_eq!(source(&error).unwrap().kind(), task);

    // One that had begun, and one behind a failure that is known already.
    let (mut p, mut call) = pumped(h1, Timeout::Off, Body::empty());
    p.run();
    drop(p.pump);
    assert_eq!(call.refusal(), task);
    #[cfg(feature = "h2")]
    {
        let (w, first) = wired(h2);
        let mut p = pump_of(w);
        let mut parts = vec![SETTINGS.to_vec()];
        parts.resize(PUMP_STEPS_PER_POLL + 2, PING.to_vec());
        p.script.0.lock().unwrap().breaks = Some(parts);
        assert!(p.turn());
        drop(p.pump);
        let error = told_late(first);
        assert_eq!(source(&error).unwrap().kind(), ErrorKind::Transport);
    }
}

/// Our write fails because the server is gone, and the alert says why it is.
#[test]
fn an_alert_explains_a_write_that_failed() {
    for (ours, end, explained) in [
        (None, REFUSED, true),
        (None, TlsError::BadRecordMac, false),
        (Some(TlsError::BadRecordMac), REFUSED, false),
    ] {
        let (mut p, mut call) = pumped(h1, Timeout::Off, Body::empty());
        {
            let mut script = p.script.0.lock().unwrap();
            script.breaks = Some(Vec::new());
            script.breaks_with = ours.clone();
            script.ends = Some(end);
        }
        p.run();
        let error = call.answer().err().unwrap();
        if explained {
            refused_by_the_peer(&error);
        } else {
            let expected = ours.map_or(ErrorKind::Transport, |_| ErrorKind::OriginTls);
            assert_eq!(error.kind(), expected);
            assert_ne!(error.tls().map(|(_, tls)| tls), Some(&REFUSED));
        }
    }
}

/// Whoever asks must not take a server that has said anything, or that may have, for one that
/// is not there.
#[test]
fn an_end_without_input_is_told_only_if_it_was_seen() {
    use io::ErrorKind::{BrokenPipe, ConnectionAborted, ConnectionReset, OutOfMemory, TimedOut};
    #[derive(Clone, Copy, Debug)]
    enum Write {
        Works,
        Fails(io::ErrorKind),
        TakesNothing,
    }
    use Write::*;
    const HALF: &[u8] = b"HTTP/1.1 20";
    const NOTICE: &[u8] = b"SSH-2.0-x\r\n";
    const END: &[u8] = b"";
    const PLAIN: Security = Security::Hop(Hop::Plain);
    const TLS: Security = Security::Origin(None);
    for (security, write, input, fails, expected) in [
        (PLAIN, Works, &[END][..], None, true),
        (PLAIN, Works, &[], Some(ConnectionReset), true),
        (PLAIN, Works, &[], Some(BrokenPipe), true),
        (PLAIN, Works, &[], Some(ConnectionAborted), false),
        (PLAIN, Works, &[], Some(OutOfMemory), false),
        (PLAIN, Works, &[HALF, END], None, false),
        (PLAIN, Works, &[HALF], Some(ConnectionReset), false),
        (PLAIN, Works, &[NOTICE, END], None, false),
        // What is found after a failed write. Nothing is no end.
        (PLAIN, Fails(BrokenPipe), &[], None, false),
        (PLAIN, Fails(BrokenPipe), &[END], None, true),
        (
            PLAIN,
            Fails(ConnectionReset),
            &[],
            Some(ConnectionReset),
            true,
        ),
        (PLAIN, Fails(BrokenPipe), &[], Some(OutOfMemory), false),
        (PLAIN, Fails(BrokenPipe), &[HALF], None, false),
        (PLAIN, Fails(BrokenPipe), &[NOTICE, END], None, false),
        // The peer may only be out of reach, and then a socket gives an end as well.
        (PLAIN, Fails(TimedOut), &[END], None, false),
        (PLAIN, TakesNothing, &[END], None, false),
        // The goodbye of TLS is an end. A failure can be that of a write, told again.
        (
            Security::Hop(Hop::Opaque),
            Works,
            &[],
            Some(ConnectionReset),
            false,
        ),
        (
            Security::Hop(Hop::ProxyTls),
            Works,
            &[],
            Some(ConnectionReset),
            false,
        ),
        (TLS, Works, &[END], None, true),
        (TLS, Works, &[], Some(ConnectionReset), false),
        (TLS, Fails(BrokenPipe), &[], Some(BrokenPipe), false),
        (TLS, Fails(BrokenPipe), &[END], None, true),
    ] {
        for interrupted in [0, 1] {
            let case = format!("{security:?} {write:?} {input:?} {fails:?} {interrupted}");
            let (mut w, first) = wired(h1);
            w.work.session.security = security;
            let mut call = queued(first, Deadline::Never, Body::empty());
            let mut p = pump_of(w);
            let parts: Vec<Vec<u8>> = input.iter().map(|part| part.to_vec()).collect();
            if let Fails(kind) = write {
                let mut script = p.script.0.lock().unwrap();
                script.breaks = Some(parts);
                (script.breaks_as, script.fails) = (kind, fails);
            } else {
                let refuses = matches!(write, TakesNothing);
                p.script.0.lock().unwrap().refuses = refuses;
                // The request goes out behind a read that found nothing, or fails to, and the
                // pump waits.
                assert!(!p.turn() && !p.done, "{case}");
                let mut script = p.script.0.lock().unwrap();
                script.input.extend(parts);
                script.fails = fails;
            }
            p.interrupt(Interruptions {
                read: interrupted,
                ..Default::default()
            });
            p.search();
            assert!(p.done, "{case}");
            assert!(call.answer().is_err(), "{case}");
            assert_eq!(evidence(&call).ended_without_input, expected, "{case}");
        }
    }
    let (mut p, mut call) = pumped(h1, Timeout::Off, Body::empty());
    p.run();
    p.script.0.lock().unwrap().ends = Some(TlsError::Truncated);
    p.run();
    assert!(call.answer().is_err());
    assert!(!evidence(&call).ended_without_input);
}

/// Nobody has asked for anything yet, and the request comes before or after the end.
#[test]
fn a_request_that_never_began_learns_of_an_end_without_input() {
    for (input, expected) in [(None, true), (Some(b"HTTP/1.1 503 Full\r\n\r\n"), false)] {
        for submitted in [true, false] {
            let (w, first) = wired(h1);
            let progress = first.progress();
            let (call, late) = if submitted {
                let call = queued(first, Deadline::Never, Body::empty());
                (Some(call), None)
            } else {
                (None, Some(first))
            };
            let mut p = pump_of(w);
            if let Some(input) = input {
                p.push(input);
            }
            p.push(b"");
            p.run();
            assert!(p.done);
            if let Some(mut call) = call {
                assert!(call.answer().is_err());
            }
            if let Some(late) = late {
                assert_eq!(told_late(late).kind(), ErrorKind::ConnectionClosed);
            }
            assert_eq!(quiet_end(&progress), expected, "{submitted}");
        }
    }
}

fn quiet_end(progress: &Progress) -> bool {
    progress.snapshot().ended_without_input
}

/// A write has failed, and the answer can still come: whoever leaves then does not know.
#[test]
fn nobody_is_told_of_an_end_that_is_still_looked_for() {
    for left in [true, false] {
        let (mut p, mut call) = pumped(h1, Timeout::Off, Body::empty());
        p.script.0.lock().unwrap().breaks = Some(Vec::new());
        assert!(!p.turn() && !p.done);
        assert!(p.script.0.lock().unwrap().broke);
        let progress = Arc::clone(&call.pipe.progress);
        p.push(b"");
        if left {
            drop(call);
            p.run();
        } else {
            p.run();
            assert_eq!(call.refusal(), ErrorKind::Transport);
        }
        assert_eq!(quiet_end(&progress), !left);
    }
    #[cfg(feature = "h2")]
    {
        // The client gives up the search before it gets to the end.
        let (w, first) = wired(h2);
        let progress = first.progress();
        let mut p = pump_of(w);
        p.script.0.lock().unwrap().breaks = Some(vec![Vec::new()]);
        p.put_off(usize::MAX);
        for _ in 0..PUMP_STEPS_PER_POLL {
            assert!(p.turn());
        }
        p.script.0.lock().unwrap().now += LAST_ANSWER_TIME;
        p.run();
        assert!(p.done);
        assert!(!p.script.0.lock().unwrap().input.is_empty());
        drop(told_late(first));
        assert!(!quiet_end(&progress));
    }
}

/// The frames of the connection are input too, whichever stream they are for, and so are the
/// answers to others.
#[test]
#[cfg(feature = "h2")]
fn what_came_for_others_is_input() {
    for settings in [true, false] {
        let (mut p, mut call) = pumped(h2, Timeout::Off, Body::empty());
        if settings {
            p.push(&SETTINGS);
        }
        p.run();
        p.push(b"");
        p.run();
        assert_eq!(call.refusal(), ErrorKind::Truncated);
        assert_eq!(evidence(&call).ended_without_input, !settings);
    }
    let (mut p, mut call) = pumped(h1, Timeout::Off, Body::empty());
    p.run();
    p.push(b"HTTP/1.1 204 No Content\r\n\r\n");
    p.run();
    drop(call.answer().unwrap());
    let mut next = queued(
        p.entry.reserve(p.script.time()).unwrap(),
        Deadline::Never,
        Body::empty(),
    );
    p.run();
    p.push(b"");
    p.run();
    assert_eq!(next.refusal(), ErrorKind::Truncated);
    assert!(!evidence(&next).ended_without_input);
}
