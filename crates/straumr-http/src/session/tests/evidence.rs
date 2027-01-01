//! What the caller knows after dispatch and cancellation.
use super::*;

/// The caller has the answer and goes on, to the target of a redirect for
/// one. The request was sent all the same.
#[test]
#[cfg(feature = "h2")]
fn a_request_is_sent_with_its_last_byte_also_when_its_exchange_is_over() {
    let (mut w, first) = wired(h2);
    w.received(&SETTINGS).unwrap();
    let mut call = w.queue(first, Deadline::Never, Body::bytes("abc"));
    let s = &mut w.work.session;
    assert!(s.take(w.now));
    s.uploads(&mut Context::from_waker(std::task::Waker::noop()), &|| {
        w.now
    });
    let n = s.wire.output().len();
    s.written(n - 1, w.now);
    // `:status: 303`, and the end of the stream.
    w.received(b"\0\0\x05\x01\x05\0\0\0\x01\x08\x03303")
        .unwrap();
    drop(call.answer().unwrap());
    assert_eq!(evidence(&call).dispatch, Dispatch::MaybeSent);
    w.work.session.written(1, w.now);
    assert_eq!(evidence(&call).dispatch, Dispatch::Sent);
    assert!(w.work.session.departed.is_empty());
    let behind = crate::client::History::after_redirect(std::sync::Arc::clone(&call.pipe.progress));
    assert_eq!(
        (behind.stream(), behind.dispatch()),
        (None, Some(Dispatch::Sent))
    );
    assert!(behind.redirected() && !behind.unprocessed());
}

/// Gives up the request as its caller does who drops it.
fn give_up(call: &mut Call) {
    call.sending = Box::pin(std::future::pending());
}
#[cfg(feature = "h2")]
fn endless() -> Body {
    Body::stream(Gated(Arc::default(), b""), None)
}

/// Its HEADERS wait in the queue, and what is still to become of them is not known
/// before the transport has taken them or the connection is over.
#[test]
#[cfg(feature = "h2")]
fn a_request_given_up_before_it_began_learns_what_became_of_it() {
    fn write(p: &Pumped) {
        p.script.0.lock().unwrap().writes = true;
    }
    fn fail_a_write(p: &Pumped) {
        write(p);
        p.script.0.lock().unwrap().breaks = Some(Vec::new());
    }
    fn drop_the_task(p: &mut Pumped) {
        p.pump = Box::pin(std::future::pending());
    }
    type End = fn(&mut Pumped, &mut Call);
    let ends: [(&str, Dispatch, End); 8] = [
        ("a failed read", Dispatch::NotSent, |p, _| {
            p.script.0.lock().unwrap().ends = Some(TlsError::BadRecordMac);
        }),
        ("the peer closes", Dispatch::NotSent, |p, _| p.push(b"")),
        // The core has cleared the output by the time that it says so.
        ("a fault of the peer", Dispatch::NotSent, |p, _| {
            p.push(&BAD);
            p.run();
            write(p);
        }),
        // Here `farewell` clears it.
        ("no answer to a ping", Dispatch::NotSent, |p, _| {
            for wait in [PING_INTERVAL, PING_TIMEOUT] {
                p.pass(wait);
                p.run();
            }
            write(p);
        }),
        ("no failure at all", Dispatch::NotSent, |p, other| {
            give_up(other);
            p.entry.capacity().drain(Retirement::PoolClosed);
        }),
        ("the task is dropped", Dispatch::NotSent, |p, _| {
            drop_the_task(p);
        }),
        ("a failed write", Dispatch::MaybeSent, |p, _| {
            fail_a_write(p);
        }),
        // The pump still looks whether the peer has said something.
        ("both", Dispatch::MaybeSent, |p, _| {
            fail_a_write(p);
            p.turn();
            assert!(p.script.0.lock().unwrap().broke && !p.done);
            drop_the_task(p);
        }),
    ];
    for (how, dispatch, end) in ends {
        for (body, timeout) in [
            (Body::bytes("abc"), false),
            (endless(), false),
            (endless(), true),
        ] {
            let total = Duration::from_secs(5);
            let (mut p, mut call) = pumped_with(h2, total, body, |cfg| {
                // A second request can wait behind the first.
                cfg.limits.h2_streams(crate::StreamCount(2)).unwrap();
            });
            p.script.0.lock().unwrap().writes = false;
            p.push(&SETTINGS);
            p.run();
            assert_eq!(evidence(&call).reused(), Some(false), "it has begun");
            if timeout {
                p.pass(total);
                p.run();
                assert_eq!(call.refusal(), ErrorKind::TotalTimeout);
            } else {
                give_up(&mut call);
            }
            let place = p.entry.reserve(p.script.time()).unwrap();
            let mut other = queued(place, Deadline::Never, Body::empty());
            p.run();
            assert_eq!(evidence(&other).reused(), Some(true));
            for call in [&call, &other] {
                assert_eq!(evidence(call).dispatch, Dispatch::MaybeSent, "{how}");
                assert!(!evidence(call).unprocessed, "{how}");
            }

            end(&mut p, &mut other);
            p.run();
            for call in [&call, &other] {
                assert_eq!(evidence(call).dispatch, dispatch, "{how}");
                let unsent = dispatch == Dispatch::NotSent;
                assert_eq!(evidence(call).unprocessed, unsent, "{how}");
            }
            let output = p.output();
            let told = matches!(how, "a fault of the peer" | "no answer to a ping");
            assert_eq!(output.is_empty(), !told, "{how}");
            if told {
                let kinds = frames(&output).into_iter().map(|frame| frame.0);
                let kinds: Vec<u8> = kinds.collect();
                assert_eq!(kinds.last(), Some(&7), "{how}");
                assert!(!kinds.contains(&1), "{how}");
            }
        }
    }
}

#[test]
#[cfg(feature = "h2")]
fn a_request_begins_with_the_first_byte_of_its_own() {
    for (body, whole) in [(Body::bytes("abc"), true), (endless(), false)] {
        let (mut w, call, ahead) = departed(body);
        let s = &mut w.work.session;
        s.written(ahead, w.now);
        assert_eq!(s.departed.len(), 1);
        s.written(1, w.now);
        // There is nothing more to learn of a request that is not whole.
        assert_eq!(s.departed.len(), usize::from(whole));
        s.written(s.wire.output().len(), w.now);
        assert!(s.departed.is_empty());
        let sent = if whole {
            Dispatch::Sent
        } else {
            Dispatch::MaybeSent
        };
        assert_eq!(evidence(&call).dispatch, sent);
        drop(w);
        assert_eq!(evidence(&call).dispatch, sent);
    }
    for (more, dispatch) in [(0, Dispatch::NotSent), (1, Dispatch::MaybeSent)] {
        let (mut w, call, ahead) = departed(endless());
        w.work.session.written(ahead + more, w.now);
        assert_eq!(evidence(&call).dispatch, Dispatch::MaybeSent);
        drop(w);
        assert_eq!(evidence(&call).dispatch, dispatch);
    }
    // A transport that takes nothing has none of it.
    let (mut w, call, _) = departed(endless());
    w.work.session.offered = true;
    let wrote = w.work.session.wrote(Poll::Ready(Ok(0)), w.now);
    assert!(matches!(wrote, Poll::Ready(Offer::Failed)));
    drop(w);
    assert_eq!(evidence(&call).dispatch, Dispatch::NotSent);
}
/// A request that was given up with all of it in the queue, and how many bytes are
/// before it.
#[cfg(feature = "h2")]
fn departed(body: Body) -> (Wired<http2::H2Engine>, Call, usize) {
    let (mut w, first) = wired(h2);
    let mut call = w.queue(first, Deadline::Never, body);
    let (s, now) = (&mut w.work.session, w.now);
    let ahead = s.wire.output().len();
    assert!(s.take(now));
    s.uploads(&mut Context::from_waker(std::task::Waker::noop()), &|| now);
    give_up(&mut call);
    s.tick(now).unwrap();
    assert!(s.active.is_empty() && s.departed.len() == 1);
    (w, call, ahead)
}

/// Giving it up empties the queue of an HTTP/1 connection. That says nothing of
/// what the write took that failed.
#[test]
fn a_failed_write_is_remembered_when_the_request_is_given_up() {
    for failed in [false, true] {
        let (mut p, mut call) = pumped(h1, straumr_base::time::Timeout::Off, Body::bytes("abc"));
        {
            let mut script = p.script.0.lock().unwrap();
            script.writes = failed;
            script.breaks = failed.then(Vec::new);
        }
        assert!(!p.turn() && !p.done);
        assert_eq!(p.script.0.lock().unwrap().broke, failed);
        assert_eq!(call.place.stage(), Stage::Admitted);
        give_up(&mut call);
        p.run();
        assert!(p.done);
        let dispatch = if failed {
            Dispatch::MaybeSent
        } else {
            Dispatch::NotSent
        };
        assert_eq!(evidence(&call).dispatch, dispatch);
        assert_eq!(evidence(&call).unprocessed, !failed);
    }
}

/// Whatever the peer says of the request, or the queue: an answer shows that somebody
/// has acted on it.
#[test]
fn a_request_with_an_answer_is_never_unprocessed() {
    for answered in [false, true] {
        for refused in [false, true] {
            let progress = Progress::new(connection());
            if answered {
                progress.observed_head();
            }
            if refused {
                progress.refused();
            } else {
                progress.finish(Dispatch::NotSent);
            }
            assert_eq!(progress.loss().unprocessed(), !answered);
            assert_eq!(progress.snapshot().unprocessed, !answered);
        }
    }
}

/// Whoever gave up on the answer still learns that the peer refused, or
/// that there was a response, even if nothing of the request had gone out.
#[test]
#[cfg(feature = "h2")]
fn what_is_known_of_a_request_does_not_wait_for_its_end() {
    // RST_STREAM with REFUSED_STREAM, and an interim head before it.
    let refusal = [0, 0, 4, 3, 0, 0, 0, 0, 1, 0, 0, 0, 7];
    let hints = b"\0\0\x05\x01\x04\0\0\0\x01\x08\x03103";
    for hinted in [false, true] {
        let (mut w, first) = wired(h2);
        w.received(&SETTINGS).unwrap();
        let call = w.sent(first, Body::empty());
        assert!(!evidence(&call).unprocessed);
        if hinted {
            w.received(hints).unwrap();
        }
        w.received(&refusal).unwrap();
        assert_eq!(evidence(&call).unprocessed, !hinted);
        assert_eq!(evidence(&call).dispatch, Dispatch::Sent);
    }

    /// Looks at what the caller could see while it runs.
    #[derive(Clone)]
    struct Hook(Arc<std::sync::OnceLock<Arc<Pipe>>>);
    impl ForwardRequest for Hook {
        fn authorize(&mut self, _: &http::Method, _: &str) -> ConnectResult<PreparedForward> {
            Ok(PreparedForward {
                header: None,
                exchange: straumr_base::panics::Contained::new(Box::new(self.clone())),
            })
        }
    }
    impl ForwardExchange for Hook {
        fn before_first_write(
            &mut self,
            _: straumr_dial::UnsentHead<'_>,
        ) -> ConnectResult<straumr_dial::BeforeWrite> {
            self.before_write().map(|()| straumr_dial::BeforeWrite::Go)
        }
        fn before_write(&mut self) -> ConnectResult<()> {
            Ok(())
        }
        fn response(
            &mut self,
            _: straumr_http_core::Status,
            _: &[&[u8]],
            _: Dispatch,
        ) -> ConnectResult<()> {
            let progress = &self.0.get().unwrap().progress;
            assert!(progress.is_answered(), "known before the hook runs");
            Err(ConnectError::new(ConnectReason::Proxy)
                .with_source(io::Error::other("elsewhere"))
                .at_stage(ConnectorStage::Resolve))
        }
    }
    // Answers to a request that has not gone out: a final one, an interim one
    // over the limit of their number or of their bytes, and a switch that
    // nobody asked for.
    for (status, interim) in [(200, 9), (103, 0), (103, 9), (101, 9)] {
        let pipe = Arc::default();
        let hook = Box::new(Hook(Arc::clone(&pipe)));
        let (mut w, first) = wired_with(
            |cfg, _, _| {
                http1::H1Engine::new(
                    cfg,
                    Some(straumr_base::panics::Contained::new(forwards_one(hook))),
                )
            },
            |cfg| {
                cfg.limits.interim(crate::InterimCount(interim));
                cfg.limits
                    .response_head_bytes(crate::ResponseHeadBytes(16))
                    .unwrap();
            },
        );
        let mut call = w.queue(first, Deadline::Never, Body::empty());
        assert!(pipe.set(Arc::clone(&call.pipe)).is_ok());
        assert!(w.work.session.take(w.now));
        let error = w
            .received(format!("HTTP/1.1 {status} X\r\n\r\n").as_bytes())
            .unwrap_err();
        assert_eq!(error.connect_stage(), None);
        call.pipe.progress.finish(Dispatch::NotSent);
        assert!(!evidence(&call).unprocessed);
        drop(w);
        assert!(call.answer().is_err());
    }
}
