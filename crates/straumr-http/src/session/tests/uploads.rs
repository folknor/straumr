use super::*;

fn expecting<E: Engine>(
    engine: impl FnOnce(&SessionConfig, ClientConnection, straumr_base::time::Reading) -> E,
    body: Body,
) -> (Pumped, Call) {
    let (w, first) = wired(engine);
    let call = queued_as(first, Deadline::Never, body, true);
    (pump_of(w), call)
}
/// The time to wait for a 100 is up, and the refusal is there behind an interruption.
#[test]
fn an_interrupted_read_releases_no_body() {
    for endless in [false, true] {
        let (mut p, mut call) = expecting(h1, Body::bytes("~~~"));
        p.run();
        p.pass(CONTINUE);
        p.push(b"HTTP/1.1 413 No\r\nContent-Length: 0\r\n\r\n");
        p.interrupt(Interruptions {
            read: if endless { usize::MAX } else { 1 },
            ..Default::default()
        });
        p.turn();
        p.turn();
        assert_eq!(p.output().ends_with(b"~~~"), endless);
        if !endless {
            assert_eq!(call.answer().unwrap().0.status.as_u16(), 413);
        }
    }
}

#[test]
fn a_read_that_is_put_off_releases_no_body() {
    for endless in [false, true] {
        let (mut p, mut call) = expecting(h1, Body::bytes("~~~"));
        p.run();
        p.pass(CONTINUE);
        p.push(b"HTTP/1.1 413 No\r\nContent-Length: 0\r\n\r\n");
        p.put_off(if endless { usize::MAX } else { 3 });
        for _ in 0..PUMP_STEPS_PER_POLL * 2 {
            p.turn();
        }
        assert_eq!(p.output().ends_with(b"~~~"), endless);
        if !endless {
            assert_eq!(call.answer().unwrap().0.status.as_u16(), 413);
        }
    }
}

/// Nobody asked for the body, and the server has decided without it. That the
/// reader is ready at last changes nothing about the answer.
#[test]
fn an_answer_instead_of_a_100_is_not_lost_to_a_late_reader() {
    #[cfg(feature = "h2")]
    const H2_BODY: [&[u8]; 3] = [
        &H2_HEAD,
        &[0, 0, 1, 0, 0, 0, 0, 0, 1, b'o'],
        &[0, 0, 1, 0, 1, 0, 0, 0, 1, b'k'],
    ];
    let h1_body: [&[u8]; 3] = [b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n", b"o", b"k"];
    let open = || Arc::new(AtomicBool::new(false));
    for overdue in [false, true] {
        let gates = [open(), open()];
        let body = |gate: &Arc<AtomicBool>| Body::stream(Gated(Arc::clone(gate), b"~~~"), None);
        let first = expecting(h1, body(&gates[0]));
        #[cfg(feature = "h2")]
        let second = expecting(h2, body(&gates[1]));
        for (((mut p, mut call), gate), parts) in [
            first,
            #[cfg(feature = "h2")]
            second,
        ]
        .into_iter()
        .zip(&gates)
        .zip([
            h1_body,
            #[cfg(feature = "h2")]
            H2_BODY,
        ]) {
            #[cfg(feature = "h2")]
            if parts == H2_BODY {
                p.push(&SETTINGS);
            }
            p.run();
            if overdue {
                p.pass(CONTINUE);
            }
            p.run();
            p.push(parts[0]);
            p.push(parts[1]);
            p.run();
            gate.store(true, SeqCst);
            p.run();
            p.push(parts[2]);
            p.run();
            let (head, reader) = call.answer().unwrap();
            assert_eq!(head.status.as_u16(), 200);
            let (body, end) = read(reader);
            assert_eq!(body, b"ok");
            let error = Error::from_body(end.unwrap_err());
            assert_eq!(error.kind(), ErrorKind::UploadCutShort);
            assert!(source(&error).is_none());
            assert!(!p.output().contains(&b'~'));
        }
    }
}

/// The time for a 100 is over and the body goes out. An early success after
/// that does not stop it.
#[test]
#[cfg(feature = "h2")]
fn an_upload_that_began_without_a_100_goes_on_beside_the_answer() {
    let gate = Arc::new(AtomicBool::new(false));
    let body = Body::stream(Gated(Arc::clone(&gate), b"~~~"), Some(3));
    let (mut p, mut call) = expecting(h2, body);
    p.push(&[0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 1]);
    p.run();
    p.pass(CONTINUE);
    gate.store(true, SeqCst);
    p.run();
    let sent = |p: &Pumped| p.output().iter().filter(|b| **b == b'~').count();
    assert_eq!(sent(&p), 1);
    p.push(&H2_HEAD);
    // A larger window, and the end of the answer.
    p.push(&[0, 0, 4, 8, 0, 0, 0, 0, 1, 0, 0, 0, 9]);
    p.run();
    assert_eq!(sent(&p), 3);
    p.push(&[0, 0, 0, 0, 1, 0, 0, 0, 1]);
    p.run();
    assert!(read(call.answer().unwrap().1).1.is_ok());
}

/// Dropping the response inside the read puts cancellation between the
/// pump's first check and the point where it could queue more DATA.
#[test]
#[cfg(feature = "h2")]
fn a_cancelled_stream_does_not_queue_what_its_reader_returns() {
    struct Cancel(Arc<std::sync::Mutex<Option<Reader>>>);
    impl AsyncRead for Cancel {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            out: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            let Some(response) = self.0.lock().unwrap().take() else {
                return Poll::Pending;
            };
            drop(response);
            out[0] = b'x';
            Poll::Ready(Ok(1))
        }
    }

    let response = Arc::default();
    let body = Body::stream(Cancel(Arc::clone(&response)), None);
    let (mut p, mut call) = pumped(h2, straumr_base::time::Timeout::Off, body);
    p.push(&SETTINGS);
    p.run();
    p.push(&H2_HEAD);
    p.run();
    *response.lock().unwrap() = Some(call.answer().unwrap().1);
    p.run();
    let sent = frames(&p.output());
    assert!(sent.iter().any(|frame| frame.0 == 3), "missing reset");
    assert!(sent.iter().all(|frame| frame.0 != 0), "sent DATA");
}

/// Which failure an upload that is cut short has to show for it.
#[test]
fn an_upload_cut_short_by_a_dead_writer_says_so() {
    const CONTINUE: &[u8] = b"HTTP/1.1 100 Continue\r\n\r\n";
    const ANSWER: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    for (parts, caused) in [
        (vec![CONTINUE.to_vec(), ANSWER.to_vec()], true),
        // It was never asked for.
        (vec![ANSWER.to_vec()], false),
    ] {
        let (mut p, mut call) = expecting(h1, Body::bytes("~~~"));
        {
            // The head goes out and its flush fails.
            let mut script = p.script.0.lock().unwrap();
            script.flushes = false;
        }
        p.run();
        {
            let mut script = p.script.0.lock().unwrap();
            script.flushes = true;
            script.breaks = Some(parts);
            script.breaks_with = Some(TlsError::BadRecordMac);
        }
        p.run();
        let (_, reader) = call.answer().unwrap();
        let error = Error::from_body(read(reader).1.unwrap_err());
        assert_eq!(error.kind(), ErrorKind::UploadCutShort);
        let cause = source(&error).map(Error::kind);
        assert_eq!(cause, caused.then_some(ErrorKind::OriginTls));
        assert_eq!(error.tls().is_some(), caused);
    }
}

/// Whatever the readers do as they go, and whether the pump ends by itself or
/// is taken down. What the exchanges are told is the first failure there was.
#[test]
#[cfg(feature = "h2")]
fn readers_that_panic_cost_nobody_an_answer() {
    let bombs = || {
        let form = Multipart::new()
            .part("a", None, "text/plain", body_bomb())
            .part("b", None, "text/plain", body_bomb());
        form.finish().unwrap().0
    };
    // The peer breaks the rules after our write failed, or does not.
    for frame in [&PING[..], &SETTINGS] {
        let (w, first) = wired(h2);
        w.entry.capacity().set_max(3);
        let others = [(); 2].map(|()| w.entry.reserve(w.now).unwrap());
        let mut calls = vec![queued(first, Deadline::Never, bombs())];
        calls.extend(others.map(|r| queued(r, Deadline::Never, bombs())));
        let mut p = pump_of(w);
        p.script.0.lock().unwrap().breaks = Some(vec![frame.to_vec()]);
        p.search();
        assert!(p.done);
        for call in &mut calls {
            let error = call.answer().err().unwrap();
            let begun = evidence(call).reused().is_some();
            let first = if begun {
                &error
            } else {
                source(&error).unwrap()
            };
            assert_eq!(first.kind(), ErrorKind::Transport, "{error:?}");
        }
    }
    // Two under way when the runtime goes.
    let (w, first) = wired_with(h2, |cfg| {
        cfg.limits.h2_streams(crate::StreamCount(2)).unwrap();
    });
    let second = w.entry.reserve(w.now).unwrap();
    let calls = [
        first,
        #[cfg(feature = "h2")]
        second,
    ]
    .map(|r| queued(r, Deadline::Never, bombs()));
    let mut p = pump_of(w);
    p.push(&SETTINGS);
    p.run();
    drop(p.pump);
    for mut call in calls {
        assert!(evidence(&call).reused().is_some());
        assert_eq!(call.refusal(), ErrorKind::Local(LocalKind::Task));
    }
}

/// Bytes behind the end of an answer are a fault too, but not the first.
#[test]
fn excess_after_a_failed_write_does_not_hide_it() {
    let (mut p, mut call) = pumped(h1, straumr_base::time::Timeout::Off, Body::empty());
    p.script.0.lock().unwrap().flushes = false;
    p.run();
    {
        let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\nX";
        let mut script = p.script.0.lock().unwrap();
        script.flushes = true;
        script.breaks = Some(vec![answer.to_vec()]);
    }
    p.run();
    let (_, reader) = call.answer().unwrap();
    let error = Error::from_body(read(reader).1.unwrap_err());
    assert_eq!(error.kind(), ErrorKind::Transport);
}

/// A cause can wait for a place in the pool when it is dropped, and the one
/// of its own connection may be all there is.
#[test]
fn a_cause_is_dropped_when_the_place_is_free() {
    struct Cause(Arc<Slots>, Arc<AtomicBool>);
    impl std::fmt::Debug for Cause {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("Cause")
        }
    }
    impl std::fmt::Display for Cause {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("cause")
        }
    }
    impl std::error::Error for Cause {}
    impl Drop for Cause {
        fn drop(&mut self) {
            let free = self.0.claim().is_some_and(|slot| slot.granted());
            self.1.store(free, SeqCst);
        }
    }
    struct Fails(Option<io::Error>);
    impl AsyncRead for Fails {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            self.0.take().map_or(Poll::Pending, |e| Poll::Ready(Err(e)))
        }
    }
    impl AsyncWrite for Fails {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            out: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(out.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    for idle in [true, false] {
        let slots = Slots::new(
            crate::ConnectionCount::new(1).unwrap(),
            ClientPurpose::Application,
        );
        let slot = slots.claim().unwrap();
        let free = Arc::new(AtomicBool::new(false));
        let cfg = Arc::new(SessionConfig::from(&Config::default()));
        let (entry, first, line) = Entry::open(slot.connection(), Protocol::Http1, 1, None, None);
        let slot = slot.grant().unwrap().serve(entry.capacity());
        let call = (!idle).then(|| queued(first, Deadline::Never, Body::empty()));
        let session = Session::new(
            h1(
                &cfg,
                slot.connection(),
                straumr_base::time::Reading::system(),
            ),
            cfg,
            entry.capacity(),
            Security::Hop(Hop::Plain),
        );
        let cause = Cause(Arc::clone(&slots), Arc::clone(&free));
        let io = Box::new(Fails(Some(io::Error::other(cause))));
        let work = Pump::new(line, session, io, slot);
        // The caller has given up.
        drop(call);
        futures_lite::future::block_on(pump(work, Arc::new(straumr_host::SystemClock)));
        assert!(free.load(SeqCst));
    }
}
