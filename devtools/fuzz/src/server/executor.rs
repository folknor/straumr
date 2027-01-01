use super::*;

/// The scripted wire as the server has it.
struct Line {
    wire: Wire,
    zero: bool,
    clock: Arc<HandClock>,
    start: straumr_base::time::Reading,
    reader: Option<Waker>,
    writer: Option<Waker>,
    flushed: usize,
    eof: Option<usize>,
    /// The input has come to its end, or a read has failed.
    over: bool,
    write_failed: bool,
    read_failed: bool,
    first: Option<io::ErrorKind>,
    input: Vec<u8>,
    delivered: Arc<AtomicUsize>,
    trace: Vec<(usize, usize)>,
}
impl Line {
    fn now(&self) -> Duration {
        (self.clock.time() - self.start).unwrap()
    }
    fn output<T>(
        &mut self,
        cx: &Context<'_>,
        call: impl FnOnce(&mut Wire, Duration) -> Answer<T>,
    ) -> Poll<io::Result<T>> {
        assert!(!self.write_failed, "the output is used after it has failed");
        let now = self.now();
        let answer = call(&mut self.wire, now);
        if matches!(answer, Answer::Nothing) {
            self.writer = Some(cx.waker().clone());
        }
        // Record the error seen by this writer. A transport loss may
        // also be announced to a reader before a write fails.
        if let Answer::Failed(error) = &answer {
            self.write_failed = true;
            self.first.get_or_insert(error.kind());
        }
        answer.poll(cx)
    }
    /// For what gives the peer all that was written.
    fn pass_on(
        &mut self,
        cx: &Context<'_>,
        call: impl FnOnce(&mut Wire, Duration) -> Answer<()>,
    ) -> Poll<io::Result<()>> {
        let done = self.output(cx, call);
        if matches!(done, Poll::Ready(Ok(()))) {
            self.flushed = self.wire.output().len();
        }
        done
    }
}
struct Link(Rc<RefCell<Line>>);
impl AsyncRead for Link {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let line = &mut *self.0.borrow_mut();
        assert!(!line.over, "a read behind the end of the input");
        let now = line.now();
        let room = buf.initialize_unfilled();
        assert!(!room.is_empty(), "a read without room");
        let answer = line.wire.read(now, room);
        match &answer {
            Answer::Nothing => line.reader = Some(cx.waker().clone()),
            Answer::Ready(0) => {
                line.over = true;
                line.eof = Some(line.wire.output().len());
            }
            Answer::Ready(n) => {
                line.input.extend_from_slice(&room[..*n]);
                line.delivered.store(line.input.len(), Ordering::Relaxed);
            }
            Answer::Failed(error) => {
                (line.over, line.read_failed) = (true, true);
                line.first.get_or_insert(error.kind());
            }
            _ => {}
        }
        answer.poll(cx).map_ok(|n| buf.advance(n))
    }
}
impl AsyncWrite for Link {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let line = &mut *self.0.borrow_mut();
        let done = line.output(cx, |wire, now| wire.write(now, bytes));
        if line.write_failed && line.zero {
            if line.first == Some(WRITE_FAILS) {
                line.first = Some(io::ErrorKind::WriteZero);
            }
            return Poll::Ready(Ok(0));
        }
        if matches!(done, Poll::Ready(Ok(_))) {
            let at = (line.wire.output().len(), line.input.len());
            line.trace.push(at);
        }
        done
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.borrow_mut().pass_on(cx, Wire::flush)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.borrow_mut().pass_on(cx, Wire::close)
    }
}

/// Serve one connection to its end.
pub(super) fn run(setup: &Setup, script: Script, peer: &mut dyn Peer) -> Outcome {
    let Script {
        wire,
        zero,
        mut arm,
        stop: mut stop_at,
        time,
    } = script;
    let clock = HandClock::dated(straumr_base::time::UnixSecond::new(1_800_000_000));
    let mut config = setup.config(&clock);
    config.transport.connection_timeout = time;
    let stop = StopSource::new();
    let delivered = Arc::<AtomicUsize>::default();
    let log = Log::default();
    let app = app(&log, &delivered, &stop, setup.ready());
    let start = clock.time();
    let line = Rc::new(RefCell::new(Line {
        wire,
        zero,
        clock: Arc::clone(&clock),
        start,
        reader: None,
        writer: None,
        flushed: 0,
        eof: None,
        over: false,
        write_failed: false,
        read_failed: false,
        first: None,
        input: Vec::new(),
        delivered,
        trace: Vec::new(),
    }));
    let (tx, events) = mpsc::sync_channel(4 * straumr_test_http1::REFERENCE_BYTES);
    let info = ContextInfo {
        stop: stop.token(),
        ..ContextInfo::default()
    };
    let woken = Arc::new(crate::wake::Flag::ready());
    let waker = Waker::from(Arc::clone(&woken));
    let mut polls = 0;
    let mut heard = 0;
    let served = {
        let stream = Link(Rc::clone(&line));
        let serve = serve_connection(
            Opening::new(config).cleartext(stream),
            &app,
            info,
            EventSink::new(tx).into(),
        );
        let mut serve = pin!(serve);
        loop {
            straumr_fuzz_engine::turn();
            let polled = woken.take();
            if polled {
                polls += 1;
                if polls == HELD_OFF {
                    for side in [Side::Input, Side::Output] {
                        line.borrow_mut().wire.script(side, []);
                    }
                }
                if let Poll::Ready(done) = serve.as_mut().poll(&mut Context::from_waker(&waker)) {
                    break done;
                }
            }
            let quiet = !woken.is_set();
            let mut line = line.borrow_mut();
            let now = line.now();
            let flushed = line.flushed;
            if quiet || flushed > heard {
                heard = flushed;
                let acts = peer.look(&line.wire.output()[..flushed], &locked(&log), quiet);
                let any = !acts.is_empty();
                for act in acts {
                    match act {
                        Act::Say(bytes) => line.wire.push(now, &bytes),
                        Act::End => line.wire.end(now, End::Eof),
                    }
                }
                if any {
                    line.reader.take().into_iter().for_each(Waker::wake);
                    continue;
                }
            }
            if !quiet {
                continue;
            }
            // Nothing happens at this moment any more.
            let scripted = [
                line.wire.next(Way::Read, now),
                line.wire.next(Way::Write, now),
                arm.map(|(at, _)| at.max(now)),
                stop_at.map(|at| at.max(now)),
            ];
            let sleeps = clock
                .pending()
                .into_iter()
                .map(|end| (end - start).unwrap());
            let sleeps = sleeps.filter(|&at| at > now);
            let next = sleeps.chain(scripted.into_iter().flatten()).min();
            let next = next.unwrap_or_else(|| {
                panic!("nobody wakes the connection any more: {:?}", locked(&log))
            });
            assert!(next < PATIENCE, "it goes on for ever: {:?}", locked(&log));
            // Whatever comes at that time is there before anybody looks. Only the wire wakes
            // whoever waits for the wire, or a wake that is lost elsewhere would not show.
            // A stop can select the present tick, which next() skips.
            let mut room = line.wire.full.is_some_and(|full| full.until == next.into());
            if let Some((_, breaks)) = arm.take_if(|(at, _)| *at <= next) {
                line.wire.breaks = Some(breaks);
                room = true;
            }
            let input = line.wire.waiting(next);
            let wakers = [
                line.reader.take_if(|_| input),
                line.writer.take_if(|_| room),
            ];
            drop(line);
            clock.advance(next - now);
            if stop_at.take_if(|at| *at <= next).is_some() {
                stop.stop();
            }
            wakers.into_iter().flatten().for_each(Waker::wake);
        }
    };
    let took = (clock.time() - start).unwrap();
    assert!(
        straumr_base::time::Timeout::After(took) <= time,
        "{took:?} is more than {time:?}"
    );
    if served
        .as_ref()
        .is_err_and(|ended| matches!(ended.cause, OVER))
    {
        assert_eq!(took, time.expect("expired deadline"), "its time was not up");
    }
    let result = match served {
        Ok(None) => Ok(None),
        Ok(Some((up, state))) => {
            let number = state.downcast().expect("the number of the request");
            Ok(Some((*number, up.leftover)))
        }
        Err(ended) => Err((ended.cause, ended.error.kind())),
    };
    let told = events
        .try_iter()
        .filter_map(|event| match event {
            ListenerEvent::Failure { cause, .. } => Some(cause),
            ListenerEvent::Panicked { .. } => panic!("a panic was caught"),
            _ => None,
        })
        .collect();
    let log = std::mem::take(&mut *locked(&log));
    let line = &mut *line.borrow_mut();
    let outcome = Outcome {
        input: std::mem::take(&mut line.input),
        output: line.wire.output().to_vec(),
        flushed: line.flushed,
        eof: line.eof,
        trace: std::mem::take(&mut line.trace),
        log,
        result,
        told,
        first: line.first,
        read_failed: line.read_failed,
        write_failed: line.write_failed,
    };
    outcome.check();
    outcome
}
