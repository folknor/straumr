//! A reader and a writer over one asynchronous stream, polled only when they were woken.

use super::*;

use crate::wake::Flag;

/// The reader or the writer.
struct Half {
    ops: VecDeque<(Op, usize)>,
    now: Option<Doing>,
    /// Of the last poll. Only its wake counts.
    flag: Arc<Flag>,
    /// Its output found no room in the last poll.
    wants_room: bool,
}
struct Doing {
    op: Op,
    patience: usize,
    flushes: usize,
    /// Its last poll was pending, and it was not woken since.
    waits: bool,
}
impl Half {
    fn new() -> Self {
        Self {
            ops: VecDeque::new(),
            now: None,
            flag: Arc::default(),
            wants_room: false,
        }
    }
    fn woken(&self) -> bool {
        self.flag.is_set()
    }
    fn runs(&self) -> bool {
        self.now.is_some() && self.woken()
    }
    fn sleeps(&self) -> bool {
        self.now.is_some() && !self.woken()
    }
    fn rests(&self) -> bool {
        self.now.is_none() && self.ops.is_empty()
    }
}

const READER: usize = 0;
const WRITER: usize = 1;

type Opening = Pin<Box<dyn Future<Output = Result<Stream, straumr_tls::StreamError>>>>;

pub fn run(mut run: Run<'_>, conn: Connection) {
    let Some(stream) = shake_hands(&mut run, conn) else {
        return;
    };
    run.opened(&stream);
    let mut tasks = Tasks {
        halves: [Half::new(), Half::new()],
        stream,
        run,
    };
    if !tasks.run.script.end_first {
        tasks.stream.wait_for_answer();
    }
    for &(op, patience) in &tasks.run.script.ops {
        let half = usize::from(!matches!(op, Op::Read(..)));
        tasks.halves[half].ops.push_back((op, patience));
    }
    tasks.go();
    let writer = &mut tasks.halves[WRITER].ops;
    writer.push_back((Op::Flush, usize::MAX));
    tasks.go();
    if tasks.run.may_write() {
        let before = tasks.run.accepted;
        let probe = [(Op::Write(1), usize::MAX), (Op::Flush, usize::MAX)];
        tasks.halves[WRITER].ops.extend(probe);
        tasks.go();
        // Whatever became of the input.
        let accepted = tasks.run.accepted > before;
        assert!(accepted || tasks.run.output.is_some() || tasks.run.closed_by_peer());
    }
    loop {
        straumr_fuzz_engine::turn();
        let run = &tasks.run;
        let done = run.input.is_some() && run.delivered == run.witness.data;
        let read = (Op::Read(Mode::Plain, 5000), usize::MAX);
        tasks.halves[READER].ops.push_back(read);
        if !tasks.go() || done {
            return tasks.run.finish(&tasks.stream);
        }
    }
}

fn shake_hands(run: &mut Run<'_>, conn: Connection) -> Option<Stream> {
    let lent = Lent(Rc::clone(&run.world));
    let mut opening: Opening = if run.script.driver == Driver::Tokio {
        Box::pin(Stream::new_async(lent, conn))
    } else {
        Box::pin(Stream::new_futures(lent, conn))
    };
    loop {
        straumr_fuzz_engine::turn();
        let flag = Arc::<Flag>::default();
        let waker = Waker::from(Arc::clone(&flag));
        run.world.borrow_mut().call = Call::default();
        let mut cx = Context::from_waker(&waker);
        let polled = guarded(|| opening.as_mut().poll(&mut cx))?;
        run.poll_limits(true, matches!(polled, Poll::Ready(Err(_))));
        match polled {
            Poll::Ready(Ok(stream)) => return Some(stream),
            Poll::Ready(Err(error)) => {
                run.not_opened(&error);
                return None;
            }
            Poll::Pending => {}
        }
        if flag.is_set() {
            let world = run.world.borrow();
            let call = &world.call;
            if call.input_vain + call.output_vain == 0 {
                assert!(
                    call.writes == SHARE || call.reads + call.flushes >= SHARE,
                    "less than its share"
                );
                if call.writes + call.flushes == 0 {
                    assert_eq!(call.reads, SHARE);
                    run.marks.reached("turn of a handshake");
                }
            }
            continue;
        }
        loop {
            straumr_fuzz_engine::turn();
            // One of them can still have the waker of an earlier poll.
            if fire(&run.world, Side::Output) || fire(&run.world, Side::Input) {
                if flag.is_set() {
                    break;
                }
                continue;
            }
            assert!(!run.world.borrow().waiting(), "nobody wakes the handshake");
            if !run.world.borrow_mut().rest(run.script.finale) {
                // Only what was done to its input has it wait for ever.
                assert!(!run.world.borrow().untouched(), "it waits for nothing");
                return None;
            }
        }
    }
}

/// Wakes whoever the transport knows of. An input is fired only if there is some.
fn fire(world: &RefCell<World>, side: Side) -> bool {
    let mut world = world.borrow_mut();
    if side == Side::Input && !world.waiting() {
        return false;
    }
    let waker = world.waker(side);
    drop(world);
    waker.map(Waker::wake).is_some()
}

struct Tasks<'a> {
    stream: Stream,
    halves: [Half; 2],
    run: Run<'a>,
}

impl Tasks<'_> {
    /// Until both have done what they have to do. False if a reader waits for what will never
    /// come.
    fn go(&mut self) -> bool {
        for round in 0.. {
            straumr_fuzz_engine::turn();
            self.take_up(READER);
            self.take_up(WRITER);
            let shared = self.run.script.one_task;
            let mut runs = [READER, WRITER].map(|half| self.halves[half].runs());
            if shared && runs.contains(&true) {
                // The task polls all that it has.
                runs = [READER, WRITER].map(|half| self.halves[half].now.is_some());
                let flag = self.flag(READER);
                self.halves[WRITER].flag = Arc::clone(&flag);
                self.halves[READER].flag = flag;
            }
            for half in [READER, WRITER] {
                if let Some(doing) = self.halves[half].now.as_mut().filter(|_| runs[half]) {
                    doing.waits = false;
                }
            }
            for half in [round % 2, 1 - round % 2] {
                if runs[half] {
                    if !shared {
                        self.halves[half].flag = self.flag(half);
                    }
                    self.poll(half);
                }
            }
            if runs.contains(&true) {
                continue;
            }
            if self.halves.iter().all(Half::rests) {
                return true;
            }
            if !self.fire() && !self.rest() {
                self.halves[READER].now = None;
                if self.halves.iter().all(Half::rests) {
                    return false;
                }
            }
        }
        unreachable!("the rounds go on")
    }

    /// For the next poll of `half`, not yet woken.
    fn flag(&self, half: usize) -> Arc<Flag> {
        if self.run.script.new_wakers {
            return Arc::default();
        }
        let flag = Arc::clone(&self.halves[half].flag);
        flag.take();
        flag
    }

    fn take_up(&mut self, half: usize) {
        let half = &mut self.halves[half];
        if half.now.is_none()
            && let Some((op, patience)) = half.ops.pop_front()
        {
            let flushes = self.run.world.borrow().flushes;
            half.flag.wake_by_ref();
            half.now = Some(Doing {
                op,
                patience,
                flushes,
                waits: false,
            });
        }
    }

    /// One direction of the transport is ready, and whoever waits for it is woken by that
    /// alone.
    fn fire(&mut self) -> bool {
        let world = Rc::clone(&self.run.world);
        let owed = self.stream.output_owed();
        if fire(&world, Side::Output) {
            assert!(!self.halves[WRITER].sleeps(), "the writer sleeps on");
            let reader = &self.halves[READER];
            assert!(
                !(reader.sleeps() && reader.wants_room && owed),
                "the reader sleeps on, with output to send"
            );
            return true;
        }
        assert!(!self.halves[WRITER].sleeps(), "nobody wakes the writer");
        let closed = self.run.witness.closed();
        let fired = fire(&world, Side::Input);
        if self.halves[READER].sleeps() {
            assert!(!closed, "nobody wakes the reader at the end");
            assert!(!world.borrow().waiting(), "nobody wakes the reader");
        }
        fired
    }

    fn rest(&mut self) -> bool {
        let run = &self.run;
        let mut world = run.world.borrow_mut();
        if let Some(Doing {
            op: Op::Read(Mode::Plain, _),
            ..
        }) = self.halves[READER].now
        {
            assert!(
                !world.loss_counts() || run.closed_by_peer(),
                "it waits after a loss"
            );
        }
        world.rest(run.script.finale)
    }

    fn poll(&mut self, half: usize) {
        let mut doing = self.halves[half].now.take().expect("it is polled");
        let waker = Waker::from(Arc::clone(&self.halves[half].flag));
        let mut cx = Context::from_waker(&waker);
        let failed_before = self.run.witness.error.is_some();
        let (pending, changed) = self.once(&mut cx, &doing);
        if pending && half == WRITER && self.run.world.borrow().call.output_vain == 0 {
            assert!(
                self.halves[half].flag.is_set(),
                "writer yielded without a wake"
            );
            self.run.marks.reached("turn of a writer");
        }
        self.run.owes(self.stream.output_owed());
        if !self.run.world.borrow().panicked {
            let failed = !failed_before
                && self
                    .run
                    .witness
                    .error
                    .as_ref()
                    .is_some_and(|e| e.peer_alert().is_none());
            self.run.poll_limits(false, failed);
        }
        self.halves[half].wants_room = self.run.world.borrow().call.waits_for_room;
        if changed {
            // One task may be about to poll the other side, which is as good as a wake.
            let other = &self.halves[1 - half];
            let known = other.now.as_ref().is_some_and(|doing| doing.waits);
            assert!(!(known && other.sleeps()), "the other side is not told");
        }
        doing.patience = doing.patience.saturating_sub(1);
        doing.waits = pending;
        if pending && doing.patience > 0 {
            let writes = half == WRITER;
            let parked = self.run.world.borrow().parked(Side::Output);
            self.halves[half].now = Some(doing);
            assert!(
                !(writes && self.halves[half].sleeps()) || parked,
                "nobody will wake the writer"
            );
        } else if pending {
            self.run.marks.reached("given up");
        }
    }

    /// Whether it is pending, and whether something has changed for the other side.
    fn once(&mut self, cx: &mut Context<'_>, doing: &Doing) -> (bool, bool) {
        let Self { stream, run, .. } = self;
        let before = run.before(doing.op, stream.output_owed());
        match doing.op {
            Op::Read(mode, size) => read(run, stream, cx, mode, size),
            Op::Write(size) => {
                // Other contents than the last time, if that was given up, would be the same
                // place of the pattern: nothing of it was taken.
                let data: Vec<u8> = (run.accepted..run.accepted + size)
                    .map(|at| pattern(false, at))
                    .collect();
                run.begin(Call::default());
                let tokio = run.script.driver == Driver::Tokio;
                let wrote = guarded(|| {
                    if tokio {
                        tokio::io::AsyncWrite::poll_write(Pin::new(stream), cx, &data)
                    } else {
                        futures_io::AsyncWrite::poll_write(Pin::new(stream), cx, &data)
                    }
                });
                let changed = run.settle();
                (
                    finished(wrote, |came| run.wrote(&before, size, came)),
                    changed,
                )
            }
            Op::Flush | Op::Update => {
                run.begin(Call::default());
                let tokio = run.script.driver == Driver::Tokio;
                let flushed = guarded(|| {
                    if tokio {
                        tokio::io::AsyncWrite::poll_flush(Pin::new(stream), cx)
                    } else {
                        futures_io::AsyncWrite::poll_flush(Pin::new(stream), cx)
                    }
                });
                let changed = run.settle();
                let before = Before {
                    refuses: false,
                    ..before
                };
                let judge = |came: &Came<()>| run.flushed(&before, came, doing.flushes);
                (finished(flushed, judge), changed)
            }
            Op::Close => {
                run.begin(Call::default());
                run.leave(&before);
                let tokio = run.script.driver == Driver::Tokio;
                let closed = guarded(|| {
                    let end = if tokio {
                        stream.poll_tokio_shutdown(cx)
                    } else {
                        stream.poll_futures_shutdown(cx)
                    };
                    end.into_poll().map_ok(|delivery| {
                        assert_eq!(
                            delivery == straumr_host::stream::Delivery::Disconnected,
                            run.world.borrow().gone,
                        );
                    })
                });
                // It asks for the goodbye only while there is somebody to tell.
                let changed = run.settle();
                (finished(closed, |came| run.ended(&before, came)), changed)
            }
        }
    }
}

fn finished<T>(result: Option<Poll<io::Result<T>>>, judge: impl FnOnce(&Came<T>)) -> bool {
    let came = match result {
        // The transport has panicked.
        None => return false,
        Some(Poll::Pending) => Came::Later,
        Some(Poll::Ready(Ok(done))) => Came::Ready(done),
        Some(Poll::Ready(Err(error))) => Came::Failed(error),
    };
    judge(&came);
    matches!(came, Came::Later)
}

fn read(
    run: &mut Run<'_>,
    stream: &mut Stream,
    cx: &mut Context<'_>,
    mode: Mode,
    size: usize,
) -> (bool, bool) {
    let past = matches!(mode, Mode::PastLoss | Mode::UntilLoss);
    let mode = if past { Mode::PastLoss } else { Mode::Plain };
    run.begin(Call {
        searches: !past,
        ..Call::default()
    });
    let mut buf = vec![0; size];
    let tokio = run.script.driver == Driver::Tokio;
    let read = guarded(|| {
        let poll = |cx: &mut Context<'_>| {
            if tokio {
                let mut buf = ReadBuf::new(&mut buf);
                tokio::io::AsyncRead::poll_read(Pin::new(stream), cx, &mut buf)
                    .map_ok(|()| buf.filled().len())
            } else {
                futures_io::AsyncRead::poll_read(Pin::new(stream), cx, &mut buf)
            }
        };
        if past {
            ask_past_loss(cx, poll)
        } else {
            (ask(cx, poll), None)
        }
    });
    let changed = run.settle();
    let Some((asked, lost)) = read else {
        run.marks.reached("panic");
        return (false, changed);
    };
    if size == 0 {
        assert!(matches!(asked, Asked::Ready(Ok(0))));
        let world = run.world.borrow();
        assert_eq!(world.call.input_calls + world.call.output_calls, 0);
        return (false, changed);
    }
    if past {
        told(run, &asked, lost.map(|error| error.kind()));
    }
    let (came, put_off) = match asked {
        Asked::Ready(Ok(n)) => (Came::Ready(buf[..n].to_vec()), None),
        Asked::Ready(Err(error)) => (Came::Failed(error), None),
        Asked::Nothing => (Came::Later, Some(false)),
        Asked::PutOff => (Came::Later, Some(true)),
    };
    run.read_came(mode, &came, put_off, stream.output_owed());
    (matches!(came, Came::Later), changed)
}

/// The loss is said beside a read, unless that failed and knows better.
fn told(run: &Run<'_>, asked: &Asked<io::Result<usize>>, heard: Option<ErrorKind>) {
    let world = run.world.borrow();
    let Some(Verdict::Other(kind)) = run.output.as_ref().filter(|_| world.lost.is_some()) else {
        return assert_eq!(heard, None, "nothing was lost");
    };
    let failed = matches!(asked, Asked::Ready(Err(_)));
    if failed {
        assert_eq!(heard, None);
    } else if world.loss_counts() && !run.closed_by_peer() {
        assert_eq!(heard, Some(*kind), "the loss was not said");
    } else {
        assert!(heard.is_none_or(|heard| heard == *kind));
        assert!(heard.is_none() || world.loss != Some(Loss::OfGoodbye));
    }
}
