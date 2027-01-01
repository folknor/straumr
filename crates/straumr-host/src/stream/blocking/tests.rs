use super::*;
use std::{sync::Mutex, time::Instant};
use straumr_base::time::{Sleep, TimeBase, TimeSource};

/// The time is set by hand, and whoever sleeps hears of it.
struct HandClock(Arc<TimeSource<Mutex<Hand>>>);
type Hand = (Instant, Vec<Waker>);
impl HandClock {
    fn new() -> Arc<Self> {
        let state = Mutex::new((Instant::now(), Vec::new()));
        Arc::new(Self(Arc::new(TimeSource::new(state))))
    }
    fn handle(self: &Arc<Self>) -> straumr_base::Shared<dyn Clock> {
        Arc::<Self>::clone(self).into()
    }
    fn time(&self) -> Reading {
        now(self)
    }
    fn advance(&self, time: Duration) {
        let wakers = {
            let mut hand = self.0.lock().unwrap();
            hand.0 += time;
            std::mem::take(&mut hand.1)
        };
        wakers.into_iter().for_each(Waker::wake);
    }
}
impl Clock for HandClock {
    fn base(&self) -> TimeBase {
        self.0.base()
    }
    fn now(&self) -> Instant {
        self.0.lock().unwrap().0
    }
    fn sleep_until(&self, at: Instant) -> Sleep {
        let hand = Arc::clone(&self.0);
        Box::pin(poll_fn(move |cx| {
            let mut hand = hand.lock().unwrap();
            if hand.0 >= at {
                return Poll::Ready(());
            }
            hand.1.push(cx.waker().clone());
            Poll::Pending
        }))
    }
}

/// A stream that says this to whatever is asked of it, or nothing.
struct Says(Option<io::ErrorKind>);
impl Says {
    fn poll<T>(&self) -> Poll<io::Result<T>> {
        self.0
            .map_or(Poll::Pending, |kind| Poll::Ready(Err(kind.into())))
    }
}
impl SelfDriven for Says {}
impl AsyncRead for Says {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        self.poll()
    }
}
impl AsyncWrite for Says {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
        self.poll()
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll()
    }
    fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll()
    }
}
impl SelfDriven for futures_lite::io::Cursor<Vec<u8>> {}

/// A caller can catch the panic and try again. The stream has been closed by then.
#[test]
fn a_panic_of_the_flush_does_not_close_the_stream_twice() {
    #[derive(Default)]
    struct Left {
        closed: bool,
        flushes: usize,
    }
    impl SelfDriven for Left {}
    impl AsyncRead for Left {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            unreachable!()
        }
    }
    impl AsyncWrite for Left {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &[u8],
        ) -> Poll<io::Result<usize>> {
            unreachable!()
        }
        fn poll_flush(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.flushes += 1;
            match self.flushes {
                1 => panic!("on purpose"),
                2 => Poll::Ready(Err(io::ErrorKind::Interrupted.into())),
                _ => Poll::Ready(Err(io::ErrorKind::PermissionDenied.into())),
            }
        }
        fn poll_close(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            assert!(!std::mem::replace(&mut self.closed, true), "closed twice");
            Poll::Ready(Err(io::ErrorKind::NotConnected.into()))
        }
    }
    let mut stream = stream(Left::default());
    let end = std::panic::AssertUnwindSafe(|| stream.shutdown(Confirmation::Probe));
    assert!(std::panic::catch_unwind(end).is_err());
    let error = stream.shutdown(Confirmation::Probe).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
}

/// A flush that is put off for a whole turn gives control back, and the next call goes on with it.
#[test]
fn a_deferred_end_goes_on_with_its_flush() {
    struct Left {
        closes: usize,
        off: Off,
        flushes: usize,
    }
    impl SelfDriven for Left {}
    impl AsyncRead for Left {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            unreachable!()
        }
    }
    impl AsyncWrite for Left {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &[u8],
        ) -> Poll<io::Result<usize>> {
            unreachable!()
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.flushes += 1;
            if self.flushes > crate::stream::Budget::LIMIT {
                return Poll::Ready(Err(io::ErrorKind::PermissionDenied.into()));
            }
            match self.off {
                Off::Silent => {
                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
                Off::Said => crate::stream::come_again(cx),
                Off::Cut => Poll::Ready(Err(io::ErrorKind::Interrupted.into())),
            }
        }
        fn poll_close(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            self.closes += 1;
            Poll::Ready(Err(io::ErrorKind::NotConnected.into()))
        }
    }
    for off in [Off::Silent, Off::Said, Off::Cut] {
        let mut stream = stream(Left {
            closes: 0,
            off,
            flushes: 0,
        });
        stream.set_write_timeout(Timeout::Off);
        let deferred = stream.shutdown(Confirmation::Probe).unwrap_err();
        assert!(matches!(after_write(&deferred), AfterWrite::Deferred));
        let error = stream.shutdown(Confirmation::Probe).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(stream.get_ref().closes, 1);
    }
}

/// Its own time running out is a call to go on, and what the stream below
/// calls a timeout is not. TLS says it in a read too, of an answer that it
/// could not send.
#[test]
fn only_its_own_time_can_be_waited_out() {
    use io::{ErrorKind, Read, Write};

    let over = Some(ErrorKind::ConnectionAborted);
    for (says, read, write, close) in [
        (
            None,
            Some(ErrorKind::WouldBlock),
            Some(ErrorKind::WouldBlock),
            Some(ErrorKind::WouldBlock),
        ),
        (
            Some(ErrorKind::Interrupted),
            Some(ErrorKind::Other),
            Some(ErrorKind::Other),
            Some(ErrorKind::Other),
        ),
        (Some(ErrorKind::TimedOut), over, over, over),
        (Some(ErrorKind::WouldBlock), over, over, over),
        // A failed write that nobody has heard of, and no mere late close.
        (
            Some(ErrorKind::NotConnected),
            Some(ErrorKind::NotConnected),
            Some(ErrorKind::NotConnected),
            Some(ErrorKind::NotConnected),
        ),
    ] {
        let mut stream = stream(Says(says));
        stream.set_read_timeout(Timeout::After(Duration::from_millis(1)));
        stream.set_write_timeout(Timeout::After(Duration::from_millis(1)));
        let kind = |result: io::Result<()>| result.err().map(|e| e.kind());
        assert_eq!(kind(stream.read(&mut [0]).map(drop)), read);
        assert_eq!(kind(stream.write(b"x").map(drop)), write);
        assert_eq!(kind(stream.flush()), write);
        assert_eq!(
            kind(stream.shutdown(crate::stream::Confirmation::Wait)),
            close
        );
    }
}

fn system() -> BlockingClock {
    BlockingClock::require(crate::SystemClock::shared().clone())
}

fn stream<D: SelfDriven>(io: D) -> Blocking<D> {
    let mut stream = Blocking::new(io, system());
    stream.set_write_timeout(Timeout::After(Duration::ZERO));
    stream
}

/// How a stream puts its caller off.
#[derive(Clone, Copy)]
enum Off {
    /// It pends, and only wakes whoever polls it.
    Silent,
    Said,
    Cut,
}
/// It does so this often, and then has a byte.
struct Yields(usize, Off);
impl Yields {
    fn poll(&mut self, cx: &Context<'_>) -> Poll<io::Result<usize>> {
        if self.0 == 0 {
            return Poll::Ready(Ok(1));
        }
        self.0 -= 1;
        match self.1 {
            Off::Silent => {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
            Off::Said => crate::stream::come_again(cx),
            Off::Cut => Poll::Ready(Err(io::ErrorKind::Interrupted.into())),
        }
    }
}
impl SelfDriven for Yields {}
impl AsyncRead for Yields {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        _: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        self.poll(cx)
    }
}
impl AsyncWrite for Yields {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
        Poll::Pending
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}

/// A stream that gives up its turn has said nothing yet, and one that does
/// nothing else ends the call all the same.
#[test]
fn a_yield_is_no_silence_and_no_trap() {
    use io::{ErrorKind, Read, Write};
    for (yields, found) in [
        (crate::stream::Budget::LIMIT - 1, true),
        (usize::MAX, false),
    ] {
        let mut stream = stream(Yields(yields, Off::Silent));
        let no_room = stream.write(b"x").unwrap_err();
        let read = crate::stream::without_waiting(&no_room, || stream.read(&mut [0])).unwrap();
        if found {
            assert_eq!(read.unwrap(), 1);
        } else {
            assert!(matches!(
                crate::stream::after_read(&read.unwrap_err()),
                crate::stream::AfterRead::Deferred
            ));
        }
    }
    let mut stream = stream(Says(Some(ErrorKind::Interrupted)));
    assert!(matches!(
        crate::stream::after_write(&stream.write(b"x").unwrap_err()),
        crate::stream::AfterWrite::Deferred
    ));
    let no_room = stream.line.waits.no_room();
    let read = crate::stream::without_waiting(&no_room, || stream.read(&mut [0])).unwrap();
    assert!(matches!(
        crate::stream::after_read(&read.unwrap_err()),
        crate::stream::AfterRead::Deferred
    ));
}

/// Only this stream can put a call off. To one that is polled a deferral is an error like any other,
/// and its mark must not come out as leave to go on.
#[test]
fn a_deferral_from_below_is_the_end() {
    use crate::stream::{AfterRead, AfterWrite, after_read, after_write};
    use io::{Read, Write};
    struct Defers;
    impl SelfDriven for Defers {}
    impl AsyncRead for Defers {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Err(crate::stream::deferred()))
        }
    }
    impl AsyncWrite for Defers {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Err(crate::stream::deferred()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Err(crate::stream::deferred()))
        }
        fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Err(crate::stream::deferred()))
        }
    }
    let mut stream = stream(Defers);
    let no_room = stream.line.waits.no_room();
    for error in [
        stream.read(&mut [0]).unwrap_err(),
        crate::stream::without_waiting(&no_room, || stream.read(&mut [0]))
            .unwrap()
            .unwrap_err(),
    ] {
        assert!(matches!(after_read(&error), AfterRead::Final), "{error:?}");
    }
    for error in [
        stream.write(b"x").unwrap_err(),
        stream.flush().unwrap_err(),
        stream
            .shutdown(crate::stream::Confirmation::Wait)
            .unwrap_err(),
    ] {
        assert!(
            matches!(after_write(&error), AfterWrite::Final),
            "{error:?}"
        );
        assert!(crate::stream::ended_by(&error).is_none(), "no timeout");
    }
}

/// Also if the time is up already. One that says nothing else still has an end.
#[test]
fn a_read_that_was_put_off_is_no_silence_at_the_end() {
    use io::{ErrorKind, Read};
    for off in [Off::Silent, Off::Said, Off::Cut] {
        for (times, found) in [(3, Ok(1)), (usize::MAX, Err(ErrorKind::Other))] {
            let mut stream = stream(Yields(times, off));
            stream.set_read_timeout(Timeout::After(Duration::ZERO));
            assert_eq!(stream.read(&mut [0]).map_err(|e| e.kind()), found);
        }
    }
}

/// TLS says that its output is lost, and goes on to wait. The read comes back with that once, and
/// what is left of its timeout is there for the next one.
#[test]
fn a_loss_below_ends_one_read() {
    use crate::stream::{AfterRead, after_read, read_past_loss, read_until_loss};
    use io::{ErrorKind, Read};
    struct Lost(Arc<HandClock>);
    impl SelfDriven for Lost {}
    impl AsyncRead for Lost {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            // Each look takes a while.
            self.0.advance(Duration::from_secs(3));
            crate::stream::say_loss(|| ErrorKind::BrokenPipe.into());
            Poll::Pending
        }
    }
    impl AsyncWrite for Lost {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Err(ErrorKind::BrokenPipe.into()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Err(ErrorKind::BrokenPipe.into()))
        }
        fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    let hand = HandClock::new();
    let start = hand.time();
    let mut stream = stream(Lost(Arc::clone(&hand)));
    stream.line.clock = hand.handle();
    stream.set_read_timeout(Timeout::After(Duration::from_secs(5)));
    let mut read = crate::stream::Operation::default();
    let (told, loss) = read
        .within(None, || read_until_loss(|| stream.read(&mut [0])))
        .unwrap();
    let told = told.unwrap_err();
    assert!(matches!(after_read(&told), AfterRead::NewsOfLoss));
    assert_eq!(loss.unwrap().kind(), ErrorKind::BrokenPipe);
    assert_eq!((hand.time() - start).unwrap(), Duration::from_secs(3));
    assert!(read.resume(&told));
    let (told, _) = read
        .within(None, || read_past_loss(|| stream.read(&mut [0])))
        .unwrap();
    let told = told.unwrap_err();
    assert!(matches!(after_read(&told), AfterRead::NotReady));
    // The second look was over the end already, and the last one is made after it.
    assert_eq!((hand.time() - start).unwrap(), Duration::from_secs(9));
}

fn call<T>(
    poll: impl FnMut(&mut Context<'_>) -> Poll<io::Result<T>>,
    hand: &straumr_base::Shared<dyn Clock>,
) -> io::Result<T> {
    let second = Timeout::After(Duration::from_secs(1));
    let wakes = Arc::default();
    TransportWaits::default().read(second, hand, Polled::new(&wakes, hand, poll))
}

/// The process can have been stopped behind a look that found nothing.
#[test]
fn what_came_by_the_end_is_found_there() {
    let hand = HandClock::new();
    let mut looks = 0;
    let done = call(
        |_| {
            looks += 1;
            if looks == 1 {
                hand.advance(Duration::from_secs(1));
                return Poll::Pending;
            }
            Poll::Ready(Ok(looks))
        },
        &hand.handle(),
    );
    assert_eq!(done.unwrap(), 2);
}

/// The wake of a yield has been made up for by the poll behind it. A wait that took it for
/// news would never wait.
#[test]
fn a_yield_before_silence_ends_no_wait() {
    let hand = HandClock::new();
    let (quiet, is_quiet) = std::sync::mpsc::channel();
    let time = Arc::clone(&hand);
    let peer = std::thread::spawn(move || {
        is_quiet.recv().unwrap();
        // real-time: a wait that ends by itself has this long to show it.
        std::thread::sleep(Duration::from_millis(20));
        time.advance(Duration::from_secs(1));
    });
    let mut polls = 0;
    let done = call::<()>(
        |cx| {
            polls += 1;
            if polls % 2 == 1 {
                cx.waker().wake_by_ref();
            } else if polls == 2 {
                quiet.send(()).unwrap();
            }
            Poll::Pending
        },
        &hand.handle(),
    );
    assert_eq!(done.unwrap_err().kind(), io::ErrorKind::WouldBlock);
    // Two before the wait, and the last look behind it.
    assert_eq!(polls, 4);
    peer.join().unwrap();
}

/// It can come from another thread before this one has begun to wait.
#[test]
fn a_wake_between_a_look_and_the_wait_ends_that() {
    use std::sync::Mutex;
    let (clock, wakes) = (system().into_inner(), Arc::<Wakes>::default());
    let given = Mutex::new(None::<Waker>);
    let mut line = Polled::new(&wakes, &clock, |cx: &mut Context<'_>| {
        *given.lock().unwrap() = Some(cx.waker().clone());
        Poll::<io::Result<()>>::Pending
    });
    assert_eq!(line.attempt().unwrap(), Attempt::NotNow);
    given.lock().unwrap().take().unwrap().wake();
    // A wake that was lost would be waited for to the end.
    let end = Deadline::after(
        straumr_base::time::now(&*clock),
        straumr_test_wait::patience(),
    );
    assert_eq!(line.wait(end).unwrap(), Woke::MaybeReady);
    // And a read that looks meanwhile does not take it from the exchange.
    assert_eq!(line.attempt().unwrap(), Attempt::NotNow);
    assert_eq!(
        line.watch(Deadline::Never).wait(end).unwrap(),
        Woke::MaybeReady
    );
}

/// The time can run out during the attempt that is interrupted.
#[test]
fn an_interrupted_write_is_not_made_again_past_the_bar() {
    let hand = HandClock::new();
    let clock = hand.handle();
    let bound = crate::stream::Bound {
        cutoff: straumr_base::time::Cutoff::after(clock.clone(), Duration::from_secs(1)),
        write: crate::stream::WritePolicy::HardStop,
        transport: crate::stream::TransportTimeout::Keep,
    };
    let (wakes, mut calls) = (Arc::default(), 0);
    let steps = Polled::new(&wakes, &clock, |_: &mut Context<'_>| {
        calls += 1;
        hand.advance(Duration::from_secs(1));
        Poll::Ready(Err::<(), _>(io::ErrorKind::Interrupted.into()))
    });
    let mut operation = crate::stream::Operation::default();
    let written = operation.within(Some(bound), || {
        TransportWaits::default().write(Timeout::Off, &clock, steps)
    });
    let error = written.unwrap().unwrap_err();
    assert!(operation.resume(&error));
    assert_eq!(calls, 1);
}

/// A call in between may send what pended. With that the wake is gone that a wait
/// for room would need, so the wait has to end by itself.
#[test]
fn output_that_went_on_ends_the_next_wait() {
    use crate::stream::{Exchanged, Step, exchange};
    use io::{Read, Write};
    struct Quiet;
    impl SelfDriven for Quiet {}
    impl AsyncRead for Quiet {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Pending
        }
    }
    impl AsyncWrite for Quiet {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            if bytes.is_empty() {
                return Poll::Pending;
            }
            Poll::Ready(Ok(bytes.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    let mut stream = stream(Quiet);
    let no_room = stream.write(b"").unwrap_err();
    let mut steps = 0;
    // No read timeout is set: without the wake this would be for ever.
    let ended = exchange(&no_room, |_| {
        steps += 1;
        if steps == 2 {
            return Step::Done(());
        }
        assert!(stream.write(b"").is_err());
        stream.write_all(b"x").unwrap();
        assert!(stream.read(&mut [0]).is_err());
        Step::Blocked
    });
    assert!(matches!(ended, Exchanged::Done(())));
}

/// Past the close deadline nothing more is written, and the peer's Close is still found.
#[test]
fn a_bound_that_bars_writes_bars_no_read() {
    use io::{ErrorKind, Read, Write};
    let clock = system().into_inner();
    let passed = crate::stream::Bound {
        cutoff: straumr_base::time::Cutoff::after(clock, Duration::ZERO),
        write: crate::stream::WritePolicy::HardStop,
        transport: crate::stream::TransportTimeout::Keep,
    };
    // budget: fixed: one byte of a test
    let mut stream = stream(futures_lite::io::Cursor::new(vec![42]));
    stream.set_write_timeout(Timeout::Off);
    let mut operation = crate::stream::Operation::default();
    let mut byte = [0];
    let read = operation
        .within(Some(passed.clone()), || stream.read(&mut byte))
        .unwrap();
    assert_eq!((read.unwrap(), byte), (1, [42]));
    let error = operation
        .within(Some(passed), || stream.write(b"x"))
        .unwrap()
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::WouldBlock);
    assert!(operation.resume(&error));
}

#[test]
fn ready_io_wins_even_with_zero_time_left() {
    use std::io::{Read, Write};

    // budget: fixed: one byte of a test
    let mut stream = stream(futures_lite::io::Cursor::new(vec![42]));
    stream.set_read_timeout(Timeout::After(Duration::ZERO));
    let mut byte = [0];
    stream.read_exact(&mut byte).unwrap();
    assert_eq!(byte, [42]);
    stream.write_all(&byte).unwrap();
    stream.flush().unwrap();
    stream.shutdown(crate::stream::Confirmation::Wait).unwrap();
}

/// A record of TLS can come in any number of pieces, each of which wakes the reader for nothing.
#[test]
fn a_wait_outlasts_any_number_of_wakes_by_the_peer() {
    use io::Read;
    use std::sync::mpsc;
    struct Trickle {
        left: usize,
        wakers: mpsc::Sender<Waker>,
    }
    impl SelfDriven for Trickle {}
    impl AsyncRead for Trickle {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            _: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            if self.left == 0 {
                return Poll::Ready(Ok(1));
            }
            self.left -= 1;
            self.wakers.send(cx.waker().clone()).unwrap();
            Poll::Pending
        }
    }
    impl AsyncWrite for Trickle {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &[u8],
        ) -> Poll<io::Result<usize>> {
            unreachable!()
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            unreachable!()
        }
        fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            unreachable!()
        }
    }
    let (wakers, sent) = mpsc::channel::<Waker>();
    let peer = std::thread::spawn(move || {
        for waker in sent {
            // A turn has room for the polls that have not returned by then.
            // real-time: nothing tells when the poll that has given the waker away returns.
            std::thread::sleep(Duration::from_micros(200));
            waker.wake();
        }
    });
    let mut line = stream(Trickle {
        left: crate::stream::Budget::LIMIT * 3,
        wakers,
    });
    assert_eq!(line.read(&mut [0]).unwrap(), 1);
    drop(line);
    peer.join().unwrap();
}

#[test]
fn a_wait_without_a_deadline_yields_after_one_turn() {
    use io::Read;
    for off in [Off::Silent, Off::Said, Off::Cut] {
        let mut line = stream(Yields(crate::stream::Budget::LIMIT, off));
        let error = line.read(&mut [0]).unwrap_err();
        assert!(matches!(
            crate::stream::after_write(&error),
            crate::stream::AfterWrite::Deferred
        ));
        assert_eq!(line.read(&mut [0]).unwrap(), 1);
    }
}
