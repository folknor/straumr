use super::*;
use crate::stream::asynchronous::{Both, Wire};
use core::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};
use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    task::Wake,
};
use straumr_base::panics::discard;
use straumr_test_support::hostile;

/// One waker per direction, as sockets and pipes have.
enum Lone {}
impl Lone {
    fn poll<T>(
        io: &mut Pipe,
        cx: &Context<'_>,
        way: usize,
        op: impl FnOnce(&mut Pipe) -> io::Result<T>,
    ) -> Poll<io::Result<T>> {
        io.give_way();
        match op(io) {
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                io.wakers[way] = Some(cx.waker().clone());
                Poll::Pending
            }
            result => Poll::Ready(result),
        }
    }
}
impl Wire<Pipe> for Lone {
    fn read(io: &mut Pipe, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        if let Some((left, Cue::PutOff)) = io.script[READ].front_mut() {
            *left -= 1;
            if *left == 0 {
                io.script[READ].pop_front();
            }
            return straumr_host::stream::come_again(cx);
        }
        Self::poll(io, cx, 0, |io| Read::read(io, buf))
    }
    fn write(io: &mut Pipe, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Self::poll(io, cx, 1, |io| Write::write(io, buf))
    }
    fn flush(io: &mut Pipe, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Self::poll(io, cx, 1, Write::flush)
    }
    fn close(io: &mut Pipe, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Self::poll(io, cx, WRITE, |io| {
            io.cue(CLOSE)?;
            io.closes += 1;
            io.flushes.extend(core::mem::take(&mut io.lost));
            let kind = core::mem::replace(&mut io.closing, ErrorKind::NotConnected);
            Err(kind.into())
        })
    }
}

impl Wire<Lent> for Lone {
    fn read(io: &mut Lent, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
        <Self as Wire<Pipe>>::read(&mut io.0.borrow_mut(), cx, buf)
    }
    fn write(io: &mut Lent, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        <Self as Wire<Pipe>>::write(&mut io.0.borrow_mut(), cx, buf)
    }
    fn flush(io: &mut Lent, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        <Self as Wire<Pipe>>::flush(&mut io.0.borrow_mut(), cx)
    }
    fn close(io: &mut Lent, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        <Self as Wire<Pipe>>::close(&mut io.0.borrow_mut(), cx)
    }
}

/// The transport wakes both sides at once, and will not do so again. It has no part in the panic
/// of a task that is long gone.
#[test]
fn a_waker_that_panics_does_not_keep_the_other_side_asleep() {
    let (broken, seen) = hostile::waker();
    let (tasks, mut s) = (Tasks::new(), open(TLS13));
    room(&mut s, 0);
    assert!(tasks.write(&mut s, b"x").is_ready());
    // The transport remembers the writer last, who is called second.
    let mut cx = Context::from_waker(&broken);
    assert!(s.poll_plain::<Lone>(&mut cx, <[u8]>::len).is_pending());
    assert!(tasks.flush(&mut s).is_pending());
    tasks.woken();
    room(&mut s, 1);
    assert_eq!(seen.counts(), (1, 0));
    assert_eq!(tasks.woken(), (false, true));
    discard(broken);
}

/// The transport can be the last that has both, and drops them as it wakes them.
#[test]
fn both_wakers_can_panic_in_every_way() {
    for wakes in [false, true] {
        let ((first, one), (second, other)) = (hostile::waker(), hostile::waker());
        let both = Both::of(&first, &second);
        drop((first, second));
        assert_eq!((one.counts(), other.counts()), ((0, 0), (0, 0)));
        if wakes {
            both.wake();
        } else {
            drop(both);
        }
        let seen = (usize::from(wakes), 1);
        assert_eq!((one.counts(), other.counts()), (seen, seen));
    }
}

/// Only the stream still has them. One side wakes the other and lets go of its waker, or the
/// stream is dropped while both wait, or the transport panics.
#[test]
fn the_wakers_that_a_stream_keeps_can_panic_in_every_way() {
    #[derive(Clone, Copy, PartialEq)]
    enum Then {
        Dropped,
        Flushed,
        Broken,
    }
    for then in [Then::Dropped, Then::Flushed, Then::Broken] {
        let ((reader, read), (writer, written)) = (hostile::waker(), hostile::waker());
        let (tasks, mut s) = (Tasks::new(), open(TLS13));
        room(&mut s, 0);
        assert!(tasks.write(&mut s, b"x").is_ready());
        let mut cx = Context::from_waker(&reader);
        assert!(s.poll_plain::<Lone>(&mut cx, <[u8]>::len).is_pending());
        let mut cx = Context::from_waker(&writer);
        assert!(s.poll_flush_all::<Lone>(&mut cx).is_pending());
        s.get_mut().wakers = [None, None];
        drop((reader, writer));
        assert_eq!((read.counts(), written.counts()), ((0, 0), (0, 0)));
        match then {
            Then::Dropped => {
                drop(s);
                assert_eq!((read.counts(), written.counts()), ((0, 1), (0, 1)));
            }
            Then::Flushed => {
                s.get_mut().room = usize::MAX;
                assert!(tasks.flush(&mut s).is_ready());
                assert_eq!((read.counts(), written.counts()), ((1, 1), (0, 1)));
            }
            Then::Broken => {
                s.get_mut().broken = true;
                panics(|| tasks.flush(&mut s));
                assert_eq!((read.counts(), written.counts()), ((1, 1), (0, 1)));
            }
        }
    }
}

std::thread_local! {
    /// How many clones of the [`fragile`] waker succeed, and how many handles of it were dropped.
    static CLONES: Cell<usize> = const { Cell::new(0) };
    static DROPS: Cell<usize> = const { Cell::new(0) };
}

/// A waker that panics when it is dropped, and when it is cloned once too often. One made of an
/// `Arc` cannot do the latter.
#[expect(unsafe_code, reason = "nothing else makes a waker whose clone panics")]
fn fragile() -> Waker {
    static TABLE: RawWakerVTable = RawWakerVTable::new(
        |_| {
            let left = CLONES.get().checked_sub(1).expect("the clone");
            CLONES.set(left);
            RawWaker::new(core::ptr::null(), &TABLE)
        },
        |_| {},
        |_| {},
        |_| {
            DROPS.set(DROPS.get() + 1);
            panic!("dropped");
        },
    );
    // SAFETY: the functions of the table use neither the pointer nor any memory, only cells of
    // the thread that runs them.
    unsafe { Waker::from_raw(RawWaker::new(core::ptr::null(), &TABLE)) }
}

/// The first is dropped as the clone of the second panics.
#[test]
fn a_clone_that_panics_takes_no_other_waker_along() {
    let waker = fragile();
    CLONES.set(1);
    let both = catch_unwind(AssertUnwindSafe(|| Both::of(&waker, &waker)));
    discard(both.map(drop).expect_err("the clone panics"));
    assert_eq!(DROPS.get(), 1);
    discard(waker);
}

/// The reader makes the writer's output go out, and cannot be told of anything itself.
#[test]
fn a_registration_that_panics_does_not_keep_the_other_side_asleep() {
    let (tasks, mut s) = (Tasks::new(), open(TLS13));
    room(&mut s, 0);
    assert!(tasks.write(&mut s, b"x").is_ready());
    assert!(tasks.flush(&mut s).is_pending());
    tasks.woken();
    s.get_mut().room = usize::MAX;
    let waker = fragile();
    // One for the transport to wake both sides, and one that it keeps for the input.
    CLONES.set(2);
    let mut cx = Context::from_waker(&waker);
    let read = AssertUnwindSafe(|| s.poll_plain::<Lone>(&mut cx, <[u8]>::len));
    discard(catch_unwind(read).expect_err("the clone panics"));
    assert_eq!(CLONES.get(), 0);
    assert_eq!(tasks.woken(), (false, true));
    // The transport's is a plain one.
    discard(s.get_mut().wakers[0].take());
    discard(waker);
    assert!(tasks.read(&mut s).is_pending(), "the stream goes on");
}

#[derive(Default)]
struct Task(AtomicUsize);
impl Wake for Task {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}
struct Tasks {
    reader: Arc<Task>,
    writer: Arc<Task>,
}
impl Tasks {
    fn new() -> Self {
        Self {
            reader: Arc::default(),
            writer: Arc::default(),
        }
    }
    /// Whether each was woken since the last time.
    fn woken(&self) -> (bool, bool) {
        let woken = |task: &Task| task.0.swap(0, Ordering::Relaxed) > 0;
        (woken(&self.reader), woken(&self.writer))
    }
    fn read(&self, s: &mut TlsStream<Pipe>) -> Poll<io::Result<()>> {
        let waker = Waker::from(Arc::clone(&self.reader));
        s.poll_plain::<Lone>(&mut Context::from_waker(&waker), <[u8]>::len)
    }
    fn write(&self, s: &mut TlsStream<Pipe>, data: &[u8]) -> Poll<io::Result<usize>> {
        let waker = Waker::from(Arc::clone(&self.writer));
        s.poll_send::<Lone>(&mut Context::from_waker(&waker), data)
    }
    fn flush(&self, s: &mut TlsStream<Pipe>) -> Poll<io::Result<()>> {
        let waker = Waker::from(Arc::clone(&self.writer));
        s.poll_flush_all::<Lone>(&mut Context::from_waker(&waker))
    }
    fn close(&self, s: &mut TlsStream<Pipe>) -> Poll<io::Result<()>> {
        let waker = Waker::from(Arc::clone(&self.writer));
        s.attempt_end::<Lone>(&mut Context::from_waker(&waker))
            .into_poll()
            .map_ok(drop)
    }
}
fn room(s: &mut TlsStream<Pipe>, room: usize) {
    s.get_mut().room = room;
    if let Some(waker) = s.get_mut().wakers[1].take() {
        waker.wake();
    }
}
fn failed<T: fmt::Debug>(poll: Poll<io::Result<T>>) -> ErrorKind {
    match poll {
        Poll::Ready(result) => kind(result),
        Poll::Pending => panic!("it goes on"),
    }
}

#[test]
fn both_hear_of_room_and_of_each_others_progress() {
    let (tasks, mut s) = (Tasks::new(), open(TLS13));
    room(&mut s, 3);
    assert!(tasks.write(&mut s, b"x").is_ready());
    assert!(tasks.flush(&mut s).is_pending());
    // The transport remembers the reader now.
    assert!(tasks.read(&mut s).is_pending());
    room(&mut s, usize::MAX);
    assert_eq!(tasks.woken(), (true, true));
    // Here the writer is first.
    assert!(tasks.flush(&mut s).is_ready());
    room(&mut s, 0);
    assert!(tasks.write(&mut s, b"y").is_ready());
    assert!(tasks.write(&mut s, b"z").is_pending());
    s.get_mut().room = usize::MAX;
    tasks.woken();
    assert!(tasks.read(&mut s).is_pending());
    assert!(tasks.woken().1);
    assert!(tasks.write(&mut s, b"z").is_ready());
}

/// Every flush of this transport takes two polls. The reader is always
/// first, and finishes the flush of what was written.
#[test]
fn a_reader_does_not_keep_a_flush_from_its_end() {
    let (tasks, mut s) = (Tasks::new(), open(TLS13));
    s.get_mut().slow = Some(false);
    assert!(tasks.write(&mut s, b"x").is_ready());
    let mut polls = 0;
    loop {
        // There is always something to read as well.
        s.get_mut().say(b"!");
        assert!(tasks.read(&mut s).is_ready());
        polls += 1;
        if tasks.flush(&mut s).is_ready() {
            break;
        }
        assert!(polls < 5, "it begins again and again");
    }
    assert_eq!(polls, 2);
}

/// The reader's answer completes the flush that the writer waits for, and
/// the transport has nobody to wake after that.
#[test]
fn a_reader_that_flushes_wakes_a_writer_that_does() {
    let (tasks, mut s) = (Tasks::new(), open(TLS13));
    s.get_mut().slow = Some(false);
    assert!(tasks.flush(&mut s).is_pending());
    let peer = &mut s.get_mut().peer;
    peer.request_key_update().unwrap();
    peer.send(b"!").unwrap();
    s.get_mut().collect();
    tasks.woken();
    assert!(tasks.read(&mut s).is_ready());
    assert!(!s.output_owed());
    assert!(tasks.woken().1);
}

/// TLS under TLS fails to answer a key update, which only a flush tells.
#[test]
fn a_flush_that_was_given_up_covers_no_later_one() {
    let (tasks, mut s) = (Tasks::new(), open(TLS13));
    s.get_mut().flushes = VecDeque::from([ErrorKind::WouldBlock]);
    assert!(tasks.flush(&mut s).is_pending());
    assert!(tasks.read(&mut s).is_pending());
    s.get_mut().flushes = VecDeque::from([ErrorKind::BrokenPipe]);
    assert_eq!(failed(tasks.flush(&mut s)), ErrorKind::BrokenPipe);
    assert_eq!(failed(tasks.flush(&mut s)), ErrorKind::BrokenPipe);
}

/// However much is written since, on the side that TLS 1.3 leaves open.
#[test]
fn a_reader_that_heard_the_end_sends_nothing_more() {
    let (tasks, mut s) = (Tasks::new(), open(TLS13));
    s.get_mut().peer.close().unwrap();
    s.get_mut().collect();
    assert!(tasks.read(&mut s).is_ready());
    room(&mut s, 0);
    assert!(tasks.write(&mut s, b"x").is_ready());
    assert!(tasks.read(&mut s).is_ready());
    s.get_mut().room = usize::MAX;
    assert!(tasks.read(&mut s).is_ready());
    assert!(s.output_owed());
    assert!(tasks.flush(&mut s).is_ready());
}

#[test]
fn a_transport_is_not_closed_after_a_failure() {
    let (tasks, mut s) = (Tasks::new(), open(TLS13));
    s.get_mut().closing = ErrorKind::TimedOut;
    for _ in 0..2 {
        assert_eq!(failed(tasks.close(&mut s)), ErrorKind::ConnectionAborted);
    }
    assert_eq!(s.get_ref().closes, 1);

    // A transport that was closed already may still have lost output of its
    // own, and then its flush fails.
    let (tasks, mut s) = (Tasks::new(), open(TLS13));
    s.get_mut().lost = vec![ErrorKind::WouldBlock, ErrorKind::NotConnected];
    assert!(tasks.close(&mut s).is_pending());
    s.get_mut().closing = ErrorKind::BrokenPipe;
    for _ in 0..2 {
        assert_eq!(failed(tasks.close(&mut s)), ErrorKind::NotConnected);
    }
    assert_eq!(s.get_ref().closes, 1);

    // Closing could send what it holds of a record that was given up.
    let (tasks, mut s) = (Tasks::new(), open(TLS13));
    s.get_mut().flushes = VecDeque::from([ErrorKind::TimedOut]);
    assert!(tasks.write(&mut s, b"x").is_ready());
    assert_eq!(failed(tasks.close(&mut s)), ErrorKind::ConnectionAborted);
    assert_eq!(s.get_ref().closes, 0);
}

#[test]
fn a_failure_wakes_whoever_would_hear_of_it() {
    // A write that fails, while the reader waits for input alone.
    let (tasks, mut s) = (Tasks::new(), open(TLS13));
    assert!(tasks.read(&mut s).is_pending());
    s.get_mut().full = ErrorKind::TimedOut;
    room(&mut s, 0);
    tasks.woken();
    assert!(tasks.write(&mut s, b"x").is_ready());
    assert!(tasks.woken().0);
    assert!(tasks.read(&mut s).is_pending());
    assert!(tasks.woken().0);
    assert_eq!(failed(tasks.read(&mut s)), ErrorKind::ConnectionAborted);

    // A record that no key can open, while the writer waits for room.
    let (tasks, mut s) = (Tasks::new(), open(TLS13));
    room(&mut s, 0);
    assert!(tasks.write(&mut s, b"x").is_ready());
    assert!(tasks.flush(&mut s).is_pending());
    s.get_mut().inbox = [&[23, 3, 3, 0, 32][..], &[0; 32]].concat();
    assert_eq!(failed(tasks.read(&mut s)), ErrorKind::InvalidData);
    assert!(tasks.woken().1);
    assert_eq!(failed(tasks.flush(&mut s)), ErrorKind::InvalidData);
}

/// Whoever sleeps on the other side is told, and the transport is left alone: it
/// would panic again.
#[test]
fn a_transport_that_panics_ends_both_sides() {
    let (tasks, mut s) = (Tasks::new(), open(TLS13));
    assert!(tasks.read(&mut s).is_pending());
    s.get_mut().broken = true;
    panics(|| tasks.flush(&mut s));
    assert_eq!(tasks.woken(), (true, false));
    for _ in 0..2 {
        assert_eq!(failed(tasks.read(&mut s)), ErrorKind::Other);
        assert_eq!(failed(tasks.write(&mut s, b"x")), ErrorKind::Other);
        assert_eq!(failed(tasks.close(&mut s)), ErrorKind::Other);
    }
    assert_eq!(s.get_ref().closes, 0);
    assert!(!remembers(&s));

    // The reader panics as it sends for the writer, or as it reads, while the
    // writer waits for a flush of the transport's own.
    for owed in [true, false] {
        let (tasks, mut s) = (Tasks::new(), open(TLS13));
        if owed {
            room(&mut s, 0);
            assert!(tasks.write(&mut s, b"x").is_ready());
        } else {
            s.get_mut().flushes = VecDeque::from([ErrorKind::WouldBlock]);
        }
        assert!(tasks.flush(&mut s).is_pending());
        assert_eq!(s.output_owed(), owed);
        s.get_mut().broken = true;
        panics(|| tasks.read(&mut s));
        assert_eq!(tasks.woken(), (false, true));
        assert_eq!(failed(tasks.flush(&mut s)), ErrorKind::Other);
        assert_eq!(failed(tasks.read(&mut s)), ErrorKind::Other);
        assert!(!s.output_owed());
    }
}

/// The peer's last data and its close_notify are both in, and neither is lost to
/// what happens to the writer.
#[test]
fn a_transport_that_panics_does_not_hide_an_end_that_was_there() {
    for version in [TLS12, TLS13] {
        let (tasks, mut s) = (Tasks::new(), open(version));
        s.get_mut().say(b"data");
        s.get_mut().peer.close().unwrap();
        s.get_mut().collect();
        let mut cx = Context::from_waker(Waker::noop());
        assert!(s.poll_plain::<Lone>(&mut cx, |_| 1).is_ready());
        assert!(s.connection().received_close_notify());
        s.get_mut().broken = true;
        assert!(remembers(&s));
        panics(|| tasks.close(&mut s));
        assert!(!remembers(&s));
        let mut rest = Vec::new();
        for _ in 0..3 {
            let read = s.poll_plain::<Lone>(&mut cx, |data| {
                rest.extend_from_slice(data);
                data.len()
            });
            assert!(matches!(read, Poll::Ready(Ok(()))));
        }
        assert_eq!(rest, b"ata");
    }
}

/// The transport is as good as before, so the goodbye still goes out.
#[test]
fn a_panic_as_the_secrets_go_is_not_one_of_the_transport() {
    let dropped = Arc::default();
    let log = Arc::new(Brittle(Arc::clone(&dropped)));
    let (tasks, mut s) = (Tasks::new(), open_logged(TLS13, log));
    s.get_mut().silence = ErrorKind::ConnectionReset;
    assert_eq!(failed(tasks.read(&mut s)), ErrorKind::ConnectionReset);
    room(&mut s, 0);
    assert!(tasks.close(&mut s).is_pending());
    assert_eq!(dropped.load(Ordering::Relaxed), 1);
    room(&mut s, usize::MAX);
    assert!(matches!(tasks.close(&mut s), Poll::Ready(Ok(()))));
    assert!(s.get_ref().peer.received_close_notify());

    // One of the transport itself goes on, and the other side hears of it.
    let log = Arc::new(Brittle(Arc::clone(&dropped)));
    let (tasks, mut s) = (Tasks::new(), open_logged(TLS13, log));
    assert!(tasks.read(&mut s).is_pending());
    s.get_mut().broken = true;
    panics(|| tasks.flush(&mut s));
    assert_eq!(dropped.load(Ordering::Relaxed), 2);
    assert_eq!(tasks.woken(), (true, false));
}

/// A read that fails and a write that does, in either order.
#[test]
fn an_asynchronous_stream_that_is_over_has_no_secrets_left() {
    let (tasks, mut s) = (Tasks::new(), open(TLS13));
    s.get_mut().silence = ErrorKind::TimedOut;
    assert_eq!(failed(tasks.read(&mut s)), ErrorKind::ConnectionAborted);
    assert!(matches!(tasks.write(&mut s, b"on"), Poll::Ready(Ok(2))));
    assert!(remembers(&s));
    hang_up(&mut s);
    assert!(matches!(tasks.write(&mut s, b"x"), Poll::Ready(Ok(1))));
    assert!(!remembers(&s));

    let (tasks, mut s) = (Tasks::new(), open(TLS13));
    hang_up(&mut s);
    assert!(matches!(tasks.write(&mut s, b"x"), Poll::Ready(Ok(1))));
    assert!(tasks.read(&mut s).is_pending());
    assert!(remembers(&s), "an answer may still come");
    assert_eq!(failed(tasks.read(&mut s)), ErrorKind::BrokenPipe);
    assert!(!remembers(&s));
}

/// Nothing leaves and nothing fails, but no write is possible any more.
#[test]
fn a_goodbye_of_the_peer_wakes_a_writer() {
    let (tasks, mut s) = (Tasks::new(), open(TLS12));
    s.wait_for_answer();
    room(&mut s, 0);
    assert!(tasks.write(&mut s, b"x").is_ready());
    assert!(tasks.write(&mut s, b"y").is_pending());
    s.get_mut().peer.close().unwrap();
    s.get_mut().collect();
    assert!(tasks.read(&mut s).is_pending(), "the answer is owed");
    assert!(tasks.woken().1);
    assert_eq!(failed(tasks.write(&mut s, b"y")), ErrorKind::BrokenPipe);
    room(&mut s, usize::MAX);
    assert!(matches!(tasks.read(&mut s), Poll::Ready(Ok(()))));
    assert!(!s.output_owed());
}

/// Whoever asks for that hears of the end although the peer takes nothing, and the
/// answer goes with the shutdown.
#[test]
fn an_end_can_be_told_before_the_answer_to_it() {
    for written in [false, true] {
        let (tasks, mut s) = (Tasks::new(), open(TLS12));

        room(&mut s, 0);
        if written {
            assert!(tasks.write(&mut s, b"x").is_ready());
            assert!(tasks.flush(&mut s).is_pending());
        }
        s.get_mut().say(b"!");
        s.get_mut().peer.close().unwrap();
        s.get_mut().collect();
        assert!(tasks.read(&mut s).is_ready());
        assert_eq!(tasks.woken().1, written, "no more can be written");
        for _ in 0..2 {
            assert!(matches!(tasks.read(&mut s), Poll::Ready(Ok(()))));
        }
        assert!(s.output_owed());
        if written {
            assert!(tasks.flush(&mut s).is_pending());
        }
        tasks.woken();
        room(&mut s, usize::MAX);
        assert_eq!(tasks.woken().1, written, "the writer sleeps on");
        assert!(tasks.close(&mut s).is_ready());
        assert!(!s.output_owed());
        assert!(s.get_ref().peer.received_close_notify());
    }
    // If there is room it is out with the end.
    let (tasks, mut s) = (Tasks::new(), open(TLS12));

    s.get_mut().peer.close().unwrap();
    s.get_mut().collect();
    assert!(tasks.read(&mut s).is_ready());
    assert!(s.get_ref().peer.received_close_notify());
}

#[test]
fn a_close_that_was_given_up_goes_out_with_a_read() {
    let (tasks, mut s) = (Tasks::new(), open(TLS13));
    room(&mut s, 0);
    assert!(tasks.close(&mut s).is_pending());
    assert!(tasks.read(&mut s).is_pending());
    assert_eq!(failed(tasks.write(&mut s, b"x")), ErrorKind::BrokenPipe);
    room(&mut s, usize::MAX);
    assert!(tasks.read(&mut s).is_pending());
    assert!(s.get_ref().peer.received_close_notify());
    // The transport has nothing left to close.
    assert!(matches!(tasks.close(&mut s), Poll::Ready(Ok(()))));
}

#[test]
fn an_interrupted_flush_is_made_again() {
    let (tasks, mut s) = (Tasks::new(), open(TLS13));
    let interrupted = ErrorKind::Interrupted;
    s.get_mut().flushes = VecDeque::from([interrupted, interrupted]);
    assert!(matches!(tasks.flush(&mut s), Poll::Ready(Ok(()))));
}

#[test]
fn successful_short_writes_yield_without_repeating_the_record() {
    use crate::tls::limits::scheduling::WRITES;
    let (tasks, mut s) = (Tasks::new(), open(TLS13));
    s.get_mut().write_piece = 1;
    let data = vec![9; WRITES * 3];
    assert!(matches!(tasks.write(&mut s, &data), Poll::Ready(Ok(n)) if n == data.len()));
    assert_eq!(s.get_ref().unflushed.len(), WRITES);
    tasks.woken();
    assert!(tasks.flush(&mut s).is_pending());
    assert!(tasks.woken().1);
    assert_eq!(s.get_ref().unflushed.len(), WRITES * 2);
    s.get_mut().write_piece = usize::MAX;
    assert!(matches!(tasks.flush(&mut s), Poll::Ready(Ok(()))));
    assert_eq!(s.get_mut().peer.recv(), data);
}

/// What each call was interrupted since the last look.
fn cuts(s: &mut TlsStream<Pipe>) -> [usize; 3] {
    core::mem::take(&mut s.get_mut().interrupted)
}
const ONCE: usize = crate::tls::limits::scheduling::RETRIES + 1;

/// One poll ends, and asks for the next one.
#[test]
fn interruptions_without_end_give_others_a_turn() {
    let (tasks, mut s) = (Tasks::new(), open(TLS13));
    s.get_mut().script = [(); 3].map(|()| [(usize::MAX, Cue::Interrupted)].into());
    for _ in 0..3 {
        assert!(tasks.read(&mut s).is_pending());
        assert!(tasks.woken().0);
        assert_eq!(cuts(&mut s), [ONCE, 0, 0]);
        assert!(tasks.flush(&mut s).is_pending());
        assert!(tasks.woken().1);
        assert_eq!(cuts(&mut s), [0, ONCE, 0]);
    }
    // The engine has it, so it is taken, and nobody may offer it again.
    assert!(matches!(tasks.write(&mut s, b"x"), Poll::Ready(Ok(1))));
    assert_eq!(cuts(&mut s), [0, ONCE, 0]);
    assert!(tasks.write(&mut s, b"y").is_pending());
    tasks.woken();
    // A reader has it to send as well, and looks for input all the same. Both hear.
    assert!(tasks.read(&mut s).is_pending());
    assert_eq!(tasks.woken(), (true, true));
    assert_eq!(cuts(&mut s)[0], ONCE);
    s.get_mut().cues(WRITE, []);
    assert!(tasks.close(&mut s).is_pending());
    assert!(tasks.woken().1);
    assert_eq!(cuts(&mut s), [0, 0, ONCE]);
    s.get_mut().script = Default::default();
    assert!(tasks.close(&mut s).is_ready());
    assert!(s.get_ref().peer.received_close_notify());
}

/// Whoever asks hears that a read was put off, for whatever reason that was, and of nothing
/// else that is pending meanwhile.
#[test]
fn a_read_says_whether_it_found_nothing_or_was_put_off() {
    use straumr_host::stream::{Asked, ask};
    let (tasks, mut s) = (Tasks::new(), open(TLS13));
    let put_off = |s: &mut TlsStream<Pipe>| {
        let mut cx = Context::from_waker(Waker::noop());
        tasks.woken();
        match ask(&mut cx, |_| tasks.read(s)) {
            Asked::Ready(result) => panic!("{result:?}"),
            Asked::Nothing => false,
            Asked::PutOff => {
                assert!(tasks.woken().0);
                true
            }
        }
    };
    assert!(!put_off(&mut s));
    s.get_mut().cues(READ, [(ONCE, Cue::Interrupted)]);
    assert!(put_off(&mut s));
    assert!(!put_off(&mut s));
    // The transport itself puts it off, as our sockets do.
    s.get_mut().cues(READ, [(1, Cue::PutOff)]);
    assert!(put_off(&mut s));
    assert!(!put_off(&mut s));
    // One byte for each read.
    s.get_mut().say(&[7; 100]);
    s.get_mut().piece = 1;
    assert!(put_off(&mut s));
    s.get_mut().piece = usize::MAX;
    assert!(tasks.read(&mut s).is_ready());
    // Output that cannot leave is no answer about the input.
    s.get_mut().cues(WRITE, [(usize::MAX, Cue::Interrupted)]);
    assert!(tasks.write(&mut s, b"x").is_ready());
    assert!(!put_off(&mut s));
    // It is lost, and the reactor gets a turn to find out why.
    s.get_mut().cues(WRITE, []);
    s.get_mut().full = ErrorKind::BrokenPipe;
    room(&mut s, 0);
    assert!(put_off(&mut s));
    assert_eq!(failed(tasks.read(&mut s)), ErrorKind::BrokenPipe);
}

/// Nor does the end of a peer that said goodbye put anything off, while our answer waits.
#[test]
fn an_end_that_waits_for_its_answer_is_not_put_off() {
    use straumr_host::stream::{Asked, ask};
    let (tasks, mut s) = (Tasks::new(), open(TLS12));
    s.wait_for_answer();
    s.get_mut().peer.close().unwrap();
    s.get_mut().collect();
    room(&mut s, 0);
    let mut cx = Context::from_waker(Waker::noop());
    assert!(matches!(
        ask(&mut cx, |_| tasks.read(&mut s)),
        Asked::Nothing
    ));
    room(&mut s, usize::MAX);
    assert!(matches!(tasks.read(&mut s), Poll::Ready(Ok(()))));
}

/// Every record costs another look for room, and each of these has one attempt left.
#[test]
fn interrupted_output_does_not_multiply_with_the_input() {
    let (tasks, mut s) = (Tasks::new(), open(TLS13));
    s.get_mut().cues(WRITE, [(usize::MAX, Cue::Interrupted)]);
    assert!(tasks.write(&mut s, b"x").is_ready());
    cuts(&mut s);
    s.get_mut().say(b"answer");
    s.get_mut().piece = 1;
    assert!(matches!(tasks.read(&mut s), Poll::Ready(Ok(()))));
    assert!(cuts(&mut s)[1] <= ONCE * 2);
}

/// Nobody comes back to send it, so there is nothing to wake for. It has attempts of its own,
/// also after the output before it has used up all others.
#[test]
fn a_last_alert_has_its_own_attempts_and_wakes_nobody() {
    let bad = [&[23, 3, 3, 0, 32][..], &[0; 32]].concat();
    let (tasks, mut s) = (Tasks::new(), open(TLS13));
    s.get_mut().cues(WRITE, [(usize::MAX, Cue::Interrupted)]);
    s.get_mut().inbox.clone_from(&bad);
    assert_eq!(failed(tasks.read(&mut s)), ErrorKind::InvalidData);
    assert_eq!(tasks.woken(), (false, false));
    assert_eq!(cuts(&mut s), [0, ONCE, 0]);

    let (tasks, mut s) = (Tasks::new(), open(TLS13));
    s.get_mut().cues(WRITE, [(usize::MAX, Cue::Interrupted)]);
    assert!(tasks.write(&mut s, b"x").is_ready());
    s.get_mut().cues(WRITE, [(ONCE + 5, Cue::Interrupted)]);
    s.get_mut().inbox = bad;
    assert_eq!(failed(tasks.read(&mut s)), ErrorKind::InvalidData);
    assert_eq!(s.get_ref().alert, Some(AlertDescription::BadRecordMac));
}

/// A flush of the transport's own is the writer's, and sends nothing that a reader waits for.
#[test]
fn a_reader_hears_nothing_of_a_flush_that_owed_nothing() {
    let (tasks, mut s) = (Tasks::new(), open(TLS13));
    room(&mut s, 0);
    assert!(tasks.write(&mut s, b"x").is_ready());
    assert!(tasks.read(&mut s).is_pending());
    // It is sent without any of the two.
    s.get_mut().room = usize::MAX;
    Write::flush(&mut s).unwrap();
    tasks.woken();
    assert!(tasks.flush(&mut s).is_ready());
    assert_eq!(tasks.woken(), (false, false));
}

/// The end of the peer's output comes with an answer to send.
#[test]
fn an_end_waits_for_an_answer_that_is_interrupted() {
    let (tasks, mut s) = (Tasks::new(), open(TLS12));
    s.wait_for_answer();
    s.get_mut().peer.close().unwrap();
    s.get_mut().collect();
    s.get_mut().cues(WRITE, [(ONCE * 2, Cue::Interrupted)]);
    for _ in 0..2 {
        let mut cx = Context::from_waker(Waker::noop());
        // It says nothing about the input, and the reader is woken all the same.
        let asked = straumr_host::stream::ask(&mut cx, |_| tasks.read(&mut s));
        assert!(matches!(asked, straumr_host::stream::Asked::Nothing));
        assert!(tasks.woken().0);
    }
    assert!(matches!(tasks.read(&mut s), Poll::Ready(Ok(()))));
    assert!(s.get_ref().peer.received_close_notify());
}

#[test]
fn a_reader_goes_on_while_nothing_is_taken() {
    let (tasks, mut s) = (Tasks::new(), open(TLS13));
    room(&mut s, 0);
    ask(s.get_mut());
    assert!(matches!(tasks.read(&mut s), Poll::Ready(Ok(()))));
    let owed = s.backlog();
    for _ in 1..1000 {
        ask(s.get_mut());
        assert!(matches!(tasks.read(&mut s), Poll::Ready(Ok(()))));
        assert_eq!(s.backlog(), owed, "the answers pile up");
    }
    room(&mut s, usize::MAX);
    Write::flush(&mut s).unwrap();
    assert_eq!(s.get_ref().peer.peer_key_updates(), 1);
}

#[test]
fn the_async_quiet_limit_is_independent_of_read_ahead() {
    let (tasks, mut s) = (Tasks::new(), at_quiet_limit(0));
    assert!(matches!(tasks.read(&mut s), Poll::Ready(Ok(()))));
    assert!(matches!(tasks.read(&mut s), Poll::Ready(Ok(()))));
    let mut s = at_quiet_limit(1);
    assert_eq!(failed(tasks.read(&mut s)), ErrorKind::InvalidData);
}

/// A system reports a peer that is gone as a timeout. To a reader that would
/// say to go on.
#[test]
fn a_timeout_of_an_asynchronous_transport_ends_the_reads() {
    let (tasks, mut s) = (Tasks::new(), open(TLS13));
    s.get_mut().silence = ErrorKind::TimedOut;
    let before = s.get_ref().reads;
    for _ in 0..2 {
        let Poll::Ready(Err(e)) = tasks.read(&mut s) else {
            panic!("missing failure")
        };
        assert_eq!(e.kind(), ErrorKind::ConnectionAborted);
        assert_eq!(transport_error(&e).unwrap().kind(), ErrorKind::TimedOut);
    }
    assert_eq!(s.get_ref().reads, before + 1, "it was asked again");
}

/// The budget for reads is spent on the last piece of a record. What it
/// completes is handed out, and nobody is told to come again for it.
#[test]
fn an_answer_does_not_wait_for_the_next_poll() {
    let budget = crate::tls::limits::scheduling::READS;
    for over in [0, 1] {
        let (tasks, mut s) = (Tasks::new(), open(TLS13));
        // A header, the content type and a tag are around the data.
        let said = vec![7; budget + over - 22];
        s.get_mut().say(&said);
        assert_eq!(s.get_ref().inbox.len(), budget + over);
        s.get_mut().piece = 1;
        let mut got = Vec::new();
        let mut read = || {
            let waker = Waker::from(Arc::clone(&tasks.reader));
            s.poll_plain::<Lone>(&mut Context::from_waker(&waker), |data| {
                got.extend_from_slice(data);
                data.len()
            })
        };
        if over == 1 {
            assert!(read().is_pending());
            assert!(tasks.woken().0);
        }
        assert!(matches!(read(), Poll::Ready(Ok(()))));
        assert!(!tasks.woken().0);
        assert_eq!(got, said);
    }
}

/// Polls once with nothing left of what Tokio gives a task for one turn.
#[cfg(feature = "tokio")]
fn without_budget<T>(poll: impl FnOnce() -> T) -> T {
    use core::pin::pin;
    use tokio::task::coop;
    let mut poll = Some(poll);
    let runtime = tokio::runtime::Builder::new_current_thread().build();
    runtime.unwrap().block_on(core::future::poll_fn(|cx| {
        while coop::has_budget_remaining() {
            assert!(pin!(coop::consume_budget()).poll(cx).is_ready());
        }
        Poll::Ready(poll.take().unwrap()())
    }))
}

/// The transport is not Tokio's, so nobody knows whether it has looked. It is the reader that
/// asks, and the writer has no part in that. Both hear once there is room.
#[cfg(feature = "tokio")]
#[test]
fn a_reader_that_tokio_holds_back_wakes_no_writer() {
    for ended in [false, true] {
        let (tasks, mut s) = (Tasks::new(), open(if ended { TLS12 } else { TLS13 }));
        room(&mut s, 0);
        if ended {
            s.wait_for_answer();
            // The reader waits only for the answer to leave, and looks for no input any more.
            say_goodbye(&mut s);
            assert!(tasks.read(&mut s).is_pending());
        } else {
            assert!(tasks.write(&mut s, b"x").is_ready());
        }
        assert!(tasks.flush(&mut s).is_pending());
        tasks.woken();
        s.get_mut().wakers[WRITE] = None;
        let (reads, refusals) = (s.get_ref().reads, s.get_ref().refusals);
        assert!(without_budget(|| tasks.read(&mut s)).is_pending());
        assert_eq!(tasks.woken(), (true, false));
        assert_eq!(s.get_ref().refusals, refusals + 1);
        assert_eq!(s.get_ref().reads == reads, ended);
        room(&mut s, 1);
        assert_eq!(tasks.woken(), (true, true));
    }
}

/// What the stream owes is everybody's. A flush of the transport's own and its close are
/// the writer's, and nothing in them is news for a reader.
#[test]
fn only_the_writer_hears_of_a_flush_or_a_close_of_the_transport() {
    /// The transport has the waker that it is given in this poll, while a reader waits.
    fn hears(
        s: &mut TlsStream<Pipe>,
        tasks: &Tasks,
        poll: impl FnOnce(&mut TlsStream<Pipe>) -> Poll<io::Result<()>>,
    ) -> (bool, bool) {
        assert!(tasks.read(s).is_pending());
        s.get_mut().wakers[WRITE] = None;
        assert!(poll(s).is_pending());
        tasks.woken();
        let waker = s.get_mut().wakers[WRITE].take();
        waker.expect("nobody listens").wake();
        tasks.woken()
    }
    let (tasks, mut s) = (Tasks::new(), open(TLS13));
    room(&mut s, 0);
    assert!(tasks.write(&mut s, b"x").is_ready());
    let shared = hears(&mut s, &tasks, |s| tasks.flush(s));
    assert_eq!(shared, (true, true), "it is still what was written");
    // That goes out first in the same poll, with the waker for both.
    let own = hears(&mut s, &tasks, |s| {
        s.get_mut().room = usize::MAX;
        s.get_mut().cues(WRITE, [(2, Cue::Go), (1, Cue::Nothing)]);
        tasks.flush(s)
    });
    assert_eq!(own, (false, true));
    assert_eq!(s.get_mut().peer.recv(), b"x");
    let again = hears(&mut s, &tasks, |s| {
        s.get_mut().cues(WRITE, [(1, Cue::Nothing)]);
        tasks.flush(s)
    });
    assert_eq!(again, (false, true));

    // So does the goodbye.
    let close = hears(&mut s, &tasks, |s| {
        s.get_mut().cues(CLOSE, [(1, Cue::Nothing)]);
        tasks.close(s)
    });
    assert_eq!(close, (false, true));
    assert!(s.get_ref().peer.received_close_notify());
    // The transport says that it was closed before, and is flushed.
    let after = hears(&mut s, &tasks, |s| {
        s.get_mut().lost = vec![ErrorKind::WouldBlock];
        tasks.close(s)
    });
    assert_eq!((after, s.get_ref().closes), ((false, true), 1));
    let again = hears(&mut s, &tasks, |s| {
        s.get_mut().flushes = [ErrorKind::WouldBlock].into();
        tasks.close(s)
    });
    assert_eq!(again, (false, true));
    assert!(matches!(tasks.close(&mut s), Poll::Ready(Ok(()))));
    assert_eq!(s.get_ref().closes, 1);
}

/// What is owed, the transport's own flush, its close and the flush after that. A poll puts up with
/// so many interruptions of all of them together, and goes on if the next call is not one.
#[test]
fn the_calls_of_one_flush_or_close_share_their_attempts() {
    use Cue::{Go, Interrupted};
    #[derive(Clone, Copy, Debug)]
    enum Last {
        Flush,
        Close,
        FlushAfterClose,
    }
    const SOME: usize = 10;
    for last in [Last::Flush, Last::Close, Last::FlushAfterClose] {
        for over in [0, 1] {
            let (tasks, mut s) = (Tasks::new(), open(TLS13));
            room(&mut s, 0);
            assert!(tasks.write(&mut s, b"x").is_ready());
            let first = (SOME, Interrupted);
            let rest = (ONCE - 1 - SOME + over, Interrupted);
            let pipe = s.get_mut();
            pipe.room = usize::MAX;
            // Two calls send what is written, and two more the goodbye.
            match last {
                Last::Flush => pipe.cues(WRITE, [first, (2, Go), rest]),
                Last::Close => {
                    pipe.cues(WRITE, [first]);
                    pipe.cues(CLOSE, [rest]);
                }
                Last::FlushAfterClose => {
                    pipe.cues(CLOSE, [first]);
                    pipe.cues(WRITE, [(4, Go), rest]);
                }
            }
            let poll = |s: &mut TlsStream<Pipe>| match last {
                Last::Flush => tasks.flush(s),
                Last::Close | Last::FlushAfterClose => tasks.close(s),
            };
            if over == 1 {
                assert!(poll(&mut s).is_pending(), "{last:?}");
                assert_eq!(tasks.woken(), (false, true));
                assert_eq!(cuts(&mut s).iter().sum::<usize>(), ONCE);
                assert!(!s.output_owed(), "{last:?}");
                let closes = usize::from(matches!(last, Last::FlushAfterClose));
                assert_eq!(s.get_ref().closes, closes);
            }
            assert!(
                matches!(poll(&mut s), Poll::Ready(Ok(()))),
                "{last:?}, {over}"
            );
            assert!(s.get_ref().script.iter().all(VecDeque::is_empty));
            assert_eq!(
                s.get_ref().closes,
                usize::from(!matches!(last, Last::Flush))
            );
            assert_eq!(s.get_mut().peer.recv(), b"x");
        }
    }
}

#[path = "handshake_async.rs"]
mod handshake;
mod loss;

/// Switch adapters halfway through a record. The input already charged
/// against the silence limit is still charged when the second driver reads.
#[test]
fn the_quiet_limit_follows_a_partial_read_across_drivers() {
    for blocking_first in [false, true] {
        for short in [0, 1] {
            let tasks = Tasks::new();
            let mut stream = at_quiet_limit(short);
            let rest = stream.get_mut().inbox.split_off(3);
            if blocking_first {
                assert_eq!(kind(stream.read(&mut [0])), ErrorKind::WouldBlock);
            } else {
                assert!(tasks.read(&mut stream).is_pending());
            }
            stream.get_mut().inbox = rest;
            let result = if blocking_first {
                let Poll::Ready(result) = tasks.read(&mut stream) else {
                    panic!("record complete")
                };
                result
            } else {
                stream.read_exact(&mut [0])
            };
            if short == 0 {
                result.unwrap();
            } else {
                assert_eq!(
                    Error::of(&result.unwrap_err()),
                    Some(&Error::Limit(TlsLimit::QuietBytes))
                );
            }
        }
    }
}

#[test]
#[expect(
    clippy::result_large_err,
    reason = "the conversion gives the transport back"
)]
fn handoff_refuses_pending_and_completed_transport_shutdown() {
    for pending in [true, false] {
        let mut stream = open(TLS13);
        if pending {
            stream.get_mut().closing = ErrorKind::WouldBlock;
        }
        assert_eq!(Tasks::new().close(&mut stream).is_pending(), pending);
        assert!(!stream.output_owed());
        let (error, original) = stream
            .try_convert_transport::<()>(|_| panic!("converted"))
            .unwrap_err();
        assert!(matches!(StreamFailure::of(&error), StreamFailure::Closed));
        let stream = *original.unwrap();
        let error = stream
            .try_map_transport::<()>(|_| panic!("converted"))
            .unwrap_err();
        assert!(matches!(StreamFailure::of(&error), StreamFailure::Closed));
    }
}

#[test]
fn shutdown_prevents_detaching_parts_or_a_final_alert() {
    use straumr_host::stream::OutputEnd as TransportEnd;
    for ending in [
        TransportEnd::Shutdown,
        TransportEnd::Flush,
        TransportEnd::Complete(straumr_host::stream::Delivery::Sent),
    ] {
        let mut stream = open(TLS13);
        stream.output = Output::Transport(ending);
        assert!(stream.into_goodbye().is_none());
        let mut stream = open(TLS13);
        stream.output = Output::Transport(ending);
        assert!(stream.into_parts().is_err());
    }
}

#[test]
fn a_disconnected_transport_is_distinct_even_after_a_successful_flush() {
    let mut s = open(TLS13);
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..2 {
        assert!(matches!(
            s.attempt_end::<Lone>(&mut cx),
            Attempt::Done(straumr_host::stream::Delivery::Disconnected)
        ));
    }
    assert_eq!(s.get_ref().closes, 1);
}
