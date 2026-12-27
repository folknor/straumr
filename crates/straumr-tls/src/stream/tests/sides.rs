use super::*;
use crate::stream::asynchronous::Wire;
use core::task::{Context, Poll, Waker};
use std::{
    panic::{AssertUnwindSafe, catch_unwind, panic_any},
    task::Wake,
};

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
        if io.puts_off > 0 {
            io.puts_off -= 1;
            return straumr_time::come_again(cx);
        }
        Self::poll(io, cx, 0, |io| Read::read(io, buf))
    }
    fn write(io: &mut Pipe, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Self::poll(io, cx, 1, |io| Write::write(io, buf))
    }
    fn flush(io: &mut Pipe, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Self::poll(io, cx, 1, Write::flush)
    }
    fn close(io: &mut Pipe, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        io.interrupt(2)?;
        io.closes += 1;
        io.flushes.extend(core::mem::take(&mut io.lost));
        let kind = core::mem::replace(&mut io.closing, ErrorKind::NotConnected);
        Poll::Ready(Err(kind.into()))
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

/// Whether the verifier keeps the handshake on the executor or not.
#[test]
fn an_asynchronous_handshake_that_is_not_signed_says_so() {
    fn handshake(pipe: Lent, conn: Connection) -> io::Result<TlsStream<Lent>> {
        let mut shaking = core::pin::pin!(TlsStream::handshake::<Lone>(pipe, conn));
        let mut cx = Context::from_waker(Waker::noop());
        for _ in 0..10_000 {
            if let Poll::Ready(result) = shaking.as_mut().poll(&mut cx) {
                return result;
            }
            // For the timer and the verifier, on threads of their own.
            std::thread::sleep(core::time::Duration::from_millis(1));
        }
        panic!("it goes on");
    }
    for blocks in [false, true] {
        ends_unsigned(handshake, blocks);
    }
}

/// Polls whenever it is woken until it is done, and has `meanwhile` look now and then.
fn finish<T>(shaking: impl Future<Output = T>, mut meanwhile: impl FnMut()) -> T {
    let mut shaking = core::pin::pin!(shaking);
    let task = Arc::new(Task(AtomicUsize::new(1)));
    let waker = Waker::from(Arc::clone(&task));
    let mut cx = Context::from_waker(&waker);
    for _ in 0..10_000 {
        if task.0.swap(0, Ordering::Relaxed) > 0
            && let Poll::Ready(result) = shaking.as_mut().poll(&mut cx)
        {
            return result;
        }
        meanwhile();
        std::thread::sleep(core::time::Duration::from_millis(1));
    }
    panic!("it goes on");
}

/// The transport tells whoever read last.
fn arrived(pipe: &Lent) {
    let waker = pipe.0.borrow_mut().wakers[0].take();
    waker.expect("nobody listens").wake();
}

#[test]
fn an_asynchronous_wait_for_a_signer_hears_the_peer_leave() {
    for blocks in [false, true] {
        for at_server in [true, false] {
            for (leave, expected) in leavings() {
                let watch = Arc::new(Watch::idle());
                let (conn, pipe) = watched(Fault::Waits, at_server, blocks, &watch);
                let pipe = Lent(Rc::new(RefCell::new(pipe)));
                let mut room = None;
                let shaking = TlsStream::handshake::<Lone>(pipe.clone(), conn);
                let error = finish(shaking, || {
                    // It has been asked, so the handshake waits for it. Only the
                    // transport can wake that.
                    if room.is_none() && watch.resumed.load(Ordering::Relaxed) > 0 {
                        room = Some(pipe.0.borrow().room);
                        leave(&mut pipe.0.borrow_mut());
                        arrived(&pipe);
                    }
                });
                let error = error.unwrap_err();
                nobody_signed(&error, expected, &watch, &pipe.0.borrow(), room.unwrap());
            }
        }
    }
}

#[test]
fn a_server_that_goes_on_is_held_back_until_the_client_has_signed() {
    for blocks in [false, true] {
        let watch: Arc<Watch> = Arc::default();
        let (conn, pipe) = watched(Fault::Waits, false, blocks, &watch);
        let pipe = Lent(Rc::new(RefCell::new(pipe)));
        let shaking = TlsStream::handshake::<Lone>(pipe.clone(), conn);
        let (mut all, mut left, mut still) = (0, 0, 0);
        let mut s = finish(shaking, || {
            if watch.resumed.load(Ordering::Relaxed) == 0 {
                return;
            }
            if all == 0 {
                pipe.0.borrow_mut().go_on();
                all = pipe.0.borrow().inbox.len();
                left = all;
                return arrived(&pipe);
            }
            let now = pipe.0.borrow().inbox.len();
            still = if now == left { still + 1 } else { 0 };
            left = now;
            // The verifier's thread may take its time over any piece.
            if all - left >= SIGNER_LISTEN_BYTES / 2 && still >= 50 {
                watch.go.store(true, Ordering::Relaxed);
            }
        })
        .unwrap();
        let taken = all - left;
        assert!(taken >= SIGNER_LISTEN_BYTES / 2, "{taken}");
        assert!(taken <= SIGNER_LISTEN_BYTES + DRIVER_READ_CHUNK, "{taken}");
        let mut got = 0;
        let mut cx = Context::from_waker(Waker::noop());
        for _ in 0..10_000 {
            let read = s.poll_plain::<Lone>(&mut cx, |data| {
                got += data.len();
                data.len()
            });
            assert!(matches!(read, Poll::Ready(Ok(())) | Poll::Pending));
            if got == EARLY {
                break;
            }
        }
        assert_eq!(got, EARLY);
    }
}

struct Panics;
impl Wake for Panics {
    fn wake(self: Arc<Self>) {
        panic_any("the waker");
    }
}

/// The transport wakes both sides at once, and will not do so again.
#[test]
fn a_waker_that_panics_does_not_keep_the_other_side_asleep() {
    let broken = Waker::from(Arc::new(Panics));
    let mut broken = Context::from_waker(&broken);
    let (tasks, mut s) = (Tasks::new(), open(TLS13));
    room(&mut s, 0);
    assert!(tasks.write(&mut s, b"x").is_ready());
    // The transport remembers the writer last, who is called second.
    assert!(s.poll_plain::<Lone>(&mut broken, <[u8]>::len).is_pending());
    assert!(tasks.flush(&mut s).is_pending());
    tasks.woken();
    let panic = catch_unwind(AssertUnwindSafe(|| room(&mut s, 1))).unwrap_err();
    assert_eq!(panic.downcast_ref(), Some(&"the waker"));
    assert_eq!(tasks.woken(), (false, true));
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
        s.poll_end::<Lone>(&mut Context::from_waker(&waker))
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
        s.end_before_answer();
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
    s.end_before_answer();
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

/// What each call was interrupted since the last look.
fn cuts(s: &mut TlsStream<Pipe>) -> [usize; 3] {
    core::mem::take(&mut s.get_mut().interrupted)
}
const ONCE: usize = crate::tls::limits::ASYNC_POLL_BUDGET + 1;

/// One poll ends, and asks for the next one.
#[test]
fn interruptions_without_end_give_others_a_turn() {
    let (tasks, mut s) = (Tasks::new(), open(TLS13));
    s.get_mut().interrupts = [usize::MAX; 3];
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
    s.get_mut().interrupts[1] = 0;
    assert!(tasks.close(&mut s).is_pending());
    assert!(tasks.woken().1);
    assert_eq!(cuts(&mut s), [0, 0, ONCE]);
    s.get_mut().interrupts = [0; 3];
    assert!(tasks.close(&mut s).is_ready());
    assert!(s.get_ref().peer.received_close_notify());
}

/// Whoever asks hears that a read was put off, for whatever reason that was, and of nothing
/// else that is pending meanwhile.
#[test]
fn a_read_says_whether_it_found_nothing_or_was_put_off() {
    use straumr_time::{Asked, ask};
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
    s.get_mut().interrupts[0] = ONCE;
    assert!(put_off(&mut s));
    assert!(!put_off(&mut s));
    // The transport itself puts it off, as our sockets do.
    s.get_mut().puts_off = 1;
    assert!(put_off(&mut s));
    assert!(!put_off(&mut s));
    // One byte for each read.
    s.get_mut().say(&[7; 100]);
    s.get_mut().piece = 1;
    assert!(put_off(&mut s));
    s.get_mut().piece = usize::MAX;
    assert!(tasks.read(&mut s).is_ready());
    // Output that cannot leave is no answer about the input.
    s.get_mut().interrupts[1] = usize::MAX;
    assert!(tasks.write(&mut s, b"x").is_ready());
    assert!(!put_off(&mut s));
    // It is lost, and the reactor gets a turn to find out why.
    s.get_mut().interrupts[1] = 0;
    s.get_mut().full = ErrorKind::BrokenPipe;
    room(&mut s, 0);
    assert!(put_off(&mut s));
    assert_eq!(failed(tasks.read(&mut s)), ErrorKind::BrokenPipe);
}

/// Nor does the end of a peer that said goodbye put anything off, while our answer waits.
#[test]
fn an_end_that_waits_for_its_answer_is_not_put_off() {
    use straumr_time::{Asked, ask};
    let (tasks, mut s) = (Tasks::new(), open(TLS12));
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

/// A socket that puts reads off has not said that it is empty, and lost output is not told
/// before what may lie there.
#[test]
fn a_transport_that_puts_reads_off_hides_no_answer_and_no_failed_write() {
    for found in [true, false] {
        let (tasks, mut s) = (Tasks::new(), open(TLS13));
        s.get_mut().full = ErrorKind::BrokenPipe;
        room(&mut s, 0);
        assert!(matches!(tasks.write(&mut s, b"x"), Poll::Ready(Ok(1))));
        s.get_mut().puts_off = usize::MAX;
        for _ in 1..ONCE {
            tasks.woken();
            assert!(tasks.read(&mut s).is_pending());
            assert!(tasks.woken().0);
        }
        if found {
            s.get_mut().puts_off = 0;
            s.get_mut().say(b"answer");
            assert!(matches!(tasks.read(&mut s), Poll::Ready(Ok(()))));
        } else {
            assert_eq!(failed(tasks.read(&mut s)), ErrorKind::BrokenPipe);
        }
    }
}

/// Every record costs another look for room, and each of these has one attempt left.
#[test]
fn interrupted_output_does_not_multiply_with_the_input() {
    let (tasks, mut s) = (Tasks::new(), open(TLS13));
    s.get_mut().interrupts[1] = usize::MAX;
    assert!(tasks.write(&mut s, b"x").is_ready());
    cuts(&mut s);
    s.get_mut().say(b"answer");
    s.get_mut().piece = 1;
    assert!(matches!(tasks.read(&mut s), Poll::Ready(Ok(()))));
    assert!(cuts(&mut s)[1] <= ONCE * 2);
}

/// It does not say that nothing has come, so what was lost is not told yet.
#[test]
fn an_interrupted_read_after_a_failed_write_is_not_the_end() {
    let (tasks, mut s) = (Tasks::new(), open(TLS13));
    s.get_mut().full = ErrorKind::BrokenPipe;
    room(&mut s, 0);
    assert!(matches!(tasks.write(&mut s, b"x"), Poll::Ready(Ok(1))));
    s.get_mut().interrupts[0] = ONCE * 3;
    for _ in 0..3 {
        tasks.woken();
        assert!(tasks.read(&mut s).is_pending());
        assert!(tasks.woken().0);
    }
    s.get_mut().say(b"answer");
    assert!(matches!(tasks.read(&mut s), Poll::Ready(Ok(()))));
    assert!(tasks.read(&mut s).is_pending());
    assert_eq!(failed(tasks.read(&mut s)), ErrorKind::BrokenPipe);
}

/// Nothing else comes, and the reader hears of the loss in the end.
#[test]
fn interruptions_without_end_hide_no_failed_write() {
    let (tasks, mut s) = (Tasks::new(), open(TLS13));
    s.get_mut().full = ErrorKind::BrokenPipe;
    room(&mut s, 0);
    assert!(matches!(tasks.write(&mut s, b"x"), Poll::Ready(Ok(1))));
    s.get_mut().interrupts[0] = usize::MAX;
    for _ in 1..ONCE {
        tasks.woken();
        assert!(tasks.read(&mut s).is_pending());
        assert!(tasks.woken().0);
    }
    assert_eq!(failed(tasks.read(&mut s)), ErrorKind::BrokenPipe);
}

/// The end of the peer's output comes with an answer to send.
#[test]
fn an_end_waits_for_an_answer_that_is_interrupted() {
    let (tasks, mut s) = (Tasks::new(), open(TLS12));
    s.get_mut().peer.close().unwrap();
    s.get_mut().collect();
    s.get_mut().interrupts[1] = ONCE * 2;
    for _ in 0..2 {
        assert!(tasks.read(&mut s).is_pending());
        assert!(tasks.woken().0);
    }
    assert!(matches!(tasks.read(&mut s), Poll::Ready(Ok(()))));
    assert!(s.get_ref().peer.received_close_notify());
}

/// Interruptions of every call are nobody's business. Only the last alert is given up after
/// too many of them, since nobody polls again who could send it.
#[test]
fn an_interrupted_handshake_goes_on() {
    for cuts in [5, 100] {
        let (conn, mut pipe) = unsigned(Fault::Refuses, true, false);
        pipe.interrupts = [cuts; 3];
        let pipe = Lent(Rc::new(RefCell::new(pipe)));
        let shaking = TlsStream::handshake::<Lone>(pipe.clone(), conn);
        let error = finish(shaking, || ()).unwrap_err();
        let error = Error::of(&error).unwrap();
        assert!(matches!(error, Error::SignerFailed(_)), "{error:?}");
        let told = (cuts < ONCE).then_some(AlertDescription::InternalError);
        assert_eq!(pipe.0.borrow().alert, told);
    }
}

#[test]
fn a_reader_goes_on_while_nothing_is_taken() {
    let (tasks, mut s) = (Tasks::new(), open(TLS13));
    room(&mut s, 0);
    for _ in 0..1000 {
        ask(s.get_mut());
        assert!(tasks.read(&mut s).is_ready());
    }
    assert!(s.backlog() < 64, "the answers pile up");
}

/// A reader that waits hears of the failure from the writer, then takes what
/// is there, and never waits again.
#[test]
fn a_reader_takes_what_is_ready_after_a_failed_write() {
    for (end, expected) in endings() {
        let (tasks, mut s) = (Tasks::new(), open(TLS13));
        assert!(tasks.read(&mut s).is_pending());
        s.get_mut().say(b"answer");
        end(s.get_mut());
        s.get_mut().full = ErrorKind::BrokenPipe;
        room(&mut s, 0);
        tasks.woken();
        assert!(tasks.write(&mut s, b"x").is_ready());
        assert!(tasks.woken().0);
        assert!(matches!(tasks.read(&mut s), Poll::Ready(Ok(()))));
        if expected == Err((ErrorKind::BrokenPipe, false))
            && !s.get_ref().ended
            && s.get_ref().silence == ErrorKind::WouldBlock
        {
            assert!(tasks.read(&mut s).is_pending());
            assert!(tasks.woken().0);
        }
        for _ in 0..2 {
            let Poll::Ready(last) = tasks.read(&mut s) else {
                panic!("it waits")
            };
            match expected {
                Ok(()) => last.unwrap(),
                Err((kind, tls)) => {
                    let error = last.unwrap_err();
                    assert_eq!((error.kind(), Error::of(&error).is_some()), (kind, tls));
                }
            }
        }
    }
}

#[test]
fn the_async_quiet_limit_is_independent_of_read_ahead() {
    let (tasks, mut s) = (Tasks::new(), at_quiet_limit(0));
    assert!(matches!(tasks.read(&mut s), Poll::Ready(Ok(()))));
    assert!(matches!(tasks.read(&mut s), Poll::Ready(Ok(()))));
    let mut s = at_quiet_limit(1);
    assert_eq!(failed(tasks.read(&mut s)), ErrorKind::InvalidData);
}

#[test]
fn a_pending_read_after_a_failed_write_can_still_find_an_alert() {
    let (tasks, mut s) = (Tasks::new(), open(TLS13));
    s.get_mut().full = ErrorKind::BrokenPipe;
    room(&mut s, 0);
    assert!(matches!(tasks.write(&mut s, b"x"), Poll::Ready(Ok(1))));
    assert!(tasks.read(&mut s).is_pending());
    assert!(tasks.woken().0);
    let alert = crate::tls::AlertDescription::CertificateRequired;
    s.get_mut().peer.abort_with_alert(alert);
    s.get_mut().collect();
    for _ in 0..2 {
        let Poll::Ready(Err(e)) = tasks.read(&mut s) else {
            panic!("missing alert")
        };
        assert_eq!(Error::of(&e), Some(&Error::AlertReceived(alert)));
    }
}

/// The transport puts a read off between any two parts of what it has, as
/// Tokio does to a task that has used its share of a turn.
#[test]
fn a_read_that_is_put_off_again_after_a_failed_write_is_not_the_end() {
    let (tasks, mut s) = (Tasks::new(), open(TLS13));
    s.get_mut().full = ErrorKind::BrokenPipe;
    room(&mut s, 0);
    assert!(matches!(tasks.write(&mut s, b"x"), Poll::Ready(Ok(1))));
    for _ in 0..3 {
        tasks.woken();
        assert!(tasks.read(&mut s).is_pending());
        assert!(tasks.woken().0);
        s.get_mut().say(b"part");
        assert!(matches!(tasks.read(&mut s), Poll::Ready(Ok(()))));
    }
    // Nothing comes any more, and one turn is all there is for that.
    assert!(tasks.read(&mut s).is_pending());
    assert!(tasks.woken().0);
    for _ in 0..2 {
        assert_eq!(failed(tasks.read(&mut s)), ErrorKind::BrokenPipe);
    }
}

#[test]
fn an_async_read_that_failed_stays_failed() {
    let (tasks, mut s) = (Tasks::new(), open(TLS13));
    s.get_mut().full = ErrorKind::BrokenPipe;
    room(&mut s, 0);
    assert!(matches!(tasks.write(&mut s, b"x"), Poll::Ready(Ok(1))));
    assert!(tasks.read(&mut s).is_pending());
    assert!(tasks.woken().0);
    assert_eq!(failed(tasks.read(&mut s)), ErrorKind::BrokenPipe);
    let reads = s.get_ref().reads;
    s.get_mut().peer.close().unwrap();
    s.get_mut().collect();
    assert_eq!(failed(tasks.read(&mut s)), ErrorKind::BrokenPipe);
    assert_eq!(s.get_ref().reads, reads);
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
    let budget = crate::tls::limits::ASYNC_POLL_BUDGET;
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
