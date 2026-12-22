use super::*;
use crate::{
    tls::{
        ClientConfig, ClientPolicy, Identity, ProtocolVersion, ServerConfig, ServerPolicy,
        SigningKey,
    },
    x509::{Certificate, Time, Validity},
};
use alloc::collections::VecDeque;
use std::{string::ToString, vec};

const TLS12: ProtocolVersion = ProtocolVersion::TLSv1_2;
const TLS13: ProtocolVersion = ProtocolVersion::TLSv1_3;

/// A transport with the peer's session at its other end. The peer gets what
/// was written only once that is flushed, and its answers are there at once.
struct Pipe {
    peer: Connection,
    unflushed: Vec<u8>,
    inbox: Vec<u8>,
    /// How much it still takes, and what it says after that.
    room: usize,
    full: ErrorKind,
    /// What the next flushes say.
    flushes: VecDeque<ErrorKind>,
    /// Every flush takes two calls. Whether one has begun.
    slow: Option<bool>,
    /// What a read says when there is nothing, unless the peer has ended.
    silence: ErrorKind,
    ended: bool,
    reads: usize,
    /// The most that one read gives.
    piece: usize,
    /// What the flushes say after a close.
    #[cfg(any(feature = "tokio", feature = "futures-io"))]
    lost: Vec<ErrorKind>,
    /// What the next close says. Later ones find nothing to close.
    #[cfg(any(feature = "tokio", feature = "futures-io"))]
    closing: ErrorKind,
    #[cfg(any(feature = "tokio", feature = "futures-io"))]
    closes: usize,
    /// Every asynchronous read, write and flush panics.
    #[cfg(any(feature = "tokio", feature = "futures-io"))]
    broken: bool,
    #[cfg(any(feature = "tokio", feature = "futures-io"))]
    wakers: [Option<core::task::Waker>; 2],
}

impl Pipe {
    fn say(&mut self, data: &[u8]) {
        self.peer.send(data).unwrap();
        self.collect();
    }
    fn collect(&mut self) {
        self.peer.pop_into(&mut self.inbox).unwrap();
    }
}

impl Read for Pipe {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        self.reads += 1;
        if self.inbox.is_empty() {
            if self.ended {
                return Ok(0);
            }
            return Err(self.silence.into());
        }
        let n = out.len().min(self.inbox.len()).min(self.piece);
        out[..n].copy_from_slice(&self.inbox[..n]);
        self.inbox.drain(..n);
        Ok(n)
    }
}
impl Write for Pipe {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.room == 0 {
            return Err(self.full.into());
        }
        let n = data.len().min(self.room);
        self.room -= n;
        self.unflushed.extend_from_slice(&data[..n]);
        Ok(n)
    }
    #[expect(
        clippy::unwrap_in_result,
        reason = "The peer has to take whatever the stream under test sends"
    )]
    fn flush(&mut self) -> io::Result<()> {
        if let Some(kind) = self.flushes.pop_front() {
            return Err(kind.into());
        }
        if let Some(begun) = &mut self.slow {
            *begun = !*begun;
            if *begun {
                return Err(ErrorKind::WouldBlock.into());
            }
        }
        for part in core::mem::take(&mut self.unflushed).chunks(1 << 10) {
            self.peer.feed(part).unwrap();
        }
        self.collect();
        Ok(())
    }
}

fn open(version: ProtocolVersion) -> TlsStream<Pipe> {
    let valid = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2045, 1, 1, 0, 0, 0),
    );
    let (cert, key) = Certificate::loopback_server(&valid, &[]).unwrap();
    let server = ServerConfig::builder(
        ServerPolicy::public(),
        Identity::new(vec![cert.to_der().to_vec()], SigningKey::Ecdsa(key)).unwrap(),
    )
    .policy(|p| p.between(version, version))
    .build()
    .unwrap();
    let client = ClientConfig::builder(ClientPolicy::public())
        .policy(|p| p.between(version, version))
        .server_name("localhost")
        .dangerously_accept_invalid_certificates()
        .build()
        .unwrap();
    let pipe = Pipe {
        peer: Connection::server(&server),
        unflushed: Vec::new(),
        inbox: Vec::new(),
        room: usize::MAX,
        full: ErrorKind::WouldBlock,
        flushes: VecDeque::new(),
        slow: None,
        silence: ErrorKind::WouldBlock,
        ended: false,
        reads: 0,
        piece: usize::MAX,
        #[cfg(any(feature = "tokio", feature = "futures-io"))]
        lost: Vec::new(),
        #[cfg(any(feature = "tokio", feature = "futures-io"))]
        closing: ErrorKind::NotConnected,
        #[cfg(any(feature = "tokio", feature = "futures-io"))]
        closes: 0,
        #[cfg(any(feature = "tokio", feature = "futures-io"))]
        broken: false,
        #[cfg(any(feature = "tokio", feature = "futures-io"))]
        wakers: [None, None],
    };
    let mut stream = TlsStream::new(pipe, Connection::client(&client).unwrap()).unwrap();
    // Takes in whatever follows the handshake.
    let error = stream.read(&mut [0]).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::WouldBlock);
    stream
}

fn kind<T: fmt::Debug>(result: io::Result<T>) -> ErrorKind {
    result.unwrap_err().kind()
}

#[test]
fn a_tls_failure_is_repeated_with_its_cause() {
    for (kind, cause) in [
        (ErrorKind::UnexpectedEof, Error::Truncated),
        (ErrorKind::InvalidData, Error::QuietLimit),
        (
            ErrorKind::InvalidData,
            Error::Certificate(crate::tls::CertificateReason::Purpose.into()),
        ),
    ] {
        let mut stream = open(TLS13);
        let first = match cause {
            Error::Truncated => stream.feed(&[]),
            Error::QuietLimit => stream.hear(MAX_QUIET + 1),
            _ => stream.fed(|_| Err::<(), _>(cause.clone())),
        };
        for e in [
            first.unwrap_err(),
            stream.read(&mut [0]).unwrap_err(),
            stream.write(b"x").unwrap_err(),
            stream.flush().unwrap_err(),
            stream.close().unwrap_err(),
        ] {
            assert_eq!(e.kind(), kind);
            assert_eq!(Error::of(&e), Some(&cause));
        }
    }
}

#[test]
fn a_write_without_room_goes_on_where_it_stopped() {
    for version in [TLS12, TLS13] {
        let mut stream = open(version);
        stream.get_mut().room = 7;
        assert_eq!(stream.write(b"first").unwrap(), 5);
        assert!(stream.output_owed());
        for _ in 0..3 {
            assert_eq!(kind(stream.write(b"never")), ErrorKind::WouldBlock);
            assert_eq!(kind(stream.flush()), ErrorKind::WouldBlock);
        }
        assert!(stream.get_mut().peer.recv().unwrap().is_empty());
        stream.get_mut().room = usize::MAX;
        assert_eq!(stream.write(b"second").unwrap(), 6);
        assert!(!stream.output_owed());
        assert_eq!(stream.get_mut().peer.recv().unwrap(), b"firstsecond");
    }
}

/// The peer answers only once it has the request, so waiting for the answer
/// before that would be for ever.
#[test]
fn a_read_first_finishes_a_flush_that_is_owed() {
    let mut stream = open(TLS13);
    let again = ErrorKind::WouldBlock;
    stream.get_mut().flushes = VecDeque::from([again, again, again]);
    let reads = stream.get_ref().reads;
    assert_eq!(stream.write(b"request").unwrap(), 7);
    assert!(stream.output_owed());
    for _ in 0..2 {
        assert_eq!(kind(stream.read(&mut [0; 8])), again);
    }
    assert_eq!(stream.get_ref().reads, reads, "waited for input");
    assert_eq!(kind(stream.read(&mut [0; 8])), again);
    assert_eq!(stream.get_mut().peer.recv().unwrap(), b"request");
    stream.get_mut().say(b"reply");
    let mut out = [0; 8];
    assert_eq!(stream.read(&mut out).unwrap(), 5);
    assert_eq!(&out[..5], b"reply");
}

#[test]
fn what_is_decrypted_comes_before_whatever_is_wrong_with_the_output() {
    for full in [ErrorKind::WouldBlock, ErrorKind::BrokenPipe] {
        let mut stream = open(TLS13);
        stream.get_mut().say(b"abc");
        let mut byte = [0];
        assert_eq!(stream.read(&mut byte).unwrap(), 1);
        stream.get_mut().full = full;
        stream.get_mut().room = 3;
        assert_eq!(stream.write(b"lost").unwrap(), 4);
        for expected in b"bc" {
            assert_eq!(stream.read(&mut byte).unwrap(), 1);
            assert_eq!(byte[0], *expected);
        }
        // The transport could wait, and the peer for what it did not get.
        let reads = stream.get_ref().reads;
        assert_eq!(kind(stream.read(&mut byte)), full);
        assert_eq!(kind(stream.read(&mut byte)), full);
        assert_eq!(stream.get_ref().reads, reads);
    }
}

/// What the peer does after its last data.
type Ending = fn(&mut Pipe);
/// The end of the stream, or an error of this kind and whether TLS made it.
type Verdict = Result<(), (ErrorKind, bool)>;

/// How the peer can end, and what a read says to that if the output had failed
/// before with a broken pipe.
fn endings() -> Vec<(Ending, Verdict)> {
    vec![
        // Nothing more is there. Without the failure it could still come.
        (|_| (), Err((ErrorKind::BrokenPipe, false))),
        (
            |pipe| pipe.silence = ErrorKind::TimedOut,
            Err((ErrorKind::BrokenPipe, false)),
        ),
        // What ended the connection was heard of with the write first.
        (
            |pipe| pipe.silence = ErrorKind::ConnectionReset,
            Err((ErrorKind::BrokenPipe, false)),
        ),
        (
            |pipe| pipe.ended = true,
            Err((ErrorKind::BrokenPipe, false)),
        ),
        // Why it did.
        (
            |pipe| {
                let refused = crate::tls::AlertDescription::CertificateRequired;
                pipe.peer.abort_with_alert(refused).unwrap();
                pipe.collect();
            },
            Err((ErrorKind::InvalidData, true)),
        ),
        // A whole answer, with its end.
        (
            |pipe| {
                pipe.peer.close().unwrap();
                pipe.collect();
            },
            Ok(()),
        ),
    ]
}

/// The peer answered, or said what was wrong, and closed. The write that ran into
/// that must not hide it from whoever can look without waiting.
#[test]
fn what_the_peer_said_before_it_closed_is_read_after_a_failed_write() {
    for version in [TLS12, TLS13] {
        for (end, expected) in endings() {
            let mut stream = open(version);
            stream.get_mut().say(b"answer");
            end(stream.get_mut());
            stream.get_mut().room = 0;
            stream.get_mut().full = ErrorKind::BrokenPipe;
            assert_eq!(stream.write(b"upload").unwrap(), 6);
            assert_eq!(kind(stream.write(b"more")), ErrorKind::BrokenPipe);
            let mut out = [0; 8];
            assert_eq!(kind(stream.read(&mut out)), ErrorKind::BrokenPipe);
            assert_eq!(stream.read_past_output(&mut out).unwrap(), 6);
            assert_eq!(&out[..6], b"answer");
            for _ in 0..2 {
                let last = stream.read_past_output(&mut out);
                match expected {
                    Ok(()) => assert_eq!(last.unwrap(), 0),
                    Err((kind, tls)) => {
                        let error = last.unwrap_err();
                        assert_eq!((error.kind(), Error::of(&error).is_some()), (kind, tls));
                    }
                }
            }
            assert_eq!(kind(stream.write(b"more")), ErrorKind::BrokenPipe);
        }
    }
}

/// A goodbye that could not be delivered is no reason to doubt what the peer says
/// about itself.
#[test]
fn an_undelivered_goodbye_does_not_explain_an_end_of_the_peer() {
    let mut stream = open(TLS13);
    stream.get_mut().room = 0;
    assert_eq!(kind(stream.close()), ErrorKind::WouldBlock);
    stream.get_mut().full = ErrorKind::BrokenPipe;
    assert_eq!(kind(stream.close()), ErrorKind::BrokenPipe);
    assert_eq!(kind(stream.read(&mut [0])), ErrorKind::WouldBlock);
    stream.get_mut().ended = true;
    let error = stream.read(&mut [0]).unwrap_err();
    assert_eq!(Error::of(&error), Some(&Error::Truncated));
}

/// The data in front of a failure is there whether or not both arrived at once.
#[test]
fn data_comes_before_a_failure_that_arrived_with_it() {
    for version in [TLS12, TLS13] {
        for together in [true, false] {
            let mut stream = open(version);
            stream.get_mut().say(b"abc");
            let mut byte = [0];
            if !together {
                assert_eq!(stream.read(&mut byte).unwrap(), 1);
            }
            // A record that no key can open.
            let bad = [&[23, 3, 3, 0, 32][..], &[0; 32]].concat();
            stream.get_mut().inbox.extend(bad);
            // Our alert about it is nothing the peer here expects.
            stream.get_mut().room = 0;
            for expected in &b"abc"[usize::from(!together)..] {
                assert_eq!(stream.read(&mut byte).unwrap(), 1);
                assert_eq!(byte[0], *expected);
                // Writes are over as soon as it is known.
                assert_eq!(stream.output.is_set(), together);
            }
            for _ in 0..2 {
                let error = stream.read(&mut byte).unwrap_err();
                assert_eq!(Error::of(&error), Some(&Error::BadRecordMac));
            }
        }
    }
}

#[test]
fn a_close_and_a_key_update_are_taken_once() {
    let mut stream = open(TLS13);
    stream.get_mut().room = 0;
    stream.request_key_update().unwrap();
    for _ in 0..3 {
        assert_eq!(kind(stream.request_key_update()), ErrorKind::WouldBlock);
        assert_eq!(kind(stream.flush()), ErrorKind::WouldBlock);
    }
    stream.get_mut().room = usize::MAX;
    stream.flush().unwrap();
    assert_eq!(stream.connection().sent_key_updates(), 1);
    assert_eq!(stream.get_ref().peer.peer_key_updates(), 1);

    stream.get_mut().room = 9;
    assert_eq!(stream.write(b"last").unwrap(), 4);
    for _ in 0..3 {
        assert_eq!(kind(stream.close()), ErrorKind::WouldBlock);
        assert_eq!(kind(stream.write(b"late")), ErrorKind::BrokenPipe);
        assert_eq!(kind(stream.request_key_update()), ErrorKind::BrokenPipe);
    }
    assert!(!stream.get_ref().peer.received_close_notify());
    stream.get_mut().room = usize::MAX;
    // Whoever sends next finishes it.
    stream.flush().unwrap();
    assert!(!stream.output_owed());
    assert_eq!(stream.get_mut().peer.recv().unwrap(), b"last");
    assert!(stream.get_ref().peer.received_close_notify());
    stream.close().unwrap();
    // The other direction is still open.
    stream.get_mut().say(b"!");
    assert_eq!(stream.read(&mut [0]).unwrap(), 1);
}

#[test]
fn a_timeout_of_a_write_ends_the_stream_and_is_its_cause() {
    let mut stream = open(TLS13);
    stream.get_mut().full = ErrorKind::TimedOut;
    stream.get_mut().room = 4;
    assert_eq!(stream.write(b"x").unwrap(), 1);
    stream.get_mut().room = usize::MAX;
    assert!(!stream.output_owed());
    for e in [
        stream.read(&mut [0]).unwrap_err(),
        stream.write(b"x").unwrap_err(),
        stream.flush().unwrap_err(),
        stream.close().unwrap_err(),
    ] {
        assert_eq!(e.kind(), ErrorKind::ConnectionAborted);
        assert_eq!(transport_error(&e).unwrap().kind(), ErrorKind::TimedOut);
        assert!(e.to_string().contains("timed out"));
    }
    assert!(stream.into_parts().is_err());
}

#[test]
fn a_failed_read_is_repeated_and_leaves_the_output_alone() {
    let mut stream = open(TLS13);
    for again in [ErrorKind::WouldBlock, ErrorKind::TimedOut] {
        stream.get_mut().silence = again;
        assert_eq!(kind(stream.read(&mut [0])), again);
    }
    stream.get_mut().silence = ErrorKind::ConnectionReset;
    assert_eq!(kind(stream.read(&mut [0])), ErrorKind::ConnectionReset);
    // It would even get something now.
    stream.get_mut().say(b"late");
    assert_eq!(kind(stream.read(&mut [0])), ErrorKind::ConnectionReset);
    stream.write_all(b"bye").unwrap();
    stream.close().unwrap();
    assert_eq!(stream.get_mut().peer.recv().unwrap(), b"bye");
    assert!(stream.get_ref().peer.received_close_notify());
    assert_eq!(kind(stream.read(&mut [0])), ErrorKind::ConnectionReset);
}

/// Unless an earlier write is lost with it.
#[test]
fn a_goodbye_that_fails_does_not_end_the_reads() {
    for lost in [false, true] {
        let mut stream = open(TLS13);
        stream.get_mut().room = 0;
        if lost {
            assert_eq!(stream.write(b"x").unwrap(), 1);
        }
        assert_eq!(kind(stream.close()), ErrorKind::WouldBlock);
        stream.get_mut().full = ErrorKind::BrokenPipe;
        assert_eq!(kind(stream.close()), ErrorKind::BrokenPipe);
        stream.get_mut().say(b"!");
        let read = stream.read(&mut [0]);
        if lost {
            assert_eq!(kind(read), ErrorKind::BrokenPipe);
        } else {
            assert_eq!(read.unwrap(), 1);
        }
    }
}

/// TLS 1.2 owes the peer an answer to its goodbye.
#[test]
fn the_answer_to_a_goodbye_waits_behind_what_was_written() {
    let mut stream = open(TLS12);
    stream.get_mut().room = 6;
    assert_eq!(stream.write(b"late").unwrap(), 4);
    let peer = &mut stream.get_mut().peer;
    peer.send(b"!").unwrap();
    peer.close().unwrap();
    stream.get_mut().collect();
    let mut out = [0; 2];
    assert_eq!(kind(stream.read(&mut out)), ErrorKind::WouldBlock);
    assert_eq!(stream.read_past_output(&mut out).unwrap(), 1);
    assert_eq!(stream.read_past_output(&mut out).unwrap(), 0);
    assert_eq!(stream.read(&mut out).unwrap(), 0);
    assert!(stream.output_owed());
    assert_eq!(kind(stream.write(b"x")), ErrorKind::BrokenPipe);
    stream.get_mut().room = usize::MAX;
    // The end of the stream sends what it can.
    assert_eq!(stream.read(&mut out).unwrap(), 0);
    assert!(!stream.output_owed());
    assert_eq!(stream.get_mut().peer.recv().unwrap(), b"late");
}

/// Has the peer ask for new keys again and again, with data in between that keeps
/// every other limit away.
fn ask(pipe: &mut Pipe) {
    pipe.peer.insist_on_key_update().unwrap();
    pipe.peer.send(b"!").unwrap();
    pipe.collect();
}

/// Two peers that write until neither has room.
#[test]
fn input_can_be_read_past_blocked_output() {
    let mut stream = open(TLS13);
    stream.get_mut().room = 100;
    assert_eq!(stream.write(&[7; 1000]).unwrap(), 1000);
    stream.get_mut().say(b"theirs");
    let mut out = [0; 8];
    assert_eq!(kind(stream.read(&mut out)), ErrorKind::WouldBlock);
    assert_eq!(stream.read_past_output(&mut out).unwrap(), 6);
    assert_eq!(
        kind(stream.read_past_output(&mut out)),
        ErrorKind::WouldBlock
    );
    // There is one answer to all of these, so what is owed stays as it is.
    let owed = stream.backlog();
    for _ in 0..1000 {
        ask(stream.get_mut());
        assert_eq!(stream.read_past_output(&mut out).unwrap(), 1);
    }
    assert!(stream.backlog() < owed + 64, "the answers pile up");
    stream.get_mut().room = usize::MAX;
    stream.flush().unwrap();
    // The peer goes on, and data has the newest key.
    assert_eq!(stream.write(b"on").unwrap(), 2);
    let peer = &mut stream.get_mut().peer;
    assert_eq!(peer.recv().unwrap().len(), 1002);
    assert!(peer.peer_key_updates() <= 2);
}

/// TLS 1.3 leaves our side open, and the end of theirs stays the end.
#[test]
fn an_end_that_was_told_does_not_wait_for_later_writes() {
    let mut stream = open(TLS13);
    stream.get_mut().peer.close().unwrap();
    stream.get_mut().collect();
    assert_eq!(stream.read(&mut [0]).unwrap(), 0);
    stream.get_mut().room = 0;
    assert_eq!(stream.write(b"x").unwrap(), 1);
    assert_eq!(stream.read(&mut [0]).unwrap(), 0);
    assert!(stream.output_owed());
    stream.get_mut().full = ErrorKind::BrokenPipe;
    assert_eq!(kind(stream.flush()), ErrorKind::BrokenPipe);
    assert_eq!(stream.read(&mut [0]).unwrap(), 0);
}

#[cfg(any(feature = "tokio", feature = "futures-io"))]
mod sides {
    use super::*;
    use crate::stream::asynchronous::Wire;
    use alloc::sync::Arc;
    use core::{
        sync::atomic::{AtomicUsize, Ordering},
        task::{Context, Poll, Waker},
    };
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
            if io.broken {
                panic_any("the transport");
            }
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
            Self::poll(io, cx, 0, |io| Read::read(io, buf))
        }
        fn write(io: &mut Pipe, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
            Self::poll(io, cx, 1, |io| Write::write(io, buf))
        }
        fn flush(io: &mut Pipe, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Self::poll(io, cx, 1, Write::flush)
        }
        fn close(io: &mut Pipe, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            io.closes += 1;
            io.flushes.extend(core::mem::take(&mut io.lost));
            let kind = core::mem::replace(&mut io.closing, ErrorKind::NotConnected);
            Poll::Ready(Err(kind.into()))
        }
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

    fn panics<T>(poll: impl FnOnce() -> Poll<T>) {
        let panic = catch_unwind(AssertUnwindSafe(poll)).err().unwrap();
        assert_eq!(panic.downcast_ref(), Some(&"the transport"));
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
            panics(|| tasks.close(&mut s));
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
}
