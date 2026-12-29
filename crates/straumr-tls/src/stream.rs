#[cfg(test)]
use crate::tls::TlsLimit;
use crate::tls::limits::scheduling::{DRIVER_READ_CHUNK, DRIVER_WRITE_CHUNK, SIGNER_LISTEN_BYTES};
use crate::tls::{Connection, Error, Readiness, Step, StreamStop};
use alloc::vec::Vec;
use core::fmt;
use std::io::{self, ErrorKind};
use straumr_base::wipe;

mod failure;
use drive::WireQueue;
pub(crate) use failure::known;
use failure::{Failure, unmistaken};
mod state;
pub use failure::{StreamDirection, StreamFailure, failure_cause, transport_error};
use state::Latch;
mod signing;
pub use signing::{Awaited, SignerInput, SignerPause, SignerWait};

/// The driver's share of the quiet-peer bounds; see `tls::limits` for why
/// it counts bytes and how it relates to the engine's own counts.
use crate::tls::limits::MAX_QUIET_BYTES as MAX_QUIET;

/// TLS over blocking I/O or asynchronous I/O: tokio's `AsyncRead` and
/// `AsyncWrite` with the `tokio` feature (`new_async`), the futures-io ones
/// with the `futures-io` feature (`new_futures`). The stream implements the
/// traits of the transport it was built over, so a tokio stream goes straight
/// to tokio code. Use `close` on blocking streams, or `shutdown` (tokio) or
/// `close` (futures-io) on async ones, to deliver close_notify before
/// dropping the transport.
///
/// # Errors, and going on after one
///
/// [`tls::Error::of`](crate::tls::Error::of) gives the TLS error behind an
/// `io::Error` of this stream, and [`transport_error`] what the transport said
/// where it is not the error itself.
///
/// Blocking calls can also return [`straumr_time::deferred`] when attempts
/// were inconclusive. Resume the same call on a later turn.
///
/// Otherwise a write, flush or close that can go on gives
/// [`WouldBlock`](ErrorKind::WouldBlock), if the transport's write or flush
/// did. Make the same call again. What the transport has not taken yet is kept,
/// and every later call sends it first. A write that gives `WouldBlock` has
/// taken nothing.
///
/// After any other error of the transport no more can be written. All later
/// writes report the same failure, and so do reads once there is nothing left to
/// hand out. An asynchronous read, and
/// [`read_past_output`](Self::read_past_output), look first at what the transport
/// has at once: the peer may have answered, or said why it closed, before it did.
/// After lost output an asynchronous read that finds nothing schedules one more
/// poll so a reactor can report input, and does so again after each input that
/// came. It never waits for new input.
/// A blocking read hands out only what was already decrypted, since the transport
/// could wait, and the peer for what it will never get.
/// Both wait for a caller that ends the wait by itself and reads
/// through `straumr_time::ask_past_loss`, or `read_past_loss` if the read blocks, as the HTTP client
/// and the WebSockets do. Then a loss that the transport
/// reported does not end the reads, and is said beside each of them. A goodbye of ours that could
/// not be delivered is no such loss. A transport that says
/// [`TimedOut`](ErrorKind::TimedOut) to a write is over as well, and this is
/// then [`ConnectionAborted`](ErrorKind::ConnectionAborted) with the original
/// as its source. A [`BrokenPipe`](ErrorKind::BrokenPipe) after a close, and the TLS
/// error of a write or a key update that the session refuses, such as one past the
/// last record of its keys, are answers to that call alone and took nothing. But a stream that
/// has failed repeats that failure to the same calls, so neither the kind nor the TLS
/// error by itself says that the stream goes on.
///
/// The kind of a TLS error is that of [`tls::Error::into_io`](crate::tls::Error::into_io), which
/// keeps what this side could not do apart from what did not work out with the peer.
///
/// Apart from deferral, a blocking read that can be made again gives `WouldBlock` or `TimedOut`, whichever
/// the transport said. An asynchronous one waits instead, so a timeout of its
/// transport has ended that, and is `ConnectionAborted` as for a write. A read sends what is owed before it waits for input. If a
/// blocking one finds no room for that in the time that the transport gives a write, it takes
/// what input there is, and does not wait for more while the output is stuck. That takes a transport that can be
/// asked so, as a `straumr_time::TimedSocket` can, also with another blocking `TlsStream`
/// between: see `straumr_time::without_waiting`. `WouldBlock` then says that what has come holds
/// no data and no end. Over any other transport it can be for want of room, and nobody has looked for input:
/// see [`output_owed`](Self::output_owed). A read that failed otherwise fails the
/// same way from then on, after the data that was decrypted before. Unless TLS
/// itself failed, writes still work after that.
///
/// A transport that says [`Interrupted`](ErrorKind::Interrupted) is asked again, and nobody
/// hears of it. An asynchronous stream does that a limited number of times in a poll and goes on
/// in the next, so a timeout around it still holds. Its `Pending` means then that nobody knows whether
/// there is input, and `straumr_time::ask` tells whoever polls it. A blocking one asks at once each time. It
/// does not know what timeout the transport has, so the transport has to keep the time across interruptions. A
/// `TcpStream` does not: each call has the whole timeout again, and on Linux every
/// signal with a handler ends the wait of a socket that has a timeout, even with
/// `SA_RESTART`, and so does stopping the process and continuing it. If that happens more
/// often than the timeout passes, no call ever ends. Put the socket into a
/// `straumr_time::TimedSocket`, as the README does: its timeouts hold, and it is still good
/// after one, on Windows too.
///
/// A constructor that fails leaves no stream to go on with. It gives the
/// transport's own error as it was, a timeout included. If a signer fails, cannot
/// be waited for, or signs wrongly, that is an error of TLS, and the driver tries to send
/// `internal_error` before returning the original error. A server has not seen the certificate of its client then. With a
/// [`SigningKey::External`](crate::tls::SigningKey::External) nobody has failed, and
/// nothing is sent.
///
/// If the transport panics in a call of an open stream, blocking or asynchronous, the panic goes
/// on there and the stream has failed in both directions. It does not use the transport again.
/// A direction that had failed before keeps that failure, and the other one has an error of the
/// kind [`Other`](ErrorKind::Other). What was decrypted before is
/// still handed out, and an end that the peer had said by then is still the end.
///
/// # The end of the stream
///
/// A read gives the end once the peer's close_notify has come and its data is read.
/// Before TLS 1.3 the peer is owed one of ours then. A blocking read tries to send it, for
/// as long as the transport's write takes, and gives the end even if that fails. An asynchronous read gives the end only once the answer
/// is out, since many callers drop the stream there: if the peer goes on with its
/// connection and takes nothing any more, that is not before its connection ends.
/// `end_before_answer` is for those who have to know at once.
///
/// # Two tasks
///
/// One task can read an asynchronous stream while another one writes, each with a
/// half from a splitter. A read also sends, so one half may wake the task of the
/// other during a poll. `tokio::io::split` and `futures_lite::io::split` hold a
/// blocking lock for as long as a poll takes. With those, a waker must neither
/// poll its task right there nor wait for a lock that is held around a poll of the
/// other half, or both halves lock up. Tokio's own tasks and the common executors
/// only put the task in a queue. After a panic of the transport these two splitters
/// panic in the other half as well, which then cannot get at what the stream still
/// has. `futures_util`'s split for futures-io does not block, and has neither
/// limit.
pub struct TlsStream<S> {
    io: S,
    conn: Connection,
    /// Plaintext that nobody has read yet, from `offset` on. There is always some if this is not
    /// empty: see [`hand_out`](Self::hand_out). It is erased as it is handed out, and what is
    /// abandoned with the stream as well.
    plain: wipe::Bytes,
    offset: usize,
    goodbye: Goodbye,
    read_phase: ReadPhase,
    /// Why nothing more can be read. It cannot be read off the connection's
    /// lifecycle instead: transport I/O errors, an EOF without close_notify
    /// and the quiet-traffic limit all fail the stream before, or without,
    /// the `Connection` seeing any error.
    input: Latch,
    /// Why nothing more can be sent. A failure of TLS sets both.
    output: Latch,
    /// Bytes taken in since the last application data came out.
    quiet: QuietBudget,
    /// Ciphertext on its way to the transport.
    wire: WireQueue,
    /// The transport took ciphertext and has not flushed it.
    flush_owed: bool,
    search: drive::Search,
    /// The end does not wait for the answer to it.
    #[cfg(any(feature = "tokio", feature = "futures-io"))]
    answer: drive::AsyncReadMode,
    #[cfg(any(feature = "tokio", feature = "futures-io"))]
    ending: asynchronous::Ending,
    #[cfg(any(feature = "tokio", feature = "futures-io"))]
    waiters: asynchronous::Waiters,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReadPhase {
    Delivering,
    Answering,
    Ended,
}

/// How far our side's close_notify has come.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Goodbye {
    Unsaid,
    /// Asked for. Nothing else is taken any more, and what was taken before
    /// goes out first.
    Asked,
    /// The engine has queued it, behind nothing unless another driver had it do so. Output
    /// that fails from here on is the goodbye and costs an open stream no application data.
    Said,
}

impl<S> fmt::Debug for TlsStream<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TlsStream(..)")
    }
}

impl<S> TlsStream<S> {
    fn start(io: S, conn: Connection) -> Self {
        Self {
            io,
            plain: wipe::Bytes::default(),
            offset: 0,
            // The session may come from another driver.
            goodbye: if conn.said_goodbye() {
                Goodbye::Said
            } else {
                Goodbye::Unsaid
            },
            conn,
            read_phase: ReadPhase::Delivering,
            input: Latch::default(),
            output: Latch::default(),
            quiet: QuietBudget::default(),
            wire: WireQueue::default(),
            flush_owed: false,
            search: drive::Search::default(),
            #[cfg(any(feature = "tokio", feature = "futures-io"))]
            answer: drive::AsyncReadMode::Awaited,
            #[cfg(any(feature = "tokio", feature = "futures-io"))]
            ending: asynchronous::Ending::Open,
            #[cfg(any(feature = "tokio", feature = "futures-io"))]
            waiters: asynchronous::Waiters::default(),
        }
    }

    /// Part of a record may be gone, so no other can follow.
    fn fail_output(&mut self, error: io::Error) -> io::Error {
        let error = self.end_output(Failure::terminal(error));
        self.say_loss();
        error
    }
    /// Tells whoever [listens](straumr_time::read_past_loss) to a read that this stream is a part
    /// of. A stream above may send as well in the middle of that, and need not ask what has failed.
    fn say_loss(&self) {
        if let Some(lost) = self.lost_output().filter(|lost| lost.of_transport()) {
            straumr_time::say_loss(|| lost.error());
        }
    }
    /// The error of a constructor, which nobody can ask for again.
    fn never_opened(self, error: io::Error) -> io::Error {
        let failure = self.input.into_failure().or(self.output.into_failure());
        match failure {
            Some(failure) => {
                // It shares the original.
                drop(error);
                failure.into_original()
            }
            None => error,
        }
    }

    /// Whether there is plaintext to hand out. What the engine had authenticated
    /// before the input failed comes before that failure, so where one read of the
    /// transport ends and the next begins makes no difference.
    fn fill(&mut self) -> io::Result<bool> {
        if self.plain.is_empty() {
            // Trades places with the engine's buffer, so nothing is copied.
            let mut plain = Vec::new();
            self.conn.recv_into(&mut plain);
            self.plain = plain.into();
            if self.plain.is_empty() {
                // It can have room all the same, from an earlier driver of this session.
                self.plain = wipe::Bytes::default();
                self.input.check()?;
            } else {
                self.quiet.reset();
            }
        }
        Ok(!self.plain.is_empty())
    }
    /// Shows `put` the plaintext, and erases what it says it took: a short read can leave the
    /// buffer alive for as long as the connection. The buffer goes with its last byte, and its
    /// drop erases the rest.
    fn hand_out(&mut self, put: impl FnOnce(&[u8]) -> usize) -> usize {
        let n = put(&self.plain[self.offset..]);
        let end = self.offset + n;
        if end == self.plain.len() {
            self.plain = wipe::Bytes::default();
            self.offset = 0;
        } else {
            wipe::slice(&mut self.plain[self.offset..end]);
            self.offset = end;
        }
        n
    }
    #[cfg(test)]
    fn feed(&mut self, input: &[u8]) -> io::Result<()> {
        let result = self
            .quiet
            .accept(input)
            .and_then(|input| input.feed(&mut self.conn));
        self.fed(result)
    }
    fn fed(&mut self, result: FeedResult) -> io::Result<()> {
        match result {
            Ok(_) => {
                self.forget_if_over();
                Ok(())
            }
            Err(failure) => Err(self.fail(failure.error)),
        }
    }
    /// Input while waiting for a signature is exempt from the quiet budget.
    /// Its separate limit counts all previous wire input, including any
    /// supplied before the driver started.
    fn signer_room(&self) -> usize {
        SIGNER_LISTEN_BYTES
            .saturating_sub(self.conn.wire_received())
            .min(DRIVER_READ_CHUNK)
    }
    /// Nobody can wait for the signer, so there will be no signature. That is not
    /// the transport's doing, whose errors a caller may take for a timeout.
    fn signer_lost(&mut self, error: io::Error) -> Error {
        self.conn
            .abort_with_alert(crate::tls::AlertDescription::InternalError);
        crate::tls::SignerFailure::new(error).into()
    }
    /// The TLS session, for what was negotiated and what became of it.
    ///
    /// Once the stream is over in both directions and any of it failed, its secrets are
    /// gone (RFC 8446 §6), and [`tls_exporter`](Connection::tls_exporter) is refused. That also
    /// holds if the last thing to fail was the delivery of our close_notify, or a flush after
    /// it. Two goodbyes without a failure leave the exporter as it is.
    pub fn connection(&self) -> &Connection {
        &self.conn
    }
    /// The ALPN protocol the peer chose, or the server selected.
    pub fn protocol(&self) -> Option<&[u8]> {
        self.conn.alpn_selected()
    }
    pub fn get_ref(&self) -> &S {
        &self.io
    }
    pub fn get_mut(&mut self) -> &mut S {
        &mut self.io
    }
    pub fn into_inner(self) -> S {
        self.io
    }
    /// Continue the same stream after converting its transport, for example
    /// from asynchronous to blocking I/O. Preserves unread data and the quiet
    /// byte budget. Registrations for the old driver are discarded.
    /// Flush first. Failed streams and transports whose asynchronous shutdown
    /// has begun cannot change drivers. An error drops the stream:
    /// [`try_convert_transport`](Self::try_convert_transport) can give it back.
    pub fn try_map_transport<T>(
        self,
        convert: impl FnOnce(S) -> io::Result<T>,
    ) -> io::Result<TlsStream<T>> {
        // The refused stream or the lost transport is dropped here.
        self.try_convert_transport(|io| convert(io).map_err(|error| (error, None)))
            .map_err(|(error, _)| error)
    }

    /// Detach the raw transport, session and unread plaintext. This discards
    /// driver accounting. Use [Self::try_map_transport] to continue a stream.
    /// The same streams are refused as there: after either direction has failed, while
    /// output is [owed](Self::output_owed), and once an asynchronous shutdown of the
    /// transport has begun, which the parts could not tell. The plaintext is the caller's
    /// to erase from here on.
    pub fn into_parts(mut self) -> io::Result<(S, Connection, Vec<u8>)> {
        self.check_handoff()?;
        self.plain.consume(self.offset);
        let mut plain = self.plain.into_vec();
        // A handshake can take in application data before the first stream read.
        self.conn.recv_into(&mut plain);
        Ok((self.io, self.conn, plain))
    }
    /// Whether the transport has still to take or flush something: the rest of
    /// a write that returned its count, an answer to the peer, a close_notify.
    /// The next call sends it, a flush for one. After a `WouldBlock` this tells
    /// whether to wait for room or for input, unless the transport is TLS as well and
    /// owes something itself. False once the output has failed,
    /// since nothing is sent then.
    pub fn output_owed(&self) -> bool {
        !self.output.is_set()
            && (self.flush_owed || self.goodbye == Goodbye::Asked || self.backlog() > 0)
    }
    /// Take the next ciphertext from the engine, but not behind an unsent
    /// suffix: what is sent already would never be let go of then.
    fn restock(&mut self) {
        if self.wire.drained() {
            self.wire.refill(&mut self.conn);
        }
    }
    /// Ciphertext the transport has not taken yet. What the peer sends makes it no
    /// longer than by one answer to a key update, whatever it asks for and however
    /// little it takes.
    fn backlog(&self) -> usize {
        self.wire.pending().len() + self.conn.pending_output()
    }
    #[cfg(feature = "ureq")]
    pub(crate) fn reusable_client(&self) -> bool {
        !self.input.is_set()
            && !self.output.is_set()
            && self.writes_open()
            && !self.conn.received_close_notify()
            && !self.output_owed()
            && self.plain.is_empty()
            && self.conn.client_input_drained()
    }
}

#[cfg(any(feature = "tokio", feature = "futures-io"))]
mod asynchronous;
mod blocking;
#[cfg(any(feature = "tokio", feature = "futures-io"))]
mod crew;
mod drive;
#[cfg(any(feature = "tokio", feature = "futures-io"))]
pub use crew::{VerifierLimit, VerifierStats};
#[cfg(any(feature = "tokio", feature = "futures-io"))]
mod reactorless;
#[cfg(test)]
mod tests;

type FeedResult = Result<usize, StreamStop>;

#[derive(Default)]
struct QuietBudget(usize);
impl QuietBudget {
    fn reset(&mut self) {
        self.0 = 0;
    }
    // At the limit one byte distinguishes excess traffic from EOF.
    fn room(&self) -> usize {
        MAX_QUIET
            .max()
            .saturating_sub(self.0)
            .clamp(1, DRIVER_READ_CHUNK)
    }
    fn charge(&mut self, n: usize) -> Result<(), StreamStop> {
        self.0 = self.0.saturating_add(n);
        MAX_QUIET.check(self.0).map_err(StreamStop::abandon)
    }
    fn accept<B: AsRef<[u8]>>(&mut self, bytes: B) -> Result<Accepted<B>, StreamStop> {
        self.charge(bytes.as_ref().len())?;
        Ok(Accepted::new(bytes))
    }
}

/// Only a charged read or a checked signer slot can enter the engine.
/// The zero-length transport read never becomes an empty engine feed.
enum Accepted<B> {
    Eof(B),
    Data(B),
}
impl<B: AsRef<[u8]>> Accepted<B> {
    fn new(bytes: B) -> Self {
        if bytes.as_ref().is_empty() {
            Self::Eof(bytes)
        } else {
            Self::Data(bytes)
        }
    }
    fn complete(self, conn: &mut Connection) -> (B, FeedResult) {
        match self {
            Self::Eof(storage) => (storage, Err(StreamStop::abandon(Error::Truncated))),
            Self::Data(storage) => {
                let result = conn.feed_stream(storage.as_ref());
                (storage, result)
            }
        }
    }
    fn feed(self, conn: &mut Connection) -> FeedResult {
        self.complete(conn).1
    }
}
