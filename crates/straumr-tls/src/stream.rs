use crate::tls::limits::{DRIVER_READ_CHUNK, DRIVER_WRITE_CHUNK, SIGNER_LISTEN_BYTES};
use crate::tls::{Connection, Error, Readiness, Step, TlsLimit};
use alloc::vec::Vec;
use core::fmt;
use std::io::{self, ErrorKind};

mod failure;
pub(crate) use failure::known;
use failure::{Failure, Latch, unmistaken};
pub use failure::{failure_cause, transport_error};
mod signing;
pub use signing::{Awaited, SignerPause, SignerWait};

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
/// A write, flush or close that can go on gives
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
/// A blocking read that can be made again gives `WouldBlock` or `TimedOut`, whichever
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
/// be waited for, or signs wrongly, that is an error of TLS, and the peer is told
/// `internal_error`. A server has not seen the certificate of its client then. With a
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
    /// empty: see [`hand_out`](Self::hand_out).
    plain: Vec<u8>,
    offset: usize,
    goodbye: Goodbye,
    /// The peer's close_notify was reached after the last of its data: every
    /// later read is the end of the stream.
    eof: bool,
    /// That end asked for a close_notify of ours, which is not out yet.
    answering: bool,
    /// Why nothing more can be read. It cannot be read off the connection's
    /// lifecycle instead: transport I/O errors, an EOF without close_notify
    /// and the quiet-traffic limit all fail the stream before, or without,
    /// the `Connection` seeing any error.
    input: Latch,
    /// Why nothing more can be sent. A failure of TLS sets both.
    output: Latch,
    /// Bytes taken in since the last application data came out.
    quiet: usize,
    /// Ciphertext on its way to the transport.
    wire: WireQueue,
    /// The transport took ciphertext and has not flushed it.
    flush_owed: bool,
    search: drive::Search,
    /// The end does not wait for the answer to it.
    #[cfg(any(feature = "tokio", feature = "futures-io"))]
    end_first: bool,
    #[cfg(any(feature = "tokio", feature = "futures-io"))]
    ending: asynchronous::Ending,
    #[cfg(any(feature = "tokio", feature = "futures-io"))]
    waiters: asynchronous::Waiters,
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

/// Ciphertext the engine queued, and how much of it the transport has
/// taken. One rule for both drivers: the unsent suffix `buf[written..]`
/// stays here until the transport accepts it, across a blocking error and
/// an async `Pending` alike. The buffer goes with its last byte.
///
/// That holds for every buffer of a stream, and so for the engine's, which trades them with this
/// one. A stream that has nothing to send or to hand out holds no room for the next record,
/// whoever keeps it and whether or not somebody reads. A pool does not poll what it keeps, and a
/// blocking read cannot tell that it is going to wait.
#[derive(Default)]
struct WireQueue {
    buf: Vec<u8>,
    written: usize,
}

impl WireQueue {
    /// Whether every queued byte reached the transport.
    fn drained(&self) -> bool {
        self.written == self.buf.len()
    }
    /// The bytes the transport has not taken yet.
    fn pending(&self) -> &[u8] {
        &self.buf[self.written..]
    }
    fn advance(&mut self, n: usize) {
        self.written += n;
        if self.drained() {
            *self = Self::default();
        }
    }
    /// Takes what the engine queued. An unspent suffix stays first, with the new records
    /// appended behind it.
    fn refill(&mut self, conn: &mut Connection) {
        conn.pop_into(&mut self.buf);
        if self.buf.is_empty() {
            // It can have room all the same, from an earlier driver of this session.
            self.buf = Vec::new();
        }
    }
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
            plain: Vec::new(),
            offset: 0,
            // The session may come from another driver.
            goodbye: if conn.said_goodbye() {
                Goodbye::Said
            } else {
                Goodbye::Unsaid
            },
            conn,
            eof: false,
            answering: false,
            input: Latch::default(),
            output: Latch::default(),
            quiet: 0,
            wire: WireQueue::default(),
            flush_owed: false,
            search: drive::Search::default(),
            #[cfg(any(feature = "tokio", feature = "futures-io"))]
            end_first: false,
            #[cfg(any(feature = "tokio", feature = "futures-io"))]
            ending: asynchronous::Ending::Open,
            #[cfg(any(feature = "tokio", feature = "futures-io"))]
            waiters: asynchronous::Waiters::default(),
        }
    }

    // Both ways and output alone. Input alone fails in `not_heard`. Each returns the first
    // failure of its direction, which every later operation repeats.

    /// TLS itself failed: a step that stopped half way leaves nothing sound to
    /// resume, in either direction.
    fn fail(&mut self, error: Error) -> io::Error {
        let failure = Failure::Own(error);
        self.end_output(failure.clone());
        self.end_input(failure)
    }
    /// Part of a record may be gone, so no other can follow.
    fn fail_output(&mut self, error: io::Error) -> io::Error {
        let error = self.end_output(Failure::output(error));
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
            self.conn.recv_into(&mut self.plain);
            if self.plain.is_empty() {
                // It can have room all the same, from an earlier driver of this session.
                self.plain = Vec::new();
                self.input.check()?;
            } else {
                self.quiet = 0;
            }
        }
        Ok(!self.plain.is_empty())
    }
    /// Shows `put` the plaintext, and lets go of what it says it took. The buffer goes with its
    /// last byte.
    fn hand_out(&mut self, put: impl FnOnce(&[u8]) -> usize) -> usize {
        let n = put(&self.plain[self.offset..]);
        self.offset += n;
        if self.offset == self.plain.len() {
            self.plain = Vec::new();
            self.offset = 0;
        }
        n
    }
    /// Give the engine a chance to return data at the limit before charging
    /// it for a later record in the same read. At the limit, one more byte
    /// distinguishes excess traffic from EOF or a transport error.
    fn read_size(&self) -> usize {
        MAX_QUIET
            .max()
            .saturating_sub(self.quiet)
            .clamp(1, DRIVER_READ_CHUNK)
    }
    /// Count received bytes against the quiet limit.
    fn hear(&mut self, n: usize) -> io::Result<()> {
        self.quiet += n;
        MAX_QUIET
            .check(self.quiet)
            .map_err(|error| self.fail(error))
    }
    fn feed(&mut self, input: &[u8]) -> io::Result<()> {
        if input.is_empty() {
            return Err(self.fail(Error::Truncated));
        }
        self.hear(input.len())?;
        self.fed(|conn| conn.feed(input))
    }
    fn fed<T>(&mut self, feed: impl FnOnce(&mut Connection) -> Result<T, Error>) -> io::Result<()> {
        match feed(&mut self.conn) {
            Ok(_) => {
                // The peer's goodbye may have come after the output was lost.
                self.forget_if_over();
                Ok(())
            }
            Err(error) => Err(self.fail(error)),
        }
    }
    /// Input that is not charged to the quiet limit.
    fn take_in(&mut self, input: &[u8]) -> io::Result<()> {
        if input.is_empty() {
            return self.feed(input);
        }
        self.fed(|conn| conn.feed(input))
    }
    /// Whether to read what the peer sends while a signer works. It can give up
    /// meanwhile, and then nobody needs the signature any more.
    fn listens(&self) -> bool {
        self.conn.wire_received() < SIGNER_LISTEN_BYTES
    }
    /// Whether the peer is told of `error`, which came of its input. If it was told
    /// of already or is no doing of TLS's, what is queued is only what was
    /// to go on, such as a flight that waits for its signature.
    fn tells_peer(error: &io::Error) -> bool {
        Error::of(error).is_some_and(|error| {
            error.peer_alert().is_none()
                && !matches!(error, Error::Truncated | Error::Limit(TlsLimit::QuietBytes))
        })
    }
    /// Nobody can wait for the signer, so there will be no signature. That is not
    /// the transport's doing, whose errors a caller may take for a timeout.
    fn signer_lost(&mut self, error: io::Error) -> Error {
        self.conn
            .abort_with_alert(crate::tls::AlertDescription::InternalError);
        crate::tls::SignerFailure::new(error).into()
    }
    /// Whether what the engine has queued goes to the peer as the handshake ends
    /// with `error` for want of a signature of ours. Not without a failure: the
    /// caller has not signed, and may not mean to.
    fn tells_unsigned(error: &Error) -> bool {
        *error != Error::ManualSignatureRequired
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
    /// The transport, the session and the decrypted bytes nobody has read,
    /// to carry the session on over another driver, such as a blocking one.
    /// Fails once the stream has failed in either direction, and while output
    /// is [owed](Self::output_owed): flush first.
    pub fn into_parts(mut self) -> io::Result<(S, Connection, Vec<u8>)> {
        self.input.check()?;
        self.output.check()?;
        if self.output_owed() {
            return Err(Error::OutputQueued.into_io());
        }
        self.plain.drain(..self.offset);
        Ok((self.io, self.conn, self.plain))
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
    /// Whether the peer's close_notify ends our write side too. TLS 1.3
    /// lets each side close on its own (RFC 8446 §6.1); every earlier
    /// version, and a session closed before it chose one, must answer with a
    /// close_notify of its own and write nothing more.
    fn peer_close_ends_writes(&self) -> bool {
        self.conn.negotiated_version() != Some(crate::tls::ProtocolVersion::TLSv1_3)
    }
    /// Whether neither side's close_notify stands in the way of a write.
    fn writes_open(&self) -> bool {
        self.goodbye == Goodbye::Unsaid
            && !(self.conn.received_close_notify() && self.peer_close_ends_writes())
    }
    fn writable(&self) -> io::Result<()> {
        self.output.check()?;
        if !self.writes_open() {
            return Err(ErrorKind::BrokenPipe.into());
        }
        Ok(())
    }
    /// Why the peer may wait for what it will never get, so that nobody may wait
    /// for the peer. A goodbye that cannot be delivered takes nothing from it.
    fn lost_output(&self) -> Option<&Failure> {
        if self.goodbye == Goodbye::Said {
            None
        } else {
            self.output.failure()
        }
    }
    fn ask_goodbye(&mut self) {
        if self.goodbye == Goodbye::Unsaid {
            self.goodbye = Goodbye::Asked;
        }
    }
    /// Called with all output sent and flushed. Queues the close_notify if one
    /// was asked for, which is then to be sent too.
    fn say_goodbye(&mut self) -> io::Result<bool> {
        if self.goodbye != Goodbye::Asked {
            self.answering &= self.goodbye != Goodbye::Said;
            return Ok(false);
        }
        if let Err(error) = self.conn.close() {
            self.end_output(Failure::Own(error));
            self.output.check()?;
        }
        self.goodbye = Goodbye::Said;
        self.forget_if_over();
        Ok(true)
    }
    /// Called once no decrypted data is left. Whether the stream has ended:
    /// the peer's close_notify has arrived, and both drivers then report the
    /// end of the stream, never an error. Where the version requires it, our
    /// own close_notify is asked for here; the driver sends it, and a peer
    /// that already went away does not turn the end into a failure.
    fn reached_end(&mut self) -> bool {
        if !self.eof && self.conn.received_close_notify() {
            self.eof = true;
            if self.peer_close_ends_writes() {
                self.ask_goodbye();
                self.answering = self.output_owed();
            }
        }
        self.eof
    }
}

#[cfg(any(feature = "tokio", feature = "futures-io"))]
mod asynchronous;
mod blocking;
#[cfg(any(feature = "tokio", feature = "futures-io"))]
mod crew;
mod drive;
#[cfg(any(feature = "tokio", feature = "futures-io"))]
pub use crew::VerifierLimit;
#[cfg(any(feature = "tokio", feature = "futures-io"))]
mod reactorless;
#[cfg(test)]
mod tests;
