use crate::tls::limits::{DRIVER_READ_CHUNK, DRIVER_WRITE_CHUNK, SIGNER_LISTEN_BYTES};
use crate::tls::{Connection, Error, Readiness, Step, TlsLimit};
use alloc::vec::Vec;
use core::{fmt, time::Duration};
use std::{
    io::{self, ErrorKind, Read, Write},
    time::Instant,
};
use straumr_time::without_waiting;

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
/// could wait, and the peer for what it will never get. A transport that says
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
#[cfg_attr(
    any(feature = "tokio", feature = "futures-io"),
    doc = "[`end_before_answer`](Self::end_before_answer) is for those who have to know at once."
)]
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
    /// The end does not wait for the answer to it.
    #[cfg(any(feature = "tokio", feature = "futures-io"))]
    end_first: bool,
    #[cfg(any(feature = "tokio", feature = "futures-io"))]
    ending: asynchronous::Ending,
    #[cfg(any(feature = "tokio", feature = "futures-io"))]
    waiting: asynchronous::Waiting,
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
/// an async `Pending` alike.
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
    }
    /// Takes what the engine queued. A spent buffer goes back to the engine
    /// for the next records and its output buffer comes out (the two trade
    /// places, so neither is freed and allocated again per record); an
    /// unspent suffix stays first, with the new records appended behind it.
    fn refill(&mut self, conn: &mut Connection) {
        if self.drained() {
            self.buf.clear();
            self.written = 0;
        }
        conn.pop_into(&mut self.buf);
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
            #[cfg(any(feature = "tokio", feature = "futures-io"))]
            end_first: false,
            #[cfg(any(feature = "tokio", feature = "futures-io"))]
            ending: asynchronous::Ending::Open,
            #[cfg(any(feature = "tokio", feature = "futures-io"))]
            waiting: asynchronous::Waiting::default(),
        }
    }

    // The three ways to fail. Each returns the first failure of its
    // direction, which every later operation repeats.

    /// TLS itself failed: a step that stopped half way leaves nothing sound to
    /// resume, in either direction.
    fn fail(&mut self, error: Error) -> io::Error {
        let failure = Failure::Own(error);
        self.end_output(failure.clone());
        self.end_input(failure);
        self.input.check().expect_err("latched above")
    }
    fn fail_input(&mut self, error: io::Error) -> io::Error {
        self.end_input(Failure::input(error));
        self.input.check().expect_err("latched above")
    }
    /// Part of a record may be gone, so no other can follow.
    fn fail_output(&mut self, error: io::Error) -> io::Error {
        self.end_output(Failure::output(error));
        self.output.check().expect_err("latched above")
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

    /// Once a nonwaiting read has exhausted the input after a lost write,
    /// it reports that failure for good. A blocking read that never tried the
    /// transport still leaves the caller free to try `read_past_output`.
    fn no_input_ready(&mut self) -> io::Result<()> {
        if let Some(lost) = self.lost_output().cloned() {
            self.end_input(lost);
        }
        self.input.check()
    }

    /// What the transport's read returned, or that it can be made again.
    fn heard(&mut self, result: io::Result<usize>) -> io::Result<usize> {
        if matches!(result, Ok(0) | Err(_)) {
            self.no_input_ready()?;
        }
        result.map_err(|error| {
            if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) {
                unmistaken(error)
            } else {
                self.fail_input(error)
            }
        })
    }

    /// Whether there is plaintext to hand out. What the engine had authenticated
    /// before the input failed comes before that failure, so where one read of the
    /// transport ends and the next begins makes no difference.
    fn fill(&mut self) -> io::Result<bool> {
        if self.offset == self.plain.len() {
            // The spent buffer goes back to the engine for the next records.
            self.plain.clear();
            self.offset = 0;
            self.conn.recv_into(&mut self.plain);
            if self.plain.is_empty() {
                self.input.check()?;
            } else {
                self.quiet = 0;
            }
        }
        Ok(self.offset < self.plain.len())
    }
    /// The error of receiving, unless it left plaintext to hand out first.
    fn received(&mut self, result: io::Result<()>) -> io::Result<()> {
        match result {
            Err(error) if !matches!(self.fill(), Ok(true)) => Err(error),
            _ => Ok(()),
        }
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
            && self.offset == self.plain.len()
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

/// Waits for a signer and for input: see [`TlsStream::new_awaiting`].
type Wait<'a, S> = dyn FnMut(&mut S, &SignerWait<'_>, &mut [u8]) -> io::Result<Awaited> + 'a;

impl<S: Read + Write> TlsStream<S> {
    /// Complete the handshake, flushing all flights before returning.
    ///
    /// The handshake has no deadline of its own: it blocks in the
    /// transport's `read` and `write`, which a generic `Read + Write` gives
    /// this driver no way to interrupt. Bound it on the transport before the
    /// call, with the timeouts of a `straumr_time::TimedSocket` or a
    /// wrapper that fails after a deadline; a timeout surfaces as that
    /// I/O error and ends the handshake. The timeouts of a socket bound each
    /// read and write by itself, and those of a `TcpStream` start over after a signal: see
    /// [the type](Self#errors-and-going-on-after-one). Callers with an overall budget, such
    /// as the HTTP connectors, use the asynchronous stream instead.
    ///
    /// Nothing bounds the wait for a signer outside of this process, nor does it end if the
    /// peer gives up: that takes [`new_awaiting`](Self::new_awaiting).
    pub fn new(io: S, conn: Connection) -> io::Result<Self> {
        Self::new_awaiting(io, conn, |_, signer, _| {
            let signer = match signer {
                SignerWait::Descriptor(readiness) => readiness.wait(),
                SignerWait::Pause(length) => {
                    std::thread::sleep(*length);
                    Ok(())
                }
            };
            Ok(Awaited {
                signer: Some(signer),
                input: None,
            })
        })
    }

    /// [`new`](Self::new) for a signer that can take its time, such as a device whose owner
    /// has to touch it. While it works, `wait` is called with the transport to wait for it
    /// and for the peer at once.
    ///
    /// The buffer is for input. If a read of the transport would not wait, `wait` reads
    /// into it and says how much, and the handshake ends if the peer has given up. The
    /// operation of the signer is dropped then. A peer that sends much before it has our
    /// signature is not listened to for ever: with an empty buffer nothing is to be read,
    /// and only the signer is waited for.
    ///
    /// `wait` alone knows what else ends the handshake, such as a deadline or a stop, and
    /// has to look for that in every call. No timeout of the transport applies here. An
    /// error of it ends the handshake as one of a read does. It may return early, with
    /// nothing found.
    ///
    /// If both are there it can report both. A `wait` that reports one of them should not
    /// prefer a signer whose descriptor is always ready.
    pub fn new_awaiting(
        io: S,
        conn: Connection,
        mut wait: impl FnMut(&mut S, &SignerWait<'_>, &mut [u8]) -> io::Result<Awaited>,
    ) -> io::Result<Self> {
        let mut stream = Self::start(io, conn);
        match stream.shake_hands(&mut wait) {
            Ok(()) => Ok(stream),
            Err(error) => Err(stream.never_opened(error)),
        }
    }
    fn shake_hands(&mut self, wait: &mut Wait<'_, S>) -> io::Result<()> {
        let mut backoff = SignerPause::default();
        loop {
            let step = match self.conn.drive() {
                Ok(Step::WantSigner(readiness)) => {
                    match self.await_signer(readiness.as_ref(), &mut backoff, wait)? {
                        Ok(()) => continue,
                        Err(error) => Err(self.signer_lost(error)),
                    }
                }
                step => step,
            };
            match step {
                Ok(Step::WantRead) => self.receive()?,
                Ok(Step::WantWrite) => self.push()?,
                Ok(Step::WantSigner(_)) => {}
                Ok(Step::Complete) => return self.push(),
                Err(error) => return Err(self.unsigned(error)),
            }
        }
    }
    /// Waits until the signer can go on, or for the error of not being able to. Fails
    /// if the handshake is over first.
    fn await_signer(
        &mut self,
        readiness: Option<&Readiness>,
        backoff: &mut SignerPause,
        wait: &mut Wait<'_, S>,
    ) -> io::Result<io::Result<()>> {
        let mut storage = [0; DRIVER_READ_CHUNK];
        // Input ends a wait early, and is no reason to ask the signer again.
        let until = match readiness {
            Some(_) => None,
            // real-time: the signer is a device, and this is how often to ask it.
            None => Some(Instant::now() + backoff.pause()),
        };
        loop {
            let signer = match (readiness, until) {
                (Some(readiness), _) => SignerWait::Descriptor(readiness),
                (None, until) => SignerWait::Pause(until.map_or(Duration::ZERO, |until| {
                    // real-time: as above.
                    until.saturating_duration_since(Instant::now())
                })),
            };
            let room = if self.listens() { storage.len() } else { 0 };
            let awaited = match wait(&mut self.io, &signer, &mut storage[..room]) {
                Ok(awaited) => awaited,
                // It has not looked yet whether the handshake may go on.
                Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                Err(error) => return self.heard(Err(error)).map(|_| Ok(())),
            };
            if let Some(n) = awaited.input.filter(|_| room > 0) {
                let Some(input) = storage[..room].get(..n) else {
                    let error = "more input than the buffer holds";
                    return Err(io::Error::new(ErrorKind::InvalidInput, error));
                };
                let taken = self.take_in(input);
                self.tell_of(&taken);
                taken?;
            }
            if let Some(signer) = awaited.signer {
                return Ok(signer);
            }
            // real-time: as above.
            if until.is_some_and(|until| until <= Instant::now()) {
                return Ok(Ok(()));
            }
        }
    }
    /// The handshake ends with `error` instead of a signature of ours.
    fn unsigned(&mut self, error: Error) -> io::Error {
        if Self::tells_unsigned(&error) {
            self.tell_peer();
        }
        error.into_io()
    }
    /// Sends what the engine queued about a failure, once. It goes behind any
    /// unsent suffix, so the peer never sees a record cut short. The failure
    /// stays what it was even if the peer has gone away.
    fn tell_peer(&mut self) {
        self.wire.refill(&mut self.conn);
        if self.wire.drained() && !self.flush_owed {
            return;
        }
        if self.io.write_all(self.wire.pending()).is_ok() {
            while matches!(self.io.flush(), Err(e) if e.kind() == ErrorKind::Interrupted) {}
        }
    }
    /// Ask the peer for new keys and change our own. Taken like a write: a
    /// [`WouldBlock`](ErrorKind::WouldBlock) means that earlier output is in
    /// the way and nothing was asked. Once this succeeds, one update is on its
    /// way, and a failure to send it is reported by the next write or flush. In TLS 1.2 there
    /// is none, and it fails with [`InappropriateState`](Error::InappropriateState).
    pub fn request_key_update(&mut self) -> io::Result<()> {
        self.unless_it_panics(|s| {
            s.writable()?;
            s.push()?;
            s.conn.request_key_update().map_err(Error::into_io)?;
            drop(s.push());
            Ok(())
        })
    }
    /// Sends and flushes everything owed. `WouldBlock` leaves the rest for the
    /// next time, and any other failure is final.
    fn push(&mut self) -> io::Result<()> {
        loop {
            self.output.check()?;
            self.restock();
            if !self.wire.drained() {
                match self.io.write(self.wire.pending()) {
                    Ok(0) => return Err(self.fail_output(ErrorKind::WriteZero.into())),
                    Ok(n) => {
                        self.wire.advance(n);
                        self.flush_owed = true;
                    }
                    Err(error) => self.not_sent(error)?,
                }
            } else if self.flush_owed {
                match self.io.flush() {
                    Ok(()) => self.flush_owed = false,
                    Err(error) => self.not_sent(error)?,
                }
            } else if !self.say_goodbye()? {
                return Ok(());
            }
        }
    }
    /// Ok if the transport is to be asked again at once.
    fn not_sent(&mut self, error: io::Error) -> io::Result<()> {
        match error.kind() {
            ErrorKind::Interrupted => Ok(()),
            ErrorKind::WouldBlock => Err(unmistaken(error)),
            _ => Err(self.fail_output(error)),
        }
    }
    fn receive(&mut self) -> io::Result<()> {
        let mut buf = [0; DRIVER_READ_CHUNK];
        let size = self.read_size();
        // The transport keeps the time across these: see the type.
        let result = loop {
            match self.io.read(&mut buf[..size]) {
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                result => break result,
            }
        };
        let n = self.heard(result)?;
        let usable = !self.output.is_set();
        let result = self.feed(&buf[..n]);
        if usable {
            self.tell_of(&result);
        }
        result
    }
    fn tell_of(&mut self, result: &io::Result<()>) {
        if matches!(result, Err(error) if Self::tells_peer(error)) {
            self.tell_peer();
        }
    }
    /// Shut down the write side. Reading remaining peer records is still
    /// possible, also if the goodbye cannot be delivered. After a
    /// [`WouldBlock`](ErrorKind::WouldBlock) nothing more can be written, and
    /// another call goes on.
    pub fn close(&mut self) -> io::Result<()> {
        self.unless_it_panics(|s| {
            s.output.check()?;
            s.ask_goodbye();
            s.push()
        })
    }

    /// As [`read`](Read::read), over a transport that never waits, although
    /// output is [owed](Self::output_owed) that cannot be sent now. A read
    /// sends first, so two peers that both write until neither has room would
    /// wait for each other for ever. This is the way out.
    ///
    /// Over a `straumr_time::TimedSocket` a plain read does that by itself, once
    /// there was no room in time.
    ///
    /// A transport that waits for input would do so while the peer waits for
    /// the rest of a record. One that sends something of its own before it
    /// reads, like another blocking `TlsStream`, is no better off than before.
    ///
    /// It also gets what the peer sent before it closed, once the output has
    /// [failed](TlsStream#errors-and-going-on-after-one).
    pub fn read_past_output(&mut self, out: &mut [u8]) -> io::Result<usize> {
        self.unless_it_panics(|s| s.read_plain(out, false))
    }

    fn read_plain(&mut self, out: &mut [u8], send_first: bool) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        // What came of sending since the last input. Whatever it is, data that
        // is already decrypted comes first.
        let mut sent = None;
        loop {
            // One wait for room is enough, also at the end.
            let answer = send_first && !matches!(sent, Some(Err(_)));
            if let Some(read) = self.hand_out(out, answer) {
                return read;
            }
            if send_first
                && let Err(no_room) = sent.take().unwrap_or_else(|| self.push_owed())
                && !self.output.is_set()
            {
                let read = without_waiting(&no_room, || self.read_without_room(out));
                match read.unwrap_or(Some(Err(no_room))) {
                    Some(read) => return read,
                    // There is nothing to send any more.
                    None => continue,
                }
            }
            // The transport may wait.
            if send_first && let Some(lost) = self.lost_output() {
                return Err(lost.error());
            }
            let received = self.receive();
            self.received(received)?;
            // Answers the engine owes (a key update, an alert) go out now.
            if send_first {
                sent = Some(self.push_owed());
            }
        }
    }
    /// What a read gives without the transport: decrypted data, the end, or why there is
    /// no more.
    fn hand_out(&mut self, out: &mut [u8], answer: bool) -> Option<io::Result<usize>> {
        let filled = if self.eof { Ok(false) } else { self.fill() };
        match filled {
            Err(error) => Some(Err(error)),
            Ok(true) => {
                let n = out.len().min(self.plain.len() - self.offset);
                out[..n].copy_from_slice(&self.plain[self.offset..self.offset + n]);
                self.offset += n;
                Some(Ok(n))
            }
            Ok(false) if self.reached_end() => {
                // Our answering close_notify is a courtesy to a peer that
                // may have gone already; the stream ended either way. What is
                // owed apart from that is no reader's business any more.
                if answer && self.answering {
                    drop(self.push_owed());
                }
                Some(Ok(0))
            }
            Ok(false) => None,
        }
    }
    /// Reads on while output finds no room, over a transport that does not wait now. None
    /// once nothing is owed any more, because it was sent or has failed: the read may
    /// wait again then, if there is reason to.
    fn read_without_room(&mut self, out: &mut [u8]) -> Option<io::Result<usize>> {
        loop {
            let received = self.receive();
            if let Err(error) = self.received(received) {
                return Some(Err(error));
            }
            let sent = self.push_owed();
            let read = self.hand_out(out, true);
            if read.is_some() || sent.is_ok() || self.output.is_set() {
                return read;
            }
        }
    }
    fn push_owed(&mut self) -> io::Result<()> {
        if self.output_owed() {
            self.push()
        } else {
            Ok(())
        }
    }
}
impl<S: Read + Write> Write for TlsStream<S> {
    fn flush(&mut self) -> io::Result<()> {
        self.unless_it_panics(|s| {
            s.flush_owed = true;
            s.push()
        })
    }
    /// Once the engine has accepted the bytes they are written: the count
    /// is returned even when pushing their records to the transport then
    /// fails, since the peer may already hold them. That failure is
    /// latched and reported by the next write, flush or close, and by a read
    /// unless the peer had closed its side.
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.unless_it_panics(|s| {
            s.writable()?;
            // Earlier output that cannot be delivered fails this call before
            // any of `buf` is taken.
            s.push()?;
            let n = buf.len().min(DRIVER_WRITE_CHUNK);
            if n > 0 {
                s.conn.send(&buf[..n]).map_err(Error::into_io)?;
                drop(s.push());
            }
            Ok(n)
        })
    }
}
impl<S: Read + Write> Read for TlsStream<S> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        self.unless_it_panics(|s| s.read_plain(out, true))
    }
}

#[cfg(any(feature = "tokio", feature = "futures-io"))]
mod asynchronous;
#[cfg(any(feature = "tokio", feature = "futures-io"))]
mod crew;
#[cfg(any(feature = "tokio", feature = "futures-io"))]
pub use crew::VerifierLimit;
#[cfg(any(feature = "tokio", feature = "futures-io"))]
mod reactorless;
#[cfg(test)]
mod tests;
