//! The rules of the stream, once for every kind of transport: in which order it sends, reads
//! and hands out, what ends which direction, and what the peer is told.
//!
//! They are written against a [`Port`], which makes the calls of the transport and gives a
//! typed reason if one cannot go on now. The blocking driver returns that reason to its caller,
//! and the asynchronous one returns `Pending` for it.
use super::*;

/// Until handed to the caller or latched by the stream, either a pause or
/// a failure can be superseded. Its cause belongs to the transport and its
/// destructor must never see or change the marks of this read.
pub(super) struct Reason(io::Error);

impl Reason {
    pub(super) fn take(mut self) -> io::Error {
        core::mem::replace(&mut self.0, ErrorKind::Other.into())
    }
}
impl From<io::Error> for Reason {
    fn from(error: io::Error) -> Self {
        Self(error)
    }
}
impl core::ops::Deref for Reason {
    type Target = io::Error;
    fn deref(&self) -> &io::Error {
        &self.0
    }
}
impl Drop for Reason {
    fn drop(&mut self) {
        if self.0.get_ref().is_some() {
            let error = core::mem::replace(&mut self.0, ErrorKind::Other.into());
            if std::thread::panicking() {
                straumr_base::panics::discard(error);
            } else {
                straumr_base::panics::let_go(error);
            }
        }
    }
}

/// Why something did not get to its end.
pub(super) enum Stop<H> {
    /// The transport cannot do it now. What was to be sent is kept, and the same call can be
    /// made again.
    Later(H),
    Failed(Reason),
}

impl<H> From<io::Error> for Stop<H> {
    fn from(error: io::Error) -> Self {
        Self::Failed(error.into())
    }
}

/// The transport, for as long as one call or one poll of the driver lasts.
///
/// It repeats calls that were interrupted, as often as its kind of driver may. Whoever gives
/// [`Stop::Later`] has seen to the wake if there is a task: it was woken, or the transport has its
/// waker. So the value only says what it was, and can be thrown away. The one exception is said at
/// [`last_words`](Self::last_words).
pub(super) trait Port<S> {
    type Halt;
    /// Whether a call may keep the thread waiting.
    const BLOCKS: bool;

    fn read(&mut self, io: &mut S, buf: &mut [u8]) -> Result<usize, Stop<Self::Halt>>;
    fn write(&mut self, io: &mut S, buf: &[u8]) -> Result<usize, Stop<Self::Halt>>;
    fn flush(&mut self, io: &mut S) -> Result<(), Stop<Self::Halt>>;

    /// Output found no room, as `halt` says, and that is all the waiting there is: until
    /// [`may_wait`](Self::may_wait) no call waits.
    fn no_room(&mut self, halt: Self::Halt);
    fn may_wait(&mut self);

    /// Asked before each read of an open stream. A peer that is always ready must not keep
    /// timers from running. This is no look for input, and says nothing about whether there is
    /// some.
    fn turn(&mut self) -> Result<(), Self::Halt>;

    /// A loss was said, and what follows could keep the thread waiting: what ends the read in
    /// place of that, if its caller has yet to hear of a loss. A poll does not wait, so it tells
    /// of one beside its result.
    fn news_of_loss(&self) -> Option<Self::Halt>;

    /// Output was lost, and a look for what the peer had said before that came to `halt`.
    /// `Ok` if another look is seen to, with how the one that was made ends. A blocking one hands
    /// `halt` itself on, with whatever mark it has. `Err` gives `halt` back if there is no point in
    /// another look: to drop it can run code of the caller's, and the loss is kept before that.
    fn look_again(
        &mut self,
        halt: Self::Halt,
        search: &mut Search,
    ) -> Result<Self::Halt, Self::Halt>;

    /// What is sent from here on is offered once, and nobody comes back for the rest. So no
    /// task is woken only because the transport was interrupted too often. Whether a call may
    /// wait stays as it is.
    fn last_words(&mut self);
}

/// The search for input after output was lost, since the last input. It goes on from poll to
/// poll, also if another task takes over.
#[derive(Default)]
pub(super) struct Search {
    /// A look found nothing, and the reactor was offered a turn before the next.
    #[cfg(any(feature = "tokio", feature = "futures-io"))]
    pub(super) retried: bool,
    /// How many looks were put off.
    #[cfg(any(feature = "tokio", feature = "futures-io"))]
    pub(super) unheard: asynchronous::budget::Budget<asynchronous::budget::Loss>,
}

#[derive(Clone, Copy)]
pub(super) enum ReadMode {
    Normal,
    PastOutput,
    #[cfg(any(feature = "tokio", feature = "futures-io"))]
    WaitForAnswer,
}

/// A handshake between two calls of [`TlsStream::shake`].
#[derive(Default)]
pub(super) struct Shaking {
    /// The transport has stopped this, and it goes on. The engine is not asked again before
    /// that: a session that has ended has nothing to say but its last output, and once that is
    /// in our hands it only gives an error.
    step: Option<AfterSend>,
    pub(super) backoff: SignerPause,
    /// Input that was read, for [`Next::Input`].
    pub(super) storage: Vec<u8>,
}

pub(super) enum News<T, S> {
    Peer(T),
    Signer(S),
}
impl Shaking {
    /// A simultaneous signer result stays in the iterator across the verifier job.
    /// If peer input ends the handshake, dropping the iterator discards that result.
    pub(super) fn news<T, S>(peer: Option<T>, signed: Option<S>) -> AllNews<T, S> {
        AllNews { peer, signed }
    }
}

/// What came of the peer, and then what came of the signer.
pub(super) struct AllNews<T, S> {
    pub(super) peer: Option<T>,
    pub(super) signed: Option<S>,
}
impl<T, S> Iterator for AllNews<T, S> {
    type Item = News<T, S>;
    fn next(&mut self) -> Option<News<T, S>> {
        let peer = self.peer.take().map(News::Peer);
        peer.or_else(|| self.signed.take().map(News::Signer))
    }
}
impl<T, S> Drop for AllNews<T, S> {
    fn drop(&mut self) {
        // It can be an error of the application's making, and there is nobody to tell.
        if let Some(unheard) = self.signed.take() {
            straumr_base::panics::discard(unheard);
        }
    }
}

enum AfterSend {
    Done,
    Read,
    Again,
}

/// What a handshake goes on with.
pub(super) enum Next {
    Done,
    /// The output is out, and the engine may have more to say.
    Again,
    /// Something was read, or the peer's end. It is for the engine, by way of
    /// [`TlsStream::told`].
    Input(Accepted<Vec<u8>>),
    /// The signer works. Until it can go on there is only input to take in. Our output is left
    /// alone meanwhile: a server's flight would otherwise go out in two parts, and Nagle's
    /// algorithm could hold back the second for the first one's delayed ACK.
    Signer(Option<Readiness>),
}

impl<S> TlsStream<S> {
    /// Sends and flushes everything owed. What the transport has not taken stays, also if the
    /// call is given up and another one goes on. A failure is final, since a part of a record
    /// may be gone.
    pub(super) fn drain<P: Port<S>>(&mut self, port: &mut P) -> Result<(), Stop<P::Halt>> {
        self.output.check()?;
        loop {
            self.send_queued(port).map_err(|stop| self.not_sent(stop))?;
            if !self.say_goodbye()? {
                return Ok(());
            }
        }
    }

    /// A constructor returns a transport failure directly. Only an open stream keeps
    /// the failure and reports it to anyone listening for lost output.
    fn send_queued<P: Port<S>>(&mut self, port: &mut P) -> Result<(), Stop<P::Halt>> {
        loop {
            self.restock();
            if self.wire.drained() {
                if self.wire.flush_owed {
                    port.flush(&mut self.io)?;
                    self.wire.flush_owed = false;
                }
                return Ok(());
            }
            let n = port.write(&mut self.io, self.wire.pending())?;
            let n = straumr_base::Transfer::Write
                .check(self.wire.pending().len(), n)
                .map_err(|e| Stop::from(io::Error::from(e)))?;
            if n == 0 {
                return Err(io::Error::from(ErrorKind::WriteZero).into());
            }
            self.wire.advance(n);
            self.wire.flush_owed = true;
        }
    }

    pub(super) fn not_sent<H>(&mut self, stop: Stop<H>) -> Stop<H> {
        match stop {
            Stop::Failed(error) => self.fail_output(error.take()).into(),
            later => later,
        }
    }

    /// Sends what the engine queued about a failure, once. It goes behind any unsent suffix and
    /// never into the middle of a record. The failure stays what it was even if the peer
    /// has gone away.
    fn tell_peer<P: Port<S>>(&mut self, port: &mut P) {
        port.last_words();
        // Last words are best effort. Never replace the primary error.
        drop(self.send_queued(port));
    }

    /// Has `feed` give input to the engine, and tells the peer if there is something wrong
    /// with it.
    pub(super) fn told<P: Port<S>>(&mut self, port: &mut P, result: FeedResult) -> io::Result<()> {
        let usable = !self.output.is_set();
        let send = result
            .as_ref()
            .is_err_and(|failure| failure.pending == crate::tls::connection::Pending::Deliver);
        let fed = self.fed(result);
        if usable && send {
            self.tell_peer(port);
        }
        fed
    }

    /// The handshake ends with `error` instead of a signature of ours.
    pub(super) fn unsigned<P: Port<S>>(&mut self, port: &mut P, failure: StreamStop) -> io::Error {
        if failure.pending == crate::tls::connection::Pending::Deliver && !self.output.is_set() {
            self.tell_peer(port);
        }
        failure.error.into_io()
    }

    /// Reads once. If the output was lost, that is the failure as soon as the peer has nothing
    /// more to say, whatever the transport says of its end. If it only has nothing yet, a caller
    /// may wait for more.
    fn look<P: Port<S>>(&mut self, port: &mut P, buf: &mut [u8]) -> Result<usize, Stop<P::Halt>> {
        let read = port.read(&mut self.io, buf).and_then(|n| {
            straumr_base::Transfer::Read
                .check(buf.len(), n)
                .map_err(|e| Stop::from(io::Error::from(e)))
        });
        if matches!(read, Ok(n) if n > 0) {
            // The next look can find nothing for the same reasons as the first: Tokio holds
            // back a task that has read much in one poll, and forgets that a socket is readable
            // once a read did not fill its buffer.
            self.search = Search::default();
            return read;
        }
        let Some(lost) = self.lost_output().cloned() else {
            return read.map_err(|stop| match stop {
                Stop::Failed(error) => self.not_heard(error.take()).into(),
                later => later,
            });
        };
        let read = match read {
            Err(Stop::Later(halt)) if lost.is_waited_out() => return Err(Stop::Later(halt)),
            Err(Stop::Later(halt)) => match port.look_again(halt, &mut self.search) {
                Ok(halt) => return Err(Stop::Later(halt)),
                Err(halt) => Err(Stop::Later(halt)),
            },
            read => read,
        };
        // Before `read` is dropped, which can be an error of the caller's making.
        let ended = self.end_input(lost);
        drop(read);
        Err(ended.into())
    }

    /// The transport gives no more input. A timeout that a blocking one can go on after is no
    /// failure and does not get here. To an asynchronous one `Pending` is how it says that, so
    /// its timeout is the end of the connection, and is kept like that of a write.
    pub(super) fn not_heard(&mut self, error: io::Error) -> io::Error {
        self.end_input(Failure::terminal(error))
    }

    pub(super) fn receive<P: Port<S>>(&mut self, port: &mut P) -> Result<(), Stop<P::Halt>> {
        // Read may inspect all bytes or report bytes it did not write.
        // Never expose another connection's scratch space. Growing an engine
        // buffer also needs initialization, and a pending read must leave
        // no record allocation on an idle stream.
        let mut buf = [0; DRIVER_READ_CHUNK];
        let size = self.quiet.room();
        let n = self.look(port, &mut buf[..size])?;
        let result = self
            .quiet
            .accept(&buf[..n])
            .and_then(|input| input.feed(&mut self.conn));
        self.told(port, result)?;
        Ok(())
    }

    /// Hands decrypted bytes to `put`, which says how many it took. The destination has room.
    ///
    /// What is decrypted comes before any failure, and before the end. A read `sends` what is
    /// owed before it looks for input, and an answer that came of the input before it hands
    /// that out. If output is stuck it goes on with the input, or two peers that both write
    /// until neither has room would wait for each other for ever.
    pub(super) fn read_plain<P: Port<S>>(
        &mut self,
        port: &mut P,
        mode: ReadMode,
        put: impl FnOnce(&[u8]) -> usize,
    ) -> Result<Received, Stop<P::Halt>> {
        // A thread does not wait for room while there is something to hand out.
        let sends = !matches!(mode, ReadMode::PastOutput);
        let mut offers = !P::BLOCKS;
        loop {
            // After the end only the answer to it is a reader's business.
            let due = match self.input {
                Input::Open | Input::Draining | Input::Failed(_) => offers,
                Input::Answering => true,
                Input::Ended => false,
            };
            let stuck = if sends && due && self.output_owed() {
                self.drain(port).err()
            } else {
                None
            };
            // Whatever the read comes to: data, an end or a wait are no word of the loss.
            self.say_loss();
            if matches!(self.input, Input::Ended | Input::Answering) {
                #[cfg(any(feature = "tokio", feature = "futures-io"))]
                if matches!(mode, ReadMode::WaitForAnswer)
                    && let Some(Stop::Later(halt)) = stuck
                {
                    return Err(Stop::Later(halt));
                }
                if !P::BLOCKS {
                    self.input = Input::Ended;
                }
                return Ok(Received::End);
            }
            // A failure is kept, and comes after what is already decrypted.
            if let Some(Stop::Later(halt)) = stuck {
                port.no_room(halt);
            }
            if self.fill()? {
                return Ok(core::num::NonZeroUsize::new(self.hand_out(put))
                    .map_or(Received::EmptyBuffer, Received::Data));
            }
            if self.reached_end() {
                continue;
            }
            if sends && !offers {
                offers = true;
                continue;
            }
            // The transport may wait, and the peer for what it will never get. Whoever wants
            // to can still look past the output, and so does a caller that ends the wait by itself.
            if P::BLOCKS
                && sends
                && let Some(lost) = self.lost_output()
                && !lost.is_waited_out()
            {
                return Err(lost.error().into());
            }
            if let Some(news) = port.news_of_loss() {
                return Err(Stop::Later(news));
            }
            // Only here, when what the last input asked for has been dealt with, and it was
            // neither data nor the end. The answer to an end would be a second wait for room.
            if !self.output_owed() {
                port.may_wait();
            }
            port.turn().map_err(Stop::Later)?;
            match self.receive(port) {
                // What was authenticated before the failure comes first.
                Err(Stop::Failed(error)) if !matches!(self.fill(), Ok(true)) => {
                    return Err(Stop::Failed(error));
                }
                Ok(()) | Err(Stop::Failed(_)) => {}
                later => later?,
            }
        }
    }

    /// Accept at most `DRIVER_WRITE_CHUNK` plaintext bytes.
    /// Once the engine has accepted the bytes they are written, and the count is returned:
    /// never a reason to offer them again, and never the error of pushing their records out,
    /// since the peer may hold them already. That error is latched, and reported by the next
    /// write, flush or close, and by a read unless the peer had closed its side.
    pub(super) fn send<P: Port<S>>(
        &mut self,
        port: &mut P,
        data: &[u8],
    ) -> Result<usize, Stop<P::Halt>> {
        let n = data.len().min(DRIVER_WRITE_CHUNK);
        if n == 0 {
            self.writable()?;
            self.drain(port)?;
            return Ok(0);
        }
        self.submit(port, |conn| conn.send(&data[..n]))?;
        Ok(n)
    }

    /// A failure before acceptance is returned now. A later one is latched for
    /// the next call, since submitting the same record twice would duplicate it.
    pub(super) fn submit<P: Port<S>>(
        &mut self,
        port: &mut P,
        accept: impl FnOnce(&mut Connection) -> Result<(), Error>,
    ) -> Result<(), Stop<P::Halt>> {
        self.writable()?;
        self.drain(port)?;
        if let Err(error) = accept(&mut self.conn) {
            if error.disposition() == crate::tls::Disposition::Unchanged {
                return Err(error.into_io().into());
            }
            // The session has ended and queued its alert, so the stream is over as well.
            return self
                .told(port, Err(StreamStop::send(error)))
                .map_err(Stop::from);
        }
        drop(self.drain(port));
        Ok(())
    }

    /// Nothing more is written, and what was goes out with our close_notify behind it.
    pub(super) fn finish<P: Port<S>>(&mut self, port: &mut P) -> Result<(), Stop<P::Halt>> {
        self.output.check()?;
        self.ask_goodbye();
        self.drain(port)
    }

    /// One step of the handshake: what the engine asks for, or the rest of that if the
    /// transport has stopped it before.
    pub(super) fn shake<P: Port<S>>(
        &mut self,
        port: &mut P,
        shaking: &mut Shaking,
    ) -> Result<Next, Stop<P::Halt>> {
        let step = match shaking.step.take() {
            Some(step) => step,
            None => match self.conn.drive_stream() {
                Ok(Step::WantSigner(readiness)) => return Ok(Next::Signer(readiness)),
                Ok(Step::Complete) => AfterSend::Done,
                Ok(Step::WantRead) => AfterSend::Read,
                Ok(Step::WantWrite) => AfterSend::Again,
                Err(error) => return Err(self.unsigned(port, error).into()),
            },
        };
        let next = self.exchange(port, &step, &mut shaking.storage);
        if matches!(next, Err(Stop::Later(_))) {
            shaking.step = Some(step);
        }
        next
    }

    /// Sends what is there, and reads once that is out. An asynchronous one also reads if it
    /// cannot leave yet: on a small duplex transport both writes can be pending. CCS and
    /// post-handshake tickets can cross other flights, and the peer can be waiting for just
    /// that, all the more if its verifier blocks as well.
    fn exchange<P: Port<S>>(
        &mut self,
        port: &mut P,
        step: &AfterSend,
        storage: &mut Vec<u8>,
    ) -> Result<Next, Stop<P::Halt>> {
        match self.send_queued(port) {
            Ok(()) => match step {
                AfterSend::Done => return Ok(Next::Done),
                AfterSend::Again => return Ok(Next::Again),
                AfterSend::Read => {}
            },
            // If the peer has closed, reading cannot help, and only the output can still make
            // progress.
            Err(Stop::Later(_)) if !P::BLOCKS && !self.conn.received_close_notify() => {}
            Err(Stop::Failed(error)) => return Err(failure::opening(error.take()).into()),
            Err(stop) => return Err(stop),
        }
        storage.resize(self.quiet.room(), 0);
        let n = self.look(port, storage)?;
        storage.truncate(n);
        let accepted = self
            .quiet
            .accept(core::mem::take(storage))
            .map_err(|failure| self.fail(failure.error))?;
        Ok(Next::Input(accepted))
    }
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
pub(super) struct WireQueue {
    pub(super) flush_owed: bool,
    buf: Vec<u8>,
    written: usize,
}

impl WireQueue {
    /// Whether every queued byte reached the transport.
    pub(super) fn drained(&self) -> bool {
        self.written == self.buf.len()
    }
    /// The bytes the transport has not taken yet.
    pub(super) fn pending(&self) -> &[u8] {
        &self.buf[self.written..]
    }
    pub(super) fn advance(&mut self, n: usize) {
        self.written += n;
        if self.drained() {
            *self = Self::default();
        }
    }
    /// Takes what the engine queued. An unspent suffix stays first, with the new records
    /// appended behind it.
    pub(super) fn refill(&mut self, conn: &mut Connection) {
        conn.pop_into(&mut self.buf);
        if self.buf.is_empty() {
            // It can have room all the same, from an earlier driver of this session.
            self.buf = Vec::new();
        }
    }
}
