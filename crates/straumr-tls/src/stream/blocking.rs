//! The driver over `Read` and `Write`. What stops a call goes to the caller, who can make it
//! again.
use super::drive::{BlockingReadMode, Next, Port, Search, Shaking, Stop};
use super::*;
use std::io::{Read, Write};
use straumr_time::{BoundedIo, news_of_loss, without_waiting};
use straumr_time::{Clock, SystemClock};

/// A transport that keeps the thread waiting, or says `WouldBlock`.
#[derive(Default)]
pub(super) struct Blocking {
    /// Why there was no room, while no call may wait. It is the first such error, which a
    /// driver above may know by its mark.
    stuck: Option<io::Error>,
}

/// The transport keeps the time across interruptions: see [`TlsStream`].
fn uninterrupted<T>(mut call: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    loop {
        match call() {
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            result => return result,
        }
    }
}

impl Blocking {
    /// A deferred call can resume just like a write that found no room.
    fn output<T>(&self, call: impl FnMut() -> io::Result<T>) -> Result<T, Stop<io::Error>> {
        let result = match &self.stuck {
            None => uninterrupted(call),
            Some(no_room) => match without_waiting(no_room, || uninterrupted(call)) {
                Some(result) => result,
                // It would wait once more, and there was no room just now.
                None => return Err(Stop::Later(ErrorKind::WouldBlock.into())),
            },
        };
        result.map_err(|error| match error.kind() {
            ErrorKind::WouldBlock => Stop::Later(unmistaken(error)),
            _ if straumr_time::is_deferred(&error) => Stop::Later(error),
            _ => Stop::Failed(error),
        })
    }
}

impl<S: Read + Write> Port<S> for Blocking {
    type Halt = io::Error;
    const BLOCKS: bool = true;
    type ReadMode = BlockingReadMode;

    fn read(&mut self, io: &mut S, buf: &mut [u8]) -> Result<usize, Stop<io::Error>> {
        let mut read = || uninterrupted(|| io.read(buf));
        let result = match self.stuck.take() {
            None => read(),
            Some(no_room) => match without_waiting(&no_room, &mut read) {
                Some(result) => {
                    self.stuck = Some(no_room);
                    result
                }
                // Nobody has looked for input, so want of room is all there is to say.
                None => return Err(Stop::Later(no_room)),
            },
        };
        result.map_err(|error| match error.kind() {
            kind if straumr_time::terminal_timeout(kind).is_some() => {
                Stop::Later(unmistaken(error))
            }
            _ if straumr_time::is_deferred(&error) => Stop::Later(error),
            _ => Stop::Failed(error),
        })
    }
    fn write(&mut self, io: &mut S, buf: &[u8]) -> Result<usize, Stop<io::Error>> {
        self.output(|| io.write(buf))
    }
    fn flush(&mut self, io: &mut S) -> Result<(), Stop<io::Error>> {
        self.output(|| io.flush())
    }

    fn no_room(&mut self, error: io::Error) {
        self.stuck.get_or_insert(error);
    }
    fn may_wait(&mut self) {
        self.stuck = None;
    }
    fn turn(&mut self) -> Result<(), io::Error> {
        Ok(())
    }
    fn news_of_loss(&self) -> Option<io::Error> {
        news_of_loss()
    }
    // A deferred look gives no reason to end input after output was lost.
    fn look_again(&mut self, halt: &io::Error, _: &mut Search) -> Option<io::Error> {
        straumr_time::is_deferred(halt).then(straumr_time::deferred)
    }
    fn last_words(&mut self) {}
}

fn settle<T>(result: Result<T, Stop<io::Error>>) -> io::Result<T> {
    result.map_err(|(Stop::Later(error) | Stop::Failed(error))| error)
}

/// Waits for a signer and for input: see [`TlsStream::new_awaiting`].
type Wait<'a, S> =
    dyn FnMut(&mut S, &SignerWait<'_>, Option<SignerInput<'_>>) -> io::Result<Awaited> + 'a;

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
    ///
    /// A single read may also contain application data and a fatal error after
    /// the last handshake message. In that case construction fails and drops
    /// the data. Only a successfully constructed stream can deliver buffered data.
    pub fn new(io: S, conn: Connection) -> io::Result<Self> {
        Self::new_awaiting(io, conn, |_, signer, _| {
            let signer = match signer {
                SignerWait::Descriptor(readiness) => readiness.wait(),
                SignerWait::Pause(length) => {
                    // real-time: the signer is a device, and this is how often to ask it.
                    std::thread::sleep(*length);
                    Ok(())
                }
            };
            Ok(signer.into())
        })
    }

    /// [`new`](Self::new) for a signer that can take its time, such as a device whose owner
    /// has to touch it. While it works, `wait` is called with the transport to wait for it
    /// and for the peer at once.
    ///
    /// The optional slot is for one read with [`SignerInput::read_with`]. If a read of the transport would not wait, `wait` reads
    /// into it, and the handshake ends if the peer has given up. The
    /// operation of the signer is dropped then. A peer that sends much before it has our
    /// signature is not listened to for ever: when the slot is absent nothing is to be read,
    /// and only the signer is waited for.
    ///
    /// `wait` alone knows what else ends the handshake, such as a deadline or a stop, and
    /// has to look for that in every call. No timeout of the transport applies here. An
    /// error of it ends the handshake as one of a read does. It may return early, with
    /// nothing found.
    ///
    /// If both are there it can report both. A `wait` that reports one of them should not
    /// prefer a signer whose descriptor is always ready.
    ///
    /// A single read may also contain application data and a fatal error after
    /// the last handshake message. In that case construction fails and drops
    /// the data. Only a successfully constructed stream can deliver buffered data.
    pub fn new_awaiting(
        io: S,
        conn: Connection,
        wait: impl FnMut(&mut S, &SignerWait<'_>, Option<SignerInput<'_>>) -> io::Result<Awaited>,
    ) -> io::Result<Self> {
        Self::new_awaiting_on(io, conn, &SystemClock, wait)
    }
    /// [`Self::new_awaiting`] with the clock for the signer's retry schedule.
    pub fn new_awaiting_on(
        io: S,
        conn: Connection,
        clock: &dyn Clock,
        mut wait: impl FnMut(&mut S, &SignerWait<'_>, Option<SignerInput<'_>>) -> io::Result<Awaited>,
    ) -> io::Result<Self> {
        let mut stream = Self::start(io, conn);
        match stream.shake_hands(clock, &mut wait) {
            Ok(()) => Ok(stream),
            Err(error) => Err(stream.never_opened(error)),
        }
    }
    fn shake_hands(&mut self, clock: &dyn Clock, wait: &mut Wait<'_, S>) -> io::Result<()> {
        let mut port = Blocking::default();
        let mut shaking = Shaking::default();

        loop {
            match settle(self.shake(&mut port, &mut shaking))? {
                Next::Done => return Ok(()),
                Next::Again => {}
                Next::Input(input) => {
                    let result;
                    (shaking.storage, result) = input.complete(&mut self.conn);
                    self.told(&mut port, result)?;
                }
                Next::Signer(readiness) => {
                    let storage = &mut shaking.storage;
                    if let Err(error) = self.await_signer(
                        &mut port,
                        &signing::Schedule::new(readiness, &mut shaking.backoff, clock),
                        clock,
                        wait,
                        storage,
                    )? {
                        let error = self.signer_lost(error);
                        return Err(self.unsigned(&mut port, StreamStop::send(error)));
                    }
                }
            }
        }
    }
    /// Waits until the signer can go on, or for the error of not being able to. Fails
    /// if the handshake is over first.
    fn await_signer(
        &mut self,
        port: &mut Blocking,
        schedule: &signing::Schedule,
        clock: &dyn Clock,
        wait: &mut Wait<'_, S>,
        storage: &mut Vec<u8>,
    ) -> io::Result<io::Result<()>> {
        // What was read before is nothing to whoever waits.
        storage.clear();
        storage.resize(DRIVER_READ_CHUNK, 0);
        // Input ends a wait early, and is no reason to ask the signer again.
        loop {
            let signer = schedule.remaining(clock);
            let room = self.signer_room();
            let mut filled = None;
            let slot = (room != 0).then_some(SignerInput {
                buf: &mut storage[..room],
                filled: &mut filled,
            });
            let awaited = match wait(&mut self.io, &signer, slot) {
                Ok(awaited) => awaited,
                // It has not looked yet whether the handshake may go on.
                Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                Err(error) => return Err(self.not_heard(error)),
            };
            let signed = match awaited {
                Awaited::Failed(e) => Some(Err(e)),
                Awaited::Ready => Some(Ok(())),
                Awaited::Waiting => None,
            };
            for news in Shaking::news(filled, signed) {
                match news {
                    drive::News::Peer(n) => {
                        let result = Accepted::new(&storage[..n]).feed(&mut self.conn);
                        self.told(port, result)?;
                    }
                    drive::News::Signer(result) => return Ok(result),
                }
            }
            if matches!(schedule.remaining(clock), SignerWait::Pause(d) if d.is_zero()) {
                return Ok(Ok(()));
            }
        }
    }
    /// One call of an open stream.
    fn call<T>(
        &mut self,
        call: impl FnOnce(&mut Self, &mut Blocking) -> Result<T, Stop<io::Error>>,
    ) -> io::Result<T> {
        self.unless_it_panics(|s| settle(call(s, &mut Blocking::default())))
    }
    fn read_into(&mut self, out: &mut [u8], mode: BlockingReadMode) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        self.call(|s, port| {
            s.read_plain(port, mode, |plain| {
                let n = out.len().min(plain.len());
                out[..n].copy_from_slice(&plain[..n]);
                n
            })
        })
    }
    /// Ask the peer for new keys and change our own. Taken like a write: a
    /// [`WouldBlock`](ErrorKind::WouldBlock) means that earlier output is in
    /// the way and nothing was asked. Once this succeeds, one update is on its
    /// way, and a failure to send it is reported by the next write or flush. In TLS 1.2 there
    /// is none, and it fails with [`InappropriateState`](Error::InappropriateState).
    pub fn request_key_update(&mut self) -> io::Result<()> {
        self.call(|s, port| s.submit(port, Connection::request_key_update))
    }
    /// Shut down the write side. Reading remaining peer records is still
    /// possible, also if the transport cannot deliver the goodbye. If TLS itself
    /// cannot seal it, the session has failed and only already decrypted data
    /// can still be read. After a [`WouldBlock`](ErrorKind::WouldBlock)
    /// nothing more can be written, and another call goes on.
    pub fn close(&mut self) -> io::Result<()> {
        self.call(Self::finish)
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
        self.read_into(out, BlockingReadMode::PastOutput)
    }
}
impl<S: Read + Write> Write for TlsStream<S> {
    fn flush(&mut self) -> io::Result<()> {
        self.call(|s, port| {
            // With this a flush that finds no room is owed until it is done, by whichever call
            // sends next.
            s.flush_owed = true;
            s.drain(port)
        })
    }
    /// Once the engine has accepted the bytes they are written: the count
    /// is returned even when pushing their records to the transport then
    /// fails, since the peer may already hold them. That failure is
    /// latched and reported by the next write, flush or close, and by a read
    /// unless the peer had closed its side.
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.call(|s, port| s.send(port, buf))
    }
}
impl<S: Read + Write> Read for TlsStream<S> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        self.read_into(out, BlockingReadMode::Normal)
    }
}
/// It waits nowhere but in its transport.
impl<S: BoundedIo> BoundedIo for TlsStream<S> {
    fn bounded(&self) -> bool {
        self.io.bounded()
    }
}
