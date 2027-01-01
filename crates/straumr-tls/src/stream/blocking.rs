//! The driver over `Read` and `Write`. What stops a call goes to the caller, who can make it
//! again.
use super::drive::{Next, Port, ReadMode, Search, Shaking, Stop};
use super::*;
use std::io::{Read, Write};
use straumr_base::panics::{Contained, discard};
use straumr_base::time::Clock;
use straumr_host::SystemClock;
use straumr_host::stream::{
    AfterRead, AfterWrite, BoundedIo, after_read, after_write, news_of_loss, without_waiting,
};

/// A transport that keeps the thread waiting, or says `WouldBlock`.
#[derive(Default)]
pub(super) struct Blocking {
    /// Why there was no room, while no call may wait. It is the first such error, which a
    /// driver above may know by its mark. A call that was put off since then takes its place, and
    /// ends the read.
    stuck: Option<Pause>,
}

pub(super) struct Pause {
    needs: Needs,
    reason: drive::Reason,
}

/// Makes a read again for as long as it is interrupted. Nothing counts that: a signal can have cut
/// a wait short, which nobody can tell from here, and that many of them is no failure of a
/// silent peer. The transport keeps the time across it: see [`TlsStream`].
fn reading(mut call: impl FnMut() -> io::Result<usize>) -> Result<usize, Stop<Pause>> {
    loop {
        let reason = match call() {
            Ok(n) => return Ok(n),
            Err(error) => error,
        };
        let needs = match after_read(&reason) {
            AfterRead::Interrupted => {
                discard(reason);
                continue;
            }
            AfterRead::NotReady => Needs::Input,
            AfterRead::Deferred => Needs::Retry,
            AfterRead::Recalled => Needs::Recalled,
            AfterRead::NewsOfLoss => Needs::Loss,
            AfterRead::Final => return Err(reason.into()),
        };
        return Err(Stop::Later(Pause {
            needs,
            reason: reason.into(),
        }));
    }
}

/// As [`reading`] for a write or a flush.
fn writing<T>(mut call: impl FnMut() -> io::Result<T>) -> Result<T, Stop<Pause>> {
    loop {
        let reason = match call() {
            Ok(done) => return Ok(done),
            Err(error) => error,
        };
        let needs = match after_write(&reason) {
            AfterWrite::Interrupted => {
                discard(reason);
                continue;
            }
            AfterWrite::NoRoom => Needs::Room,
            AfterWrite::Deferred => Needs::Retry,
            AfterWrite::Final => return Err(reason.into()),
        };
        return Err(Stop::Later(Pause {
            needs,
            reason: reason.into(),
        }));
    }
}

impl Blocking {
    /// A deferred call can resume just like a write that found no room.
    fn output<T>(&self, call: impl FnMut() -> io::Result<T>) -> Result<T, Stop<Pause>> {
        match &self.stuck {
            None => writing(call),
            Some(no_room) => {
                without_waiting(&no_room.reason, || writing(call)).unwrap_or_else(|| {
                    // It would wait once more, and there was no room just now.
                    Err(Stop::Later(Pause {
                        needs: Needs::Room,
                        reason: io::Error::from(ErrorKind::WouldBlock).into(),
                    }))
                })
            }
        }
    }
}

impl<S: Read + Write> Port<S> for Blocking {
    type Halt = Pause;
    const BLOCKS: bool = true;

    fn read(&mut self, io: &mut S, buf: &mut [u8]) -> Result<usize, Stop<Pause>> {
        let mut read = || reading(|| io.read(buf));
        let result = match self.stuck.take() {
            None => read(),
            Some(no_room) => match without_waiting(&no_room.reason, &mut read) {
                Some(result) => {
                    self.stuck = Some(no_room);
                    result
                }
                // Nobody has looked for input, so want of room is all there is to say.
                None => return Err(Stop::Later(no_room)),
            },
        };
        result.map_err(|stop| match stop {
            Stop::Later(Pause {
                needs: Needs::Input,
                reason,
            }) if self.stuck.is_some() => Stop::Later(Pause {
                needs: Needs::Either,
                reason,
            }),
            other => other,
        })
    }
    fn write(&mut self, io: &mut S, buf: &[u8]) -> Result<usize, Stop<Pause>> {
        self.output(|| io.write(buf))
    }
    fn flush(&mut self, io: &mut S) -> Result<(), Stop<Pause>> {
        self.output(|| io.flush())
    }

    fn no_room(&mut self, error: Pause) {
        match error.needs {
            Needs::Retry | Needs::Recalled | Needs::Loss => self.stuck = Some(error),
            Needs::Input | Needs::Room | Needs::Either => {
                self.stuck.get_or_insert(error);
            }
        }
    }
    fn may_wait(&mut self) {
        self.stuck = None;
    }
    fn turn(&mut self) -> Result<(), Pause> {
        Ok(())
    }
    fn news_of_loss(&self) -> Option<Pause> {
        news_of_loss().map(|reason| Pause {
            needs: Needs::Loss,
            reason: reason.into(),
        })
    }
    // Only a look that found nothing is a reason to end the input after output was lost.
    fn look_again(&mut self, halt: Pause, _: &mut Search) -> Result<Pause, Pause> {
        match halt.needs {
            Needs::Retry | Needs::Recalled | Needs::Loss => Ok(halt),
            Needs::Input | Needs::Room | Needs::Either => Err(halt),
        }
    }
    fn last_words(&mut self) {}
}

fn settle<T>(result: Result<T, Stop<Pause>>) -> io::Result<T> {
    result.map_err(|stop| match stop {
        Stop::Later(p) => failure::opening(p.reason.take()),
        Stop::Failed(error) => error.take(),
    })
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
    /// call, with the timeouts of a `straumr_host::socket::TimedSocket` or a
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
    // An arbitrary Read + Write has no pollable handle. Even a socket
    // owner may have its own clock, drain and eviction events to poll
    // alongside readability, so new_awaiting_on gives it the whole wait.
    pub fn new(io: S, conn: Connection) -> Result<Self, StreamError> {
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
    /// error from `read_with` retains transport provenance. An error of the
    /// wait itself is [`StreamFailure::Wait`]. The callback may return early, with
    /// nothing found.
    ///
    /// If both are there it can report both. A `wait` that reports one of them should not
    /// prefer a signer whose descriptor is always ready.
    ///
    /// `wait` uses the transport, so it is a part of this call and within the bounds of whoever makes
    /// that. What it does with another stream it does within `straumr_host::stream::apart`. The signer
    /// itself, the verifier and the key log run apart already.
    ///
    /// A single read may also contain application data and a fatal error after
    /// the last handshake message. In that case construction fails and drops
    /// the data. Only a successfully constructed stream can deliver buffered data.
    pub fn new_awaiting(
        io: S,
        conn: Connection,
        wait: impl FnMut(&mut S, &SignerWait<'_>, Option<SignerInput<'_>>) -> io::Result<Awaited>,
    ) -> Result<Self, StreamError> {
        Self::new_awaiting_on(io, conn, &SystemClock, wait)
    }
    /// [`Self::new_awaiting`] with the clock for the signer's retry schedule.
    pub fn new_awaiting_on(
        io: S,
        conn: Connection,
        clock: &dyn Clock,
        wait: impl FnMut(&mut S, &SignerWait<'_>, Option<SignerInput<'_>>) -> io::Result<Awaited>,
    ) -> Result<Self, StreamError> {
        // Its calls are a part of this one. What it owns is the application's, and goes apart.
        let mut wait = Contained::new(wait);
        let mut stream = Self::start(io, conn);
        match stream.shake_hands(clock, &mut *wait) {
            Ok(()) => Ok(stream),
            Err(error) => Err(StreamError(stream.never_opened(error))),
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
                        wait,
                        storage,
                    )? {
                        let error = self.signer_lost(error);
                        return Err(self.unsigned(&mut port, error));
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
        schedule: &signing::Schedule<'_>,
        wait: &mut Wait<'_, S>,
        storage: &mut Vec<u8>,
    ) -> io::Result<io::Result<()>> {
        // What was read before is nothing to whoever waits.
        storage.clear();
        storage.resize(DRIVER_READ_CHUNK, 0);
        // Input ends a wait early, and is no reason to ask the signer again.
        loop {
            let signer = schedule.remaining()?;
            let room = self.signer_room();
            let mut filled = None;
            let slot = SignerInput::new(&mut storage[..room], &mut filled);
            let mut looked = true;
            let awaited = match wait(&mut self.io, &signer, slot) {
                Ok(awaited) => awaited,
                // It has not looked yet whether the handshake may go on. What it has read
                // before that is taken in all the same.
                Err(error) if error.kind() == ErrorKind::Interrupted => {
                    discard(error);
                    looked = false;
                    Awaited::Waiting
                }
                Err(error) if transport_error(&error).is_some() => return Err(error),
                Err(error) => return Err(failure::wait(error)),
            };
            let signed = match awaited {
                Awaited::Failed(e) => Some(Err(e.into_io())),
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
            if looked && matches!(schedule.remaining()?, SignerWait::Pause(d) if d.is_zero()) {
                return Ok(Ok(()));
            }
        }
    }
    /// One call of an open stream.
    fn call<T>(
        &mut self,
        call: impl FnOnce(&mut Self, &mut Blocking) -> Result<T, Stop<Pause>>,
    ) -> Attempt<T> {
        self.unless_it_panics(|s| {
            // Drop the port and any earlier pause while the answer is still guarded.
            let result = call(s, &mut Blocking::default());
            match result {
                Ok(t) => Attempt::Done(t),
                Err(Stop::Later(Pause { needs, reason })) => Attempt::Later {
                    needs,
                    reason: reason.take().into(),
                },
                Err(Stop::Failed(e)) => Attempt::Failed(StreamError(e.take())),
            }
        })
    }
    fn read_into(
        &mut self,
        port: &mut Blocking,
        out: &mut [u8],
        mode: ReadMode,
    ) -> Result<Received, Stop<Pause>> {
        if out.is_empty() {
            return Ok(Received::EmptyBuffer);
        }
        self.read_plain(port, mode, |plain| {
            let n = out.len().min(plain.len());
            out[..n].copy_from_slice(&plain[..n]);
            n
        })
    }
    pub fn try_read(&mut self, out: &mut [u8]) -> Attempt<Received> {
        self.call(|s, port| s.read_into(port, out, ReadMode::Normal))
    }
    /// Read without sending outstanding records. Requires a nonwaiting
    /// transport, as described by [`Self::read_past_output`].
    pub fn try_read_past_output(&mut self, out: &mut [u8]) -> Attempt<Received> {
        self.call(|s, port| s.read_into(port, out, ReadMode::PastOutput))
    }
    pub fn try_write(&mut self, buf: &[u8]) -> Attempt<usize> {
        self.call(|s, port| s.send(port, buf))
    }
    pub fn try_flush(&mut self) -> Attempt<()> {
        self.call(|s, port| {
            s.wire.flush_owed = true;
            s.drain(port)
        })
    }
    pub fn try_close(&mut self) -> Attempt<()> {
        self.call(Self::finish)
    }
    pub fn try_request_key_update(&mut self) -> Attempt<()> {
        self.call(|s, port| s.submit(port, Connection::request_key_update))
    }
    /// Read and offer outstanding output on a transport configured never to wait. A read that
    /// was [recalled](Needs::Recalled) or [put off](Needs::Retry) returns before anything is sent.
    pub fn read_immediate(&mut self, out: &mut [u8]) -> Attempt<Received> {
        self.call(|s, port| {
            let read = s.read_into(port, out, ReadMode::PastOutput);
            if matches!(
                read,
                Err(Stop::Later(Pause {
                    needs: Needs::Recalled | Needs::Retry,
                    ..
                }))
            ) || out.is_empty()
                || !s.output_owed()
            {
                return read;
            }
            s.wire.flush_owed = true;
            let flush = s.drain(port);
            let Err(Stop::Later(
                mut pause @ Pause {
                    needs: Needs::Input,
                    ..
                },
            )) = read
            else {
                return read;
            };
            match flush {
                Err(Stop::Failed(_)) => s.read_into(port, out, ReadMode::PastOutput),
                Err(Stop::Later(Pause {
                    needs: Needs::Room, ..
                })) => {
                    pause.needs = Needs::Either;
                    Err(Stop::Later(pause))
                }
                Err(Stop::Later(other)) => Err(Stop::Later(other)),
                Ok(()) => Err(Stop::Later(pause)),
            }
        })
    }
    /// Ask the peer for new keys and change our own. Taken like a write: a
    /// [`WouldBlock`](ErrorKind::WouldBlock) means that earlier output is in
    /// the way and nothing was asked. Once this succeeds, one update is on its
    /// way, and a failure to send it is reported by the next write or flush. In TLS 1.2 there
    /// is none, and it fails with [`InappropriateState`](Error::InappropriateState).
    pub fn request_key_update(&mut self) -> io::Result<()> {
        self.try_request_key_update().into_io()
    }
    /// Shut down the write side. Reading remaining peer records is still
    /// possible, also if the transport cannot deliver the goodbye. If TLS itself
    /// cannot seal it, the session has failed and only already decrypted data
    /// can still be read. After a [`WouldBlock`](ErrorKind::WouldBlock)
    /// nothing more can be written, and another call goes on.
    pub fn close(&mut self) -> io::Result<()> {
        self.try_close().into_io()
    }

    /// As [`read`](Read::read), over a transport that never waits, although
    /// output is [owed](Self::output_owed) that cannot be sent now. A read
    /// sends first, so two peers that both write until neither has room would
    /// wait for each other for ever. This is the way out.
    ///
    /// Over a `straumr_host::socket::TimedSocket` a plain read does that by itself, once
    /// there was no room in time.
    ///
    /// A transport that waits for input would do so while the peer waits for
    /// the rest of a record. One that sends something of its own before it
    /// reads, like another blocking `TlsStream`, is no better off than before.
    ///
    /// It also gets what the peer sent before it closed, once the output has
    /// [failed](TlsStream#errors-and-going-on-after-one).
    pub fn read_past_output(&mut self, out: &mut [u8]) -> io::Result<usize> {
        self.try_read_past_output(out)
            .into_io()
            .map(Received::count)
    }
}
impl<S: Read + Write> Write for TlsStream<S> {
    fn flush(&mut self) -> io::Result<()> {
        self.try_flush().into_io()
    }
    /// Once the engine has accepted the bytes they are written: the count
    /// is returned even when pushing their records to the transport then
    /// fails, since the peer may already hold them. That failure is
    /// latched and reported by the next write, flush or close, and by a read
    /// unless the peer had closed its side.
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.try_write(buf).into_io()
    }
}
impl<S: Read + Write> Read for TlsStream<S> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        self.try_read(out).into_io().map(Received::count)
    }
}
/// It waits nowhere but in its transport.
impl<S: BoundedIo> BoundedIo for TlsStream<S> {
    fn bounded(&self) -> bool {
        self.io.bounded()
    }
}

impl<S: straumr_host::stream::Punctual> straumr_host::stream::Punctual for TlsStream<S> {
    fn say_goodbye(&mut self, confirmation: straumr_host::stream::Confirmation) -> io::Result<()> {
        self.close()?;
        self.io.say_goodbye(confirmation)
    }
    fn shut_output(&self) -> io::Result<straumr_host::stream::WriteEnd> {
        self.io.shut_output()
    }
    fn discard(&mut self, chunk: &mut [u8]) -> io::Result<usize> {
        self.io.discard(chunk)
    }
}
