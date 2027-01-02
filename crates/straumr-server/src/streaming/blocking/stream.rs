use super::*;
/// An upgraded connection, on TCP, TLS or a Unix socket. It keeps its
/// admission slot until it is dropped, also on another thread.
///
/// A blocking WebSocket over it keeps to its timers without any timeout of the stream, as long
/// as the session is not parked. Its `shutdown()` ends both. It automatically
/// hears why the peer has left although a write has failed.
///
/// When the server stops, one read of a session that took over returns
/// [`ErrorKind::TimedOut`] early, which [`straumr_host::stream::after_read`] tells from a timeout: there
/// may be input. Look at [`ContextInfo::stop`] after a
/// timeout and say goodbye: later reads and writes work until the drain time
/// ends. A parked session gets [`Event::Stopping`] for that, and its reads
/// return [`ErrorKind::WouldBlock`] at once when nothing has arrived or the
/// attempt was interrupted. After an interruption the server arranges a
/// retry even if the socket never signals readiness again.
///
/// Writes, flushes and the close of a parked session do not wait either, up to
/// a limit. What there is no room for is sent by the server: see [`Session`].
/// Until then only the first read of each call is let through. The next ones
/// say [`ErrorKind::WouldBlock`], and the session is called again. A panic
/// loses what is not out yet. On another thread than that of the call a write
/// waits for the peer as usual.
///
/// A read, write, flush or close that returns `WouldBlock` has run out of time and
/// can be tried again. Such a write has taken nothing. A connection that
/// is over, by `connection_timeout` for one, returns
/// [`ErrorKind::ConnectionAborted`] or what the system says. It is over as
/// well if a parked session missed its write deadline. Over TLS a write
/// returns what was taken, though the rest of it may have found no room in time. That goes out
/// before anything else, with the next write, flush, read or close. Only [`close`](Self::close)
/// waits for TLS itself, for the write timeout, whatever timers a WebSocket has. If that time
/// runs out, the connection is over. A parked session is not called
/// again after its connection is over, nor after a write that had no time left to begin with,
/// whatever it returns, and wherever its stream is by then.
///
/// Dropping it closes the socket without a TLS close_notify. Call
/// [`close`](Self::close) first.
pub struct Stream {
    pub(super) link: Link<Transport>,
    pub(super) pace: crate::pace::Pace,
    pub(super) read_timeout: straumr_base::time::Timeout,
    pub(super) told: bool,
    pub(super) read_slice: Duration,
    pub(super) waits: TransportWaits,
}
impl Stream {
    pub(super) fn new(link: Link<Transport>, limits: crate::tuning::StreamTimeouts) -> Self {
        Self {
            read_slice: link.io.read_slice(),
            link,
            pace: crate::pace::Pace::new(limits.write),
            read_timeout: limits.read,
            told: false,
            waits: TransportWaits::default(),
        }
    }
    /// That of a parked session, whose reads never wait for input.
    pub(super) fn outbox(&self) -> Option<Arc<Outbox>> {
        self.link.stream.outbox()
    }
    pub(super) fn is_parked(&self) -> bool {
        self.link.stream.is_queued()
    }
    /// Bound every later read. The default is a day, and [`straumr_base::time::Timeout::Off`] is
    /// no limit. With zero it only looks for input. A parked session's reads wait for nothing to arrive, so this
    /// is not for them.
    pub fn set_read_timeout(&mut self, timeout: straumr_base::time::Timeout) {
        self.read_timeout = timeout;
    }
    /// Bound the wait per 16 KiB across writes, flushes and close. It begins anew for a client
    /// that has taken all that was written. A takeover
    /// gets [`ErrorKind::WouldBlock`] on expiry and may retry. A parked session
    /// ends instead. Already queued output keeps its allowance. The default
    /// is `transport.write_timeout`. Returns any error updating TCP.
    pub fn try_set_write_timeout(
        &mut self,
        timeout: straumr_base::time::Timeout,
    ) -> io::Result<()> {
        self.link.io.write_policy(timeout)?;
        self.pace.set_timeout(timeout);
        if let Some(outbox) = self.outbox() {
            outbox.set_timeout(timeout);
        }
        Ok(())
    }
    /// End the write side, with close_notify on TLS. Reading remains possible.
    pub fn close(&mut self) -> io::Result<()> {
        self.paced(|s, timeout| match s.outbox() {
            Some(outbox) => s.output(&outbox, |stream, left| {
                crate::time::attempt(stream.finish_writing(left))
            }),
            None => s.put_out(timeout, || s.link.finish_at_once()),
        })
    }
    /// A read or a write of one that is not parked.
    pub(super) fn call(&self) -> Taken<'_> {
        let clock = self.link.io.clock().clone();
        Taken {
            waits: &self.waits,
            socket: self.link.stream.endpoint(),
            slice: crate::clock::look(&*clock).capped(self.read_slice),
            clock,
        }
    }
    /// Carry the time spent across short writes, excluding the application's
    /// time between calls. A zero setting explicitly asks for a single look.
    pub(super) fn paced<T>(
        &mut self,
        op: impl FnOnce(&Self, straumr_base::time::Timeout) -> io::Result<T>,
    ) -> io::Result<T> {
        self.pace.settle(|| (&self.link.stream).has_left());
        let now = self.link.now();
        self.pace.watch(true, now);
        let left = self
            .pace
            .end()
            .left(now)
            .unwrap_or(straumr_base::time::Remaining::For(
                std::time::Duration::ZERO,
            ))
            .timeout();
        let done = if left.is_zero()
            && !self.pace.timeout().is_zero()
            && !self.is_parked()
            && !self.waits.suspended()
        {
            Err(self.waits.no_room())
        } else {
            op(self, left)
        };
        self.pace.watch(false, self.link.now());
        // A takeover owns retry after an observed timeout.
        if let Err(error) = &done
            && !self.waits.suspended()
        {
            use straumr_host::stream::AfterWrite;
            match straumr_host::stream::after_write(error) {
                AfterWrite::NoRoom => self.pace.renew(),
                AfterWrite::Interrupted | AfterWrite::Deferred | AfterWrite::Final => {}
            }
        }
        done
    }
    pub(super) fn put_out<T>(
        &self,
        timeout: straumr_base::time::Timeout,
        mut op: impl FnMut() -> Transfer<Option<T>>,
    ) -> io::Result<T> {
        self.call().write(
            timeout,
            || Ok(self.link.io.end()?),
            || Ok(op()?.map_or(Attempt::Later(PollFlags::OUT), Attempt::Done)),
        )
    }
    /// That of a parked session. What it has sent counts, however late it is.
    fn output<T>(
        &self,
        outbox: &Outbox,
        mut op: impl FnMut(
            &mut &Transport,
            crate::blocking::Bounds<'_>,
        ) -> Transfer<crate::time::Attempt<T>>,
    ) -> io::Result<T> {
        let end = self.pace.end();
        let io = &self.link.io;
        let until = std::cell::Cell::new(end);
        let left = || {
            let (left, end) = io.until(Wait(end, Budget::Write))?;
            until.set(end);
            Ok(left)
        };
        crate::time::retry(left, |left| {
            let mut stream = &self.link.stream;
            op(
                &mut stream,
                crate::blocking::Bounds::new(io.clock(), until.get(), left),
            )
            .map_err(|error| io.resolve(error))
        })
        .map_err(|error| over(outbox, error))
    }
}
/// The error of a parked session, which nobody would call to try again. So a
/// time that has run out is the end of the connection, as is a cancellation, also if the session
/// makes nothing of the error. The outbox keeps it, to know it again in what the session says.
/// What the system says is for the session to
/// judge: a peer that takes no more may still send.
fn over(outbox: &Outbox, error: Halt) -> io::Error {
    match error {
        Halt::Lost(e) => straumr_host::stream::over(e.into_io()),
        other => straumr_host::stream::over(outbox.reported(outbox.fail(other))),
    }
}
impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if let Some(outbox) = self.outbox() {
            let outbox = &*outbox;
            // It looks at nothing, so it is no read that was owed.
            if buf.is_empty() {
                return Ok(0);
            }
            if !outbox.hear().map_err(|error| over(outbox, error))? {
                return Err(ErrorKind::WouldBlock.into());
            }
            let result = self.link.try_read(
                buf,
                Wait(Deadline::Never, Budget::Write),
                self.pace.timeout(),
            );
            // This server's own end of the socket is not the peer's.
            return match result.map_err(|error| over(outbox, error))? {
                Probe::Done(0) => outbox.check().map_err(|e| over(outbox, e)).map(|()| 0),
                Probe::Done(n) => Ok(n),
                Probe::Interrupted => {
                    outbox.interrupted();
                    Err(ErrorKind::WouldBlock.into())
                }
                Probe::Blocked => Err(ErrorKind::WouldBlock.into()),
            };
        }
        if buf.is_empty() {
            return Ok(0);
        }
        let mut told = self.told;
        let link = &self.link;
        let read = self.call().read(
            self.read_timeout,
            || {
                // Asked first: an abort is a stop too, and must not pass for
                // one that leaves time to say goodbye.
                let stopping = !told && link.io.life().stopping();
                let outer = link.io.end()?;
                if stopping {
                    // Before any input, or a peer that never stops sending would keep it back.
                    told = true;
                    return Err(Halt::CalledBack);
                }
                Ok(outer)
            },
            || match link.arrived_at_once(buf)? {
                ReadNow::Later(flags) => Ok(Attempt::Later(flags)),
                ReadNow::Done { count: 0, .. } => {
                    // The server may have cut it off itself.
                    link.remaining()?;
                    Ok(Attempt::Done(0))
                }
                ReadNow::Done { count, .. } => Ok(Attempt::Done(count)),
            },
        );
        self.told = told;
        read
    }
}
/// Not that of a parked session. Its reads wait for nothing, so that nobody would call it again
/// once the time to wait for input is over.
impl BoundedIo for Stream {
    fn bounded(&self) -> bool {
        !self.is_parked()
    }
}
impl Write for Stream {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let n = self.paced(|s, timeout| {
            if let Some(outbox) = s.outbox() {
                return s.output(&outbox, |stream, left| {
                    let data = if data.is_empty() {
                        data
                    } else {
                        &data[..data.len().min(outbox.room()?)]
                    };
                    crate::time::attempt(s.link.io.write_once(stream, data, left))
                });
            }
            s.call().write_some(
                timeout,
                || Ok(s.link.io.end()?),
                &mut &s.link,
                |link| link.write_at_once(data),
                |link| link.offer(),
            )
        })?;
        self.pace.moved(n);
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.paced(|s, timeout| match s.outbox() {
            Some(outbox) => s.output(&outbox, |stream, left| {
                crate::time::attempt(stream.flush_within(left))
            }),
            None => s.put_out(timeout, || s.link.flush_at_once()),
        })
    }
}

impl straumr_host::stream::Punctual for Stream {
    fn say_goodbye(&mut self, _: straumr_host::stream::Confirmation) -> io::Result<()> {
        self.close().map_err(crate::goodbye::socket_abort)
    }
    fn shut_output(&self) -> io::Result<straumr_host::stream::WriteEnd> {
        Ok(straumr_host::stream::WriteEnd::Sent)
    }
    fn discard(&mut self, chunk: &mut [u8]) -> io::Result<usize> {
        if self.is_parked() {
            return self.read(chunk);
        }
        self.call()
            .discard(self.read_timeout, || Ok(self.link.io.end()?), chunk)
    }
}
