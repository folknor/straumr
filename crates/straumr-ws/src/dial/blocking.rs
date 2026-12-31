use super::*;
use crate::blocking::{Punctual, WebSocket};
use std::task::Wake;
use straumr_base::time::Deadline;
use straumr_base::time::Timeout;
use straumr_base::wakers::{CallerWaker, wake_all};
use straumr_host::{Asked, BoundedIo, Budget, TransportWaits, Until, Watch, Way, ask};

/// Opens a connection to a `ws://` or `wss://` URL and returns it ready
/// to use, with the subprotocol the server selected.
///
/// `handshake` carries the subprotocols, headers, `Origin`, limits and
/// keepalive. It can be used again: every call sends a fresh nonce in
/// place of its own.
///
/// In async Tokio code, run both `dial` and all operations on the returned
/// WebSocket inside `tokio::task::spawn_blocking` to avoid blocking a task
/// that must yield before a TLS read can resume.
///
/// The deadline of `dialer` ends with this call. After it the keepalive runs by itself
/// while [`WebSocket::read`] waits. [`Stream::set_read_timeout`] on
/// [`get_mut`](WebSocket::get_mut) is for a read that is to return before anything comes.
///
/// # Errors
///
/// [`DialFailure`].
///
/// # Examples
///
/// ```
/// use straumr_ws::{ClientHandshake, Dialer, Message, blocking};
///
/// # let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
/// # let addr = listener.local_addr()?;
/// # let server = std::thread::spawn(move || {
/// #     let mut ws = blocking::accept(
/// #         blocking::TimedSocket::new(listener.accept().unwrap().0).unwrap(),
/// #     )
/// #     .unwrap();
/// #     ws.send_text("hello").unwrap();
/// # });
/// let url = format!("ws://{addr}/devtools/page/1");
/// let (mut ws, _) = blocking::dial(&url, &ClientHandshake::template(), &Dialer::new())?;
/// assert_eq!(ws.read()?, Message::text("hello"));
/// # server.join().unwrap();
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn dial(
    url: &str,
    handshake: &crate::ClientOptions,
    dialer: &Dialer,
) -> Result<(WebSocket<Stream>, Option<crate::SelectedProtocol>), DialFailure> {
    let opened = dialer.open_blocking(url, handshake)?;
    let stream = Stream {
        connected: opened.stream,
        clock: Arc::clone(&opened.clock),
        read_timeout: Timeout::Off,
        write_timeout: Timeout::Off,
        output_end: crate::driver::OutputEnd::default(),
        waits: TransportWaits::default(),
        wakes: Arc::default(),
        room_awaited: false,
    };
    let ws = WebSocket::opened(stream, opened.driver, opened.clock);
    Ok((ws, opened.protocol))
}

/// The stream of a connection made by [`dial`].
///
/// # Examples
///
/// ```no_run
/// # use straumr_ws::{ClientHandshake, Dialer, blocking};
/// use std::time::Duration;
///
/// let (mut ws, _) = blocking::dial("ws://a.example/", &ClientHandshake::template(), &Dialer::new())?;
/// ws.get_mut().set_read_timeout(straumr_base::time::Timeout::After(Duration::from_secs(5)));
/// match ws.read() {
///     Err(e) if e.is_timeout() => println!("nothing yet"),
///     other => println!("{other:?}"),
/// }
/// # Ok::<(), straumr_ws::DialFailure>(())
/// ```
pub struct Stream {
    connected: Connected,
    clock: Arc<dyn Clock>,
    read_timeout: Timeout,
    write_timeout: Timeout,
    output_end: crate::driver::OutputEnd,
    waits: TransportWaits,
    wakes: Arc<Wakes>,
    /// Output has pended and not gone on since.
    room_awaited: bool,
}

/// Counts what wakes the polls that are made while nothing may wait. Nobody
/// polls or wakes anything with this locked.
#[derive(Default)]
struct Wakes(crate::locks::WokenLock<Count>);
#[derive(Default)]
struct Count {
    wakes: u64,
    /// Of these a wait has told already.
    told: u64,
    waiter: Option<CallerWaker>,
}

impl Wakes {
    fn with<T>(&self, look: impl FnOnce(&mut Count) -> T) -> T {
        look(&mut self.0.lock())
    }

    fn count(&self) -> u64 {
        self.with(|count| count.wakes)
    }

    /// Ready if there was a wake since this was last ready, however long ago.
    fn poll_new(&self, cx: &Context<'_>) -> Poll<()> {
        let waiter = Some(CallerWaker::new(cx.waker()));
        let (new, before) = self.with(|count| {
            let new = count.wakes != count.told;
            count.told = count.wakes;
            (new, std::mem::replace(&mut count.waiter, waiter))
        });
        drop(before);
        if new { Poll::Ready(()) } else { Poll::Pending }
    }
}

impl Wake for Wakes {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        let waiter = self.with(|count| {
            count.wakes = count.wakes.wrapping_add(1);
            count.waiter.take()
        });
        wake_all(waiter);
    }
}

/// Waits for a wake of either direction, or for the time on the stream's clock.
struct Woken {
    wakes: Arc<Wakes>,
    clock: Arc<dyn Clock>,
}

impl Watch for Woken {
    fn now(&self) -> straumr_base::time::Reading {
        straumr_base::time::now(self.clock.as_ref())
    }

    fn pause(&self, length: Duration) {
        let mut alarm = Cutoff::after(Arc::clone(&self.clock), length).alarm();
        future::block_on(poll_fn(|cx| alarm.poll(cx)));
    }

    fn wait(&self, end: Deadline) -> io::Result<bool> {
        let mut alarm = straumr_base::time::Alarm::off(Arc::clone(&self.clock));
        alarm.set(end);
        Ok(future::block_on(poll_fn(|cx| {
            if self.wakes.poll_new(cx).is_ready() {
                return Poll::Ready(true);
            }
            alarm.poll(cx).map(|()| false)
        })))
    }
}

impl fmt::Debug for Stream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Stream")
            .field("read_timeout", &self.read_timeout)
            .field("write_timeout", &self.write_timeout)
            .finish_non_exhaustive()
    }
}

impl Stream {
    /// Whose TLS [`crate::Error::tls`] is about for this stream: the server's for
    /// `wss`, that of the proxy for `ws` through an `https` proxy. `None`
    /// without TLS, or if the connector did not say.
    #[must_use]
    pub fn tls_peer(&self) -> Option<TlsPeer> {
        self.connected.tls_peer
    }

    /// What the TLS handshake with the server settled: the version, the cipher
    /// suite, the group of the key exchange and more. `None` for `ws`, or if the
    /// connector did not say.
    #[must_use]
    pub fn handshake(&self) -> Option<HandshakeInfo> {
        self.connected.handshake
    }

    /// The longest one read waits on the clock of the
    /// [`Dialer`](Dialer::with_clock), after which it is
    /// [`TimedOut`](io::ErrorKind::TimedOut) and can be made again.
    /// `straumr_base::time::Timeout::Off` waits without a limit.
    ///
    /// A stream of a [`Connector`] may be interrupted, or pend and wake itself to give others
    /// a turn, though it has input. When the time is up a read looks once more, and again
    /// each time that happens, but only so often. Exhaustion returns
    /// [`straumr_host::deferred`]. Retry on a later turn.
    ///
    /// # Examples
    ///
    /// See [`Stream`].
    pub fn set_read_timeout(&mut self, timeout: Timeout) {
        self.read_timeout = timeout;
    }

    /// The same for one write or flush, which is then
    /// [`WouldBlock`](io::ErrorKind::WouldBlock) and took no bytes. Apart from
    /// [`straumr_host::deferred`], any other error of theirs is the end of the stream.
    ///
    /// # Examples
    ///
    /// See [`Stream`].
    pub fn set_write_timeout(&mut self, timeout: Timeout) {
        self.write_timeout = timeout;
    }

    /// Ends the stream: a TLS close, then that of the socket, within the
    /// write timeout. [`WebSocket::shutdown`] does this in its place, and waits
    /// for the peer too. When that timeout passes the close may have begun:
    /// nothing more can be written, and another call goes on with it.
    ///
    /// # Errors
    ///
    /// [`WouldBlock`](io::ErrorKind::WouldBlock) for the timeout, or what
    /// the stream reports, as the failure of an earlier write.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # use straumr_ws::{ClientHandshake, Dialer, blocking};
    /// let (mut ws, _) = blocking::dial("ws://a.example/", &ClientHandshake::template(), &Dialer::new())?;
    /// ws.finish()?;
    /// ws.into_inner().shutdown(straumr_host::Confirmation::Wait)?;
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn shutdown(&mut self, confirmation: straumr_host::Confirmation) -> io::Result<()> {
        let mut end = self.output_end;
        let result = self.output(|io, cx| {
            let mut stream = io.get_mut();
            loop {
                let done = end.poll(cx, confirmation, &mut stream);
                if let Some(done) = done {
                    return done;
                }
            }
        });
        self.output_end = end;
        result
    }

    fn until(&self, way: Way, timeout: Timeout) -> Until {
        let own = Cutoff::after(Arc::clone(&self.clock), timeout).end();
        self.waits.until(way, own, &self.clock)
    }

    fn output<T>(
        &mut self,
        mut poll: impl FnMut(Pin<&mut Box<dyn Duplex>>, &mut Context<'_>) -> Poll<io::Result<T>>,
    ) -> io::Result<T> {
        let until = (!self.waits.suspended()).then(|| self.until(Way::Write, self.write_timeout));
        let io = &mut self.connected.io;
        let poll = |cx: &mut Context<'_>| poll(Pin::new(&mut *io), cx);
        let done = match until {
            None => attempt(&self.wakes, Budget::default(), || false, || None, poll)
                .ok_or_else(|| self.waits.no_room()),
            Some(until) => {
                let (end, bar) = (until.end(), until.bar());
                let done = wait(&self.wakes, &self.clock, end, bar, || None, poll);
                done.ok_or_else(|| self.waits.no_room_by(&until))
            }
        };
        match done {
            Err(no_room) => {
                self.room_awaited = true;
                Err(no_room)
            }
            Ok(done) => {
                // The success takes the wake with it that a wait for room counts
                // on, and more may be waiting for that room than this call knows.
                if self.room_awaited && done.is_ok() {
                    self.room_awaited = false;
                    self.wakes.wake_by_ref();
                }
                done
            }
        }
    }
}

/// Polls without waiting. None if there is nothing now, or once it is `barred`.
///
/// A stream that was interrupted or gives up its turn has not said that there is nothing,
/// so it is asked again. It says so itself, or only wakes whoever polls it.
///
/// `news` is asked behind each poll that gave nothing, for an error that is to end the call.
fn attempt<T>(
    wakes: &Arc<Wakes>,
    mut budget: Budget,
    barred: impl Fn() -> bool,
    news: impl Fn() -> Option<io::Error>,
    mut poll: impl FnMut(&mut Context<'_>) -> Poll<io::Result<T>>,
) -> Option<io::Result<T>> {
    let waker = Waker::from(Arc::clone(wakes));
    let mut cx = Context::from_waker(&waker);
    // This has to end even if more input remains behind those turns.
    while !barred() {
        if !budget.spend() {
            return Some(Err(straumr_host::deferred()));
        }
        let before = wakes.count();
        match ask(&mut cx, |cx| poll_stream(poll(cx), cx)) {
            Asked::Ready(done) => return Some(done),
            _ if let Some(news) = news() => return Some(Err(news)),
            Asked::Nothing if wakes.count() == before => return None,
            Asked::Nothing | Asked::PutOff => {}
        }
    }
    None
}

/// Only a poll is ever abandoned. One that was pending took none of the
/// caller's bytes and gave none, but the stream may have moved: TLS sends
/// what it still holds and begins its close before it waits. It keeps how
/// far it got, so the same call made again goes on from there. None says that
/// the time is over. A look that begins after that comes first, since the process can
/// have been stopped behind the one before. Past `bar`, which is not before `end`, there
/// is none, and nothing is polled. What the stream itself calls a timeout is its end.
fn wait<T>(
    wakes: &Arc<Wakes>,
    clock: &Arc<dyn Clock>,
    end: Deadline,
    bar: Deadline,
    news: impl Fn() -> Option<io::Error>,
    mut poll: impl FnMut(&mut Context<'_>) -> Poll<io::Result<T>>,
) -> Option<io::Result<T>> {
    let mut alarm = straumr_base::time::Alarm::off(Arc::clone(clock));
    alarm.set(end);
    use straumr_host::Opportunity;
    let turn = |may_wait| {
        if end == Deadline::Never && bar == Deadline::Never {
            return if may_wait {
                Opportunity::AttemptAndWait
            } else {
                Opportunity::AttemptOnly
            };
        }
        Opportunity::at(straumr_base::time::now(clock.as_ref()), end, bar, may_wait)
            .unwrap_or(Opportunity::Barred)
    };
    let mut budget = Budget::default();
    let counting = Waker::from(Arc::clone(wakes));
    let done = future::block_on(poll_fn(|cx| {
        if turn(true) != Opportunity::AttemptAndWait {
            return Poll::Ready(None);
        }
        if !budget.spend() {
            return Poll::Ready(Some(Err(straumr_host::deferred())));
        }
        // From here on a wake of the stream wakes this wait too, one during the poll included.
        // Whether there was one before does not matter, since the poll comes now.
        let _new = wakes.poll_new(cx);
        let before = wakes.count();
        let mut stream_cx = Context::from_waker(&counting);
        // The stream comes before the alarm. A ready write has taken
        // bytes the caller would send twice if Cutoff::race turned
        // that success into a timeout.
        if let Poll::Ready(done) = poll_stream(poll(&mut stream_cx), &stream_cx) {
            return Poll::Ready(Some(done));
        }
        if let Some(news) = news() {
            return Poll::Ready(Some(Err(news)));
        }
        // A stream that pends and has woken its own task takes turns without end. One that has
        // not waits for its peer, and however often that sends a little, the row is over.
        if wakes.count() == before {
            budget = Budget::default();
        }
        alarm.poll(cx).map(|()| None)
    }));
    done.or_else(|| {
        attempt(
            wakes,
            budget,
            || turn(false) == Opportunity::Barred,
            news,
            poll,
        )
    })
}

impl BoundedIo for Stream {
    fn bounded(&self) -> bool {
        true
    }
}
impl Punctual for Stream {
    /// That of the socket too, which cannot be reached by itself.
    fn say_goodbye(&mut self, confirmation: straumr_host::Confirmation) -> io::Result<()> {
        self.shutdown(confirmation)
    }
    fn shut_output(&self) -> io::Result<straumr_host::WriteEnd> {
        Ok(straumr_host::WriteEnd::Sent)
    }
    fn discard(&mut self, chunk: &mut [u8]) -> io::Result<usize> {
        io::Read::read(self, chunk)
    }
}

impl io::Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let until = self.until(Way::Read, self.read_timeout);
        let io = &mut self.connected.io;
        let poll = |cx: &mut Context<'_>| {
            // The stream is also usable on its own, outside the driver.
            Pin::new(&mut *io)
                .poll_read(cx, buf)
                .map(|read| straumr_base::Transfer::Read.count(buf.len(), read))
        };
        let suspended = self.waits.suspended();
        // TLS below stays pending when it finds that its output is lost, and says so beside that.
        let news = || self.waits.news_of_loss(&until);
        let done = if suspended {
            let done = attempt(&self.wakes, Budget::default(), || false, news, poll);
            if done.is_none() {
                self.waits.no_input(&until, || {
                    // budget: fixed: two handles in a box
                    Box::new(Woken {
                        wakes: Arc::clone(&self.wakes),
                        clock: Arc::clone(&self.clock),
                    })
                });
            }
            done
        } else {
            // What has come by the end is found, whatever may be written then.
            let end = until.end();
            wait(&self.wakes, &self.clock, end, Deadline::Never, news, poll)
        };
        done.unwrap_or_else(|| {
            Err(if suspended || until.bounded() {
                self.waits.nothing_by(&until)
            } else {
                io::ErrorKind::TimedOut.into()
            })
        })
    }
}

impl io::Write for Stream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.output(|io, cx| {
            io.poll_write(cx, buf)
                .map(|written| straumr_base::Transfer::Write.count(buf.len(), written))
        })
    }

    fn flush(&mut self) -> io::Result<()> {
        self.output(AsyncWrite::poll_flush)
    }
}

/// Its own time running out is a call to go on, and what the stream below
/// calls a timeout is not. TLS says it in a read too, of an answer that it
/// could not send.
#[test]
fn only_its_own_time_can_be_waited_out() {
    use io::{ErrorKind, Read, Write};

    let over = Some(ErrorKind::ConnectionAborted);
    for (says, read, write, close) in [
        (
            None,
            Some(ErrorKind::TimedOut),
            Some(ErrorKind::WouldBlock),
            Some(ErrorKind::WouldBlock),
        ),
        (
            Some(ErrorKind::Interrupted),
            Some(ErrorKind::Other),
            Some(ErrorKind::Other),
            Some(ErrorKind::Other),
        ),
        (Some(ErrorKind::TimedOut), over, over, over),
        (Some(ErrorKind::WouldBlock), over, over, over),
        // A failed write that nobody has heard of, and no mere late close.
        (
            Some(ErrorKind::NotConnected),
            Some(ErrorKind::NotConnected),
            Some(ErrorKind::NotConnected),
            Some(ErrorKind::NotConnected),
        ),
    ] {
        // budget: fixed: one error kind in a box
        let mut stream = Stream {
            connected: Connected {
                io: Box::new(Says(says)),
                tls_peer: None,
                handshake: None,
            },
            clock: Driver::Blocking.clock(),
            read_timeout: Timeout::After(Duration::from_millis(1)),
            write_timeout: Timeout::After(Duration::from_millis(1)),
            output_end: crate::driver::OutputEnd::default(),
            waits: TransportWaits::default(),
            wakes: Arc::default(),
            room_awaited: false,
        };
        let kind = |result: io::Result<()>| result.err().map(|e| e.kind());
        assert_eq!(kind(stream.read(&mut [0]).map(drop)), read);
        assert_eq!(kind(stream.write(b"x").map(drop)), write);
        assert_eq!(kind(stream.flush()), write);
        assert_eq!(
            kind(stream.shutdown(straumr_host::Confirmation::Wait)),
            close
        );
    }
}

#[cfg(test)]
pub(super) fn stream(io: impl Duplex + 'static) -> Stream {
    Stream {
        // budget: fixed: one stream of a test
        connected: Connected {
            io: Box::new(io),
            tls_peer: None,
            handshake: None,
        },
        clock: Driver::Blocking.clock(),
        read_timeout: Timeout::Off,
        write_timeout: Timeout::After(Duration::ZERO),
        output_end: crate::driver::OutputEnd::default(),
        waits: TransportWaits::default(),
        wakes: Arc::default(),
        room_awaited: false,
    }
}

/// How a stream puts its caller off.
#[cfg(test)]
#[derive(Clone, Copy)]
enum Off {
    /// It pends, and only wakes whoever polls it.
    Silent,
    Said,
    Cut,
}
/// It does so this often, and then has a byte.
#[cfg(test)]
struct Yields(usize, Off);
#[cfg(test)]
impl Yields {
    fn poll(&mut self, cx: &Context<'_>) -> Poll<io::Result<usize>> {
        if self.0 == 0 {
            return Poll::Ready(Ok(1));
        }
        self.0 -= 1;
        match self.1 {
            Off::Silent => {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
            Off::Said => straumr_host::come_again(cx),
            Off::Cut => Poll::Ready(Err(io::ErrorKind::Interrupted.into())),
        }
    }
}
#[cfg(test)]
impl AsyncRead for Yields {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        _: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        self.poll(cx)
    }
}
#[cfg(test)]
impl AsyncWrite for Yields {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
        Poll::Pending
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}

/// A stream that gives up its turn has said nothing yet, and one that does
/// nothing else ends the call all the same.
#[test]
fn a_yield_is_no_silence_and_no_trap() {
    use io::{ErrorKind, Read, Write};
    for (yields, found) in [(Budget::LIMIT - 1, true), (usize::MAX, false)] {
        let mut stream = stream(Yields(yields, Off::Silent));
        let no_room = stream.write(b"x").unwrap_err();
        let read = straumr_host::without_waiting(&no_room, || stream.read(&mut [0])).unwrap();
        if found {
            assert_eq!(read.unwrap(), 1);
        } else {
            assert!(matches!(
                straumr_host::after_read(&read.unwrap_err()),
                straumr_host::AfterRead::Deferred
            ));
        }
    }
    let mut stream = stream(Says(Some(ErrorKind::Interrupted)));
    assert!(matches!(
        straumr_host::after_write(&stream.write(b"x").unwrap_err()),
        straumr_host::AfterWrite::Deferred
    ));
    let no_room = stream.waits.no_room();
    let read = straumr_host::without_waiting(&no_room, || stream.read(&mut [0])).unwrap();
    assert!(matches!(
        straumr_host::after_read(&read.unwrap_err()),
        straumr_host::AfterRead::Deferred
    ));
}

/// Only this stream can put a call off. To one that is polled a deferral is an error like any other,
/// and its mark must not come out as leave to go on.
#[test]
fn a_deferral_from_below_is_the_end() {
    use io::{Read, Write};
    use straumr_host::{AfterRead, AfterWrite, after_read, after_write};
    struct Defers;
    impl AsyncRead for Defers {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Err(straumr_host::deferred()))
        }
    }
    impl AsyncWrite for Defers {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Err(straumr_host::deferred()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Err(straumr_host::deferred()))
        }
        fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Err(straumr_host::deferred()))
        }
    }
    let mut stream = stream(Defers);
    let no_room = stream.waits.no_room();
    for error in [
        stream.read(&mut [0]).unwrap_err(),
        straumr_host::without_waiting(&no_room, || stream.read(&mut [0]))
            .unwrap()
            .unwrap_err(),
    ] {
        assert!(matches!(after_read(&error), AfterRead::Final), "{error:?}");
    }
    for error in [
        stream.write(b"x").unwrap_err(),
        stream.flush().unwrap_err(),
        stream
            .shutdown(straumr_host::Confirmation::Wait)
            .unwrap_err(),
    ] {
        assert!(
            matches!(after_write(&error), AfterWrite::Final),
            "{error:?}"
        );
        assert!(straumr_host::ended_by(&error).is_none(), "no timeout");
    }
}

/// Also if the time is up already. One that says nothing else still has an end.
#[test]
fn a_read_that_was_put_off_is_no_silence_at_the_end() {
    use io::{ErrorKind, Read};
    for off in [Off::Silent, Off::Said, Off::Cut] {
        for (times, found) in [(3, Ok(1)), (usize::MAX, Err(ErrorKind::Other))] {
            let mut stream = stream(Yields(times, off));
            stream.set_read_timeout(Timeout::After(Duration::ZERO));
            assert_eq!(stream.read(&mut [0]).map_err(|e| e.kind()), found);
        }
    }
}

/// TLS says that its output is lost, and goes on to wait. The read comes back with that once, and
/// what is left of its timeout is there for the next one.
#[test]
fn a_loss_below_ends_one_read() {
    use io::{ErrorKind, Read};
    use straumr_host::{AfterRead, after_read, read_past_loss, read_until_loss};
    struct Lost(Arc<straumr_test_support::HandClock>);
    impl AsyncRead for Lost {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            // Each look takes a while.
            self.0.advance(Duration::from_secs(3));
            straumr_host::say_loss(|| ErrorKind::BrokenPipe.into());
            Poll::Pending
        }
    }
    impl AsyncWrite for Lost {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Err(ErrorKind::BrokenPipe.into()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Err(ErrorKind::BrokenPipe.into()))
        }
        fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    let hand = straumr_test_support::HandClock::new();
    let start = hand.time();
    let mut stream = stream(Lost(Arc::clone(&hand)));
    stream.clock = hand.handle();
    stream.read_timeout = Timeout::After(Duration::from_secs(5));
    let mut read = straumr_host::Operation::default();
    let (told, loss) = read
        .within(None, || read_until_loss(|| stream.read(&mut [0])))
        .unwrap();
    let told = told.unwrap_err();
    assert!(matches!(after_read(&told), AfterRead::NewsOfLoss));
    assert_eq!(loss.unwrap().kind(), ErrorKind::BrokenPipe);
    assert_eq!((hand.time() - start).unwrap(), Duration::from_secs(3));
    assert!(read.resume(&told));
    let (told, _) = read
        .within(None, || read_past_loss(|| stream.read(&mut [0])))
        .unwrap();
    let told = told.unwrap_err();
    assert!(matches!(after_read(&told), AfterRead::NotReady) && crate::error::is_timeout(&told));
    // The second look was over the end already, and the last one is made after it.
    assert_eq!((hand.time() - start).unwrap(), Duration::from_secs(9));
}

/// The process can have been stopped behind a look that found nothing.
#[test]
fn what_came_by_the_end_is_found_there() {
    let hand = straumr_test_support::HandClock::new();
    let clock = hand.handle();
    let end = Deadline::after(straumr_base::time::now(&*clock), Duration::from_secs(1));
    let mut looks = 0;
    let done = wait(
        &Arc::default(),
        &clock,
        end,
        Deadline::Never,
        || None,
        |_| {
            looks += 1;
            if looks == 1 {
                hand.advance(Duration::from_secs(1));
                return Poll::Pending;
            }
            Poll::Ready(Ok(looks))
        },
    );
    assert_eq!(done.unwrap().unwrap(), 2);
}

/// The time can run out during the attempt that is interrupted.
#[test]
fn an_interrupted_write_is_not_made_again_past_the_bar() {
    let hand = straumr_test_support::HandClock::new();
    let clock = hand.handle();
    let end = Deadline::after(straumr_base::time::now(&*clock), Duration::from_secs(1));
    let mut calls = 0;
    let done = wait(
        &Arc::default(),
        &clock,
        end,
        end,
        || None,
        |_| {
            calls += 1;
            hand.advance(Duration::from_secs(1));
            Poll::Ready(Err::<(), _>(io::ErrorKind::Interrupted.into()))
        },
    );
    assert!(done.is_none());
    assert_eq!(calls, 1);
}

/// A call in between may send what pended. With that the wake is gone that a wait
/// for room would need, so the wait has to end by itself.
#[test]
fn output_that_went_on_ends_the_next_wait() {
    use io::{Read, Write};
    use straumr_host::{Exchanged, Step, exchange};
    struct Quiet;
    impl AsyncRead for Quiet {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Pending
        }
    }
    impl AsyncWrite for Quiet {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            if bytes.is_empty() {
                return Poll::Pending;
            }
            Poll::Ready(Ok(bytes.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }
    let mut stream = stream(Quiet);
    let no_room = stream.write(b"").unwrap_err();
    let mut steps = 0;
    // No read timeout is set: without the wake this would be for ever.
    let ended = exchange(&no_room, |_| {
        steps += 1;
        if steps == 2 {
            return Step::Done(());
        }
        assert!(stream.write(b"").is_err());
        stream.write_all(b"x").unwrap();
        assert!(stream.read(&mut [0]).is_err());
        Step::Blocked
    });
    assert!(matches!(ended, Exchanged::Done(())));
}

/// Past the close deadline nothing more is written, and the peer's Close is still found.
#[test]
fn a_bound_that_bars_writes_bars_no_read() {
    use io::{ErrorKind, Read, Write};
    let clock = Driver::Blocking.clock();
    let passed = straumr_host::Bound {
        cutoff: straumr_base::time::Cutoff::after(clock, Duration::ZERO),
        write: straumr_host::WritePolicy::HardStop,
        transport: straumr_host::TransportTimeout::Keep,
    };
    // budget: fixed: one byte of a test
    let mut stream = stream(futures_lite::io::Cursor::new(vec![42]));
    stream.write_timeout = Timeout::Off;
    let mut operation = straumr_host::Operation::default();
    let mut byte = [0];
    let read = operation
        .within(Some(passed.clone()), || stream.read(&mut byte))
        .unwrap();
    assert_eq!((read.unwrap(), byte), (1, [42]));
    let error = operation
        .within(Some(passed), || stream.write(b"x"))
        .unwrap()
        .unwrap_err();
    assert_eq!(error.kind(), ErrorKind::WouldBlock);
    assert!(operation.resume(&error));
}

#[test]
fn ready_io_wins_even_with_zero_time_left() {
    use std::io::{Read, Write};

    // budget: fixed: a boxed cursor over one byte, with one byte appended
    let mut stream = Stream {
        connected: Connected {
            io: Box::new(futures_lite::io::Cursor::new(vec![42])),
            tls_peer: None,
            handshake: None,
        },
        clock: Driver::Blocking.clock(),
        read_timeout: Timeout::After(Duration::ZERO),
        write_timeout: Timeout::After(Duration::ZERO),
        output_end: crate::driver::OutputEnd::default(),
        waits: TransportWaits::default(),
        wakes: Arc::default(),
        room_awaited: false,
    };
    let mut byte = [0];
    stream.read_exact(&mut byte).unwrap();
    assert_eq!(byte, [42]);
    stream.write_all(&byte).unwrap();
    stream.flush().unwrap();
    stream.shutdown(straumr_host::Confirmation::Wait).unwrap();
}

/// A record of TLS can come in any number of pieces, each of which wakes the reader for nothing.
#[test]
fn a_wait_outlasts_any_number_of_wakes_by_the_peer() {
    use io::Read;
    use std::sync::mpsc;
    struct Trickle {
        left: usize,
        wakers: mpsc::Sender<Waker>,
    }
    impl AsyncRead for Trickle {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            _: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            if self.left == 0 {
                return Poll::Ready(Ok(1));
            }
            self.left -= 1;
            self.wakers.send(cx.waker().clone()).unwrap();
            Poll::Pending
        }
    }
    impl AsyncWrite for Trickle {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &[u8],
        ) -> Poll<io::Result<usize>> {
            unreachable!()
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            unreachable!()
        }
        fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            unreachable!()
        }
    }
    let (wakers, sent) = mpsc::channel::<Waker>();
    let peer = std::thread::spawn(move || {
        for waker in sent {
            // A turn has room for the polls that have not returned by then.
            // real-time: nothing tells when the poll that has given the waker away returns.
            std::thread::sleep(Duration::from_micros(200));
            waker.wake();
        }
    });
    let mut line = stream(Trickle {
        left: Budget::LIMIT * 3,
        wakers,
    });
    assert_eq!(line.read(&mut [0]).unwrap(), 1);
    drop(line);
    peer.join().unwrap();
}

#[test]
fn a_wait_without_a_deadline_yields_after_one_turn() {
    use io::Read;
    for off in [Off::Silent, Off::Said, Off::Cut] {
        let mut line = stream(Yields(Budget::LIMIT, off));
        let error = line.read(&mut [0]).unwrap_err();
        assert!(matches!(
            straumr_host::after_write(&error),
            straumr_host::AfterWrite::Deferred
        ));
        assert_eq!(line.read(&mut [0]).unwrap(), 1);
    }
}
