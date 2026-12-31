//! The calls of a stream that an application has taken over.
//!
//! Nothing below waits for them, TLS included. They are attempted at once, and what cannot go on
//! is waited for here, above every record that has begun. So a wait can end at any moment, for a
//! timeout, for a timer of the driver above, see [`TransportWaits`], or for a look at the server, and the
//! same call goes on later. An exchange of HTTP has it the other way round: there a record that is
//! not sent in time is the end of the connection.
use super::endpoint::{Endpoint, READABLE, SAMPLE};
use crate::time::{Deadline, Transfer, expired, for_application};
use crate::tuning::PAUSE;
use rustix::event::PollFlags;
use std::{
    io::{self, ErrorKind},
    sync::Arc,
    thread,
    time::{Duration, Instant},
};
use straumr_base::time::Clock;
use straumr_base::time::Timeout;
use straumr_host::{TransportWaits, Until, Watch, Way, sockets::Vain};

/// What came of an attempt, or what the socket has to be ready for before the next.
pub(crate) enum Attempt<T> {
    Done(T),
    Later(PollFlags),
}

/// Input readiness is independent of a reply still owed after a successful read.
pub(crate) enum ReadNow {
    Done {
        count: usize,
        #[cfg(feature = "h2")]
        owes: bool,
    },
    Later(PollFlags),
}
impl ReadNow {
    #[cfg(feature = "tls")]
    pub(crate) fn attempt(self) -> Attempt<usize> {
        match self {
            Self::Done { count, .. } => Attempt::Done(count),
            Self::Later(flags) => Attempt::Later(flags),
        }
    }
    #[cfg(feature = "web")]
    pub(crate) fn plain(n: Option<usize>) -> Self {
        match n {
            Some(count) => Self::Done {
                count,
                #[cfg(feature = "h2")]
                owes: false,
            },
            None => Self::Later(READABLE),
        }
    }
}

pub(crate) struct Taken<'a> {
    pub waits: &'a TransportWaits,
    pub socket: Endpoint,
    pub clock: Arc<dyn Clock>,
    /// How long to wait at most before the server and the clock are looked at again.
    pub slice: Duration,
}

impl Taken<'_> {
    /// The layers have ended. Drain only the socket under the same deadlines.
    pub(crate) fn discard(
        &self,
        timeout: Timeout,
        look: impl FnMut() -> Transfer<Deadline>,
        buf: &mut [u8],
    ) -> io::Result<usize> {
        self.read(timeout, look, || {
            Ok(self
                .socket
                .try_read(buf)?
                .map_or(Attempt::Later(READABLE), Attempt::Done))
        })
    }

    /// A read that has `timeout`. Before each attempt `look` says when the connection ends, or
    /// why it has, or that the read is to end for another reason.
    pub fn read<T>(
        &self,
        timeout: Timeout,
        mut look: impl FnMut() -> Transfer<Deadline>,
        mut attempt: impl FnMut() -> Transfer<Attempt<T>>,
    ) -> io::Result<T> {
        let until = self.until(Way::Read, timeout);
        if self.waits.suspended() {
            let outer = self.begin(&mut look)?.1;
            return match attempt().map_err(for_application)? {
                Attempt::Done(done) => Ok(done),
                // Not to be waited for by an exchange, which would tell of it only after that.
                Attempt::Later(_) if let Some(news) = self.waits.news_of_loss(&until) => Err(news),
                Attempt::Later(_) => {
                    self.waits.no_input(&until, || {
                        Box::new(BothWays {
                            socket: self.socket.clone(),
                            clock: Arc::clone(&self.clock),
                            slice: self.slice,
                            outer,
                        })
                    });
                    Err(self.waits.nothing_by(&until))
                }
            };
        }
        match self.complete(&until, Deadline::Never, look, attempt)? {
            Some(done) => Ok(done),
            None if until.bounded() => Err(self.waits.nothing_by(&until)),
            None => Err(expired()),
        }
    }

    /// A write, a flush or the end of the output, in the same way. Without room in time it can be
    /// made again.
    pub fn write<T>(
        &self,
        timeout: Timeout,
        mut look: impl FnMut() -> Transfer<Deadline>,
        mut attempt: impl FnMut() -> Transfer<Attempt<T>>,
    ) -> io::Result<T> {
        if self.waits.suspended() {
            self.begin(&mut look)?;
            return match attempt().map_err(for_application)? {
                Attempt::Done(done) => Ok(done),
                Attempt::Later(_) => Err(self.waits.no_room()),
            };
        }
        let until = self.until(Way::Write, timeout);
        self.complete(&until, until.bar(), look, attempt)?
            .ok_or_else(|| self.waits.no_room_by(&until))
    }

    /// A write to what may take it and not send it all, as TLS does. The rest is offered for as
    /// long as there is time, and whatever becomes of that, what was taken must not be written
    /// twice. The next call finds a failure again. `write` takes some or has no room, and `offer`
    /// says whether there is still something to send.
    pub fn write_some<S>(
        &self,
        timeout: Timeout,
        look: impl FnMut() -> Transfer<Deadline>,
        stream: &mut S,
        write: impl Fn(&mut S) -> Transfer<Option<usize>>,
        offer: impl Fn(&mut S) -> Transfer<bool>,
    ) -> io::Result<usize> {
        let mut taken = None;
        let written = self.write(timeout, look, || {
            if taken.is_none() {
                taken = write(stream)?;
            }
            let done = taken.filter(|_| !matches!(offer(stream), Ok(true)));
            Ok(done.map_or(Attempt::Later(PollFlags::OUT), Attempt::Done))
        });
        taken.map_or(written, Ok)
    }

    fn until(&self, way: Way, timeout: Timeout) -> Until {
        let own = Deadline::after(straumr_base::time::now(self.clock.as_ref()), timeout);
        self.waits.until(way, own, &self.clock)
    }

    /// The time an attempt begins at, and when the connection ends, which is later.
    fn begin(
        &self,
        look: &mut impl FnMut() -> Transfer<Deadline>,
    ) -> io::Result<(straumr_base::time::Reading, Deadline)> {
        loop {
            let outer = look().map_err(for_application)?;
            let now = straumr_base::time::now(self.clock.as_ref());
            // If it has just passed, the next look says why.
            if !outer.passed(now).expect("one server clock") {
                return Ok((now, outer));
            }
        }
    }

    /// None once the time is over. That is only said of an attempt that began after the end,
    /// since the process can have been stopped meanwhile. But after `bar`, which is not before
    /// the end, no attempt is begun.
    fn complete<T>(
        &self,
        until: &Until,
        bar: Deadline,
        mut look: impl FnMut() -> Transfer<Deadline>,
        mut attempt: impl FnMut() -> Transfer<Attempt<T>>,
    ) -> io::Result<Option<T>> {
        let mut vain = Vain::new(PAUSE);
        loop {
            let (began, outer) = self.begin(&mut look)?;
            let turn = straumr_host::Opportunity::at(began, until.end(), bar, true)
                .unwrap_or(straumr_host::Opportunity::Barred);
            if turn == straumr_host::Opportunity::Barred {
                return Ok(None);
            }
            let over = turn == straumr_host::Opportunity::AttemptOnly;
            let flags = match attempt().map_err(for_application)? {
                Attempt::Done(done) => return Ok(Some(done)),
                // Only a read is ever asked to tell of one.
                Attempt::Later(_)
                    if until.way() == Way::Read
                        && let Some(news) = self.waits.news_of_loss(until) =>
                {
                    return Err(news);
                }
                Attempt::Later(flags) => flags,
            };
            if over {
                return Ok(None);
            }
            let left = until
                .end()
                .earlier(outer)
                .expect("one connection clock")
                .left(straumr_base::time::now(self.clock.as_ref()))
                .expect("one server clock");
            let mut step = left.capped(self.slice);
            if vain.failed() {
                // real-time: it is about a thread that would spin.
                thread::sleep(PAUSE.min(step));
                // What is there by now is taken, and not waited for.
                continue;
            }
            if flags.contains(PollFlags::OUT) {
                // Nobody may be told that there will never be room.
                step = step.min(SAMPLE);
            }
            // real-time: it is about a thread that would spin.
            let start = Instant::now();
            let ready = match self.socket.wait(flags, step) {
                Ok(ready) => ready,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(straumr_host::over(e)),
            };
            // real-time: as above.
            vain.waited(ready, start.elapsed());
        }
    }
}

/// For an exchange, whose steps ask the server themselves. So this comes back for that.
struct BothWays {
    socket: Endpoint,
    clock: Arc<dyn Clock>,
    slice: Duration,
    /// The end of the connection. The step behind it says so.
    outer: Deadline,
}

impl BothWays {
    fn step(&self, end: Deadline) -> Duration {
        self.left(end.earlier(self.outer).expect("one connection clock"))
            .capped(self.slice)
            .min(SAMPLE)
    }
}

impl Watch for BothWays {
    fn now(&self) -> straumr_base::time::Reading {
        straumr_base::time::now(self.clock.as_ref())
    }
    /// The step behind it looks at the server too, so it comes as soon as after a wait.
    fn pause(&self, length: Duration) {
        let most = self.left(self.outer).capped(self.slice).min(PAUSE);
        // real-time: as above.
        thread::sleep(length.min(most));
    }
    fn wait(&self, end: Deadline) -> io::Result<bool> {
        self.socket.wait(READABLE | PollFlags::OUT, self.step(end))
    }
}

#[cfg(all(test, feature = "web"))]
mod tests {
    use super::*;
    use crate::{Cancelled, blocking::endpoint::Security, clock::system};
    use std::{
        cell::Cell,
        net::{TcpListener, TcpStream},
        sync::atomic::{AtomicUsize, Ordering},
    };
    use straumr_test_support::{HandClock, eventually, patience, watched};

    const HOUR: Duration = Duration::from_secs(3600);

    fn pair() -> (Endpoint, TcpStream) {
        let (socket, peer) = tcp_pair();
        (Endpoint::Tcp(socket, Security::Plain), peer)
    }
    /// The same, before the server's end is made an endpoint.
    fn tcp_pair() -> (Arc<TcpStream>, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let socket = listener.accept().unwrap().0;
        socket.set_nonblocking(true).unwrap();
        (Arc::new(socket), peer)
    }
    fn over() -> crate::time::Halt {
        Cancelled::ConnectionDeadline.into()
    }
    fn is_over(error: &io::Error) -> bool {
        crate::time::cancelled(error) == Some(Cancelled::ConnectionDeadline)
    }

    /// The connection ends between the look and the attempt, which is not made then.
    #[test]
    fn nothing_begins_after_the_end_of_the_connection() {
        let (socket, _peer) = pair();
        let clock = HandClock::new();
        let waits = TransportWaits::default();
        let call = Taken {
            waits: &waits,
            socket,
            clock: clock.handle(),
            slice: HOUR,
        };
        let looks = Cell::new(0);
        let look = || {
            looks.set(looks.get() + 1);
            if looks.get() == 2 {
                looks.set(0);
                return Err(over());
            }
            let end = Deadline::after(clock.time(), HOUR);
            clock.slip(HOUR);
            Ok(end)
        };
        let attempt = || -> Transfer<Attempt<()>> { panic!("it was begun") };
        let calls = || {
            assert!(is_over(
                &call.read(Timeout::After(HOUR), look, attempt).unwrap_err()
            ));
            assert!(is_over(
                &call.write(Timeout::After(HOUR), look, attempt).unwrap_err()
            ));
        };
        calls();
        straumr_host::without_waiting(&waits.no_room(), calls).unwrap();
    }

    #[test]
    fn deferred_reads_return_without_recording_silence() {
        let (socket, _peer) = pair();
        let waits = TransportWaits::default();
        let call = Taken {
            waits: &waits,
            socket,
            clock: HandClock::new().handle(),
            slice: HOUR,
        };
        let read = || {
            let error = call
                .read(
                    Timeout::After(Duration::ZERO),
                    || Ok(Deadline::Never),
                    || {
                        straumr_host::sockets::at_once(|| {
                            Err::<Attempt<()>, _>(ErrorKind::Interrupted.into())
                        })
                        .map_err(crate::time::Halt::Lost)
                    },
                )
                .unwrap_err();
            assert!(matches!(
                straumr_host::after_read(&error),
                straumr_host::AfterRead::Deferred
            ));
        };
        read();
        straumr_host::without_waiting(&waits.no_room(), read).unwrap();
    }

    /// TLS has found out in the attempt that it can send nothing any more, and nothing has come.
    #[test]
    fn a_read_does_not_wait_before_its_caller_has_heard_of_a_loss() {
        let (socket, _peer) = pair();
        let waits = TransportWaits::default();
        let clock = HandClock::new();
        let call = Taken {
            waits: &waits,
            socket,
            clock: clock.handle(),
            slice: Duration::from_millis(1),
        };
        let tries = Cell::new(0);
        let read = || {
            call.read(
                Timeout::After(HOUR),
                || Ok(Deadline::Never),
                || {
                    straumr_host::say_loss(|| ErrorKind::BrokenPipe.into());
                    tries.set(tries.get() + 1);
                    if tries.get() == 3 {
                        clock.advance(HOUR);
                    }
                    Ok(Attempt::<()>::Later(READABLE))
                },
            )
            .unwrap_err()
        };
        for suspended in [false, true] {
            tries.set(0);
            let until_loss = || straumr_host::read_until_loss(read);
            let (told, lost) = if suspended {
                straumr_host::without_waiting(&waits.no_room(), until_loss).unwrap()
            } else {
                until_loss()
            };
            assert!(
                matches!(
                    straumr_host::after_read(&told),
                    straumr_host::AfterRead::NewsOfLoss
                ),
                "{suspended}: {told:?}"
            );
            assert_eq!(lost.unwrap().kind(), ErrorKind::BrokenPipe);
            assert_eq!(tries.get(), 1);
        }
        // From then on it has the whole time of the stream.
        tries.set(0);
        let (over, _) = straumr_host::read_past_loss(read);
        assert_eq!(over.kind(), ErrorKind::TimedOut);
        assert!(tries.get() > 3);
    }

    /// The socket has room all along, and the attempt makes nothing of it.
    #[test]
    fn a_socket_that_is_ready_for_nothing_does_not_spin() {
        let (socket, _peer) = pair();
        let waits = TransportWaits::default();
        let call = Taken {
            waits: &waits,
            socket,
            clock: system(),
            slice: HOUR,
        };
        let mut attempts = 0;
        let start = Instant::now();
        call.write(
            Timeout::After(HOUR),
            || Ok(Deadline::Never),
            || {
                attempts += 1;
                Ok(if attempts == 41 {
                    Attempt::Done(())
                } else {
                    Attempt::Later(PollFlags::OUT)
                })
            },
        )
        .unwrap();
        // A pause for every second one, but for the first few.
        assert!(start.elapsed() >= PAUSE * 15);
    }

    /// Whoever waits in an exchange has no longer than the connection either.
    #[test]
    fn an_exchange_waits_for_no_more_than_the_connection_has() {
        let (socket, _peer) = pair();
        let clock = HandClock::new();
        let short = SAMPLE / 4;
        let after = |time| Deadline::after(clock.time(), time);
        for (end, outer, slice, step) in [
            (short.into(), HOUR.into(), HOUR, short),
            (HOUR.into(), short.into(), HOUR, short),
            (HOUR.into(), HOUR.into(), short, short),
            (HOUR.into(), HOUR.into(), HOUR, SAMPLE),
            (Timeout::Off, Timeout::Off, HOUR, SAMPLE),
            (Timeout::Off, short.into(), HOUR, short),
            (HOUR.into(), Duration::ZERO.into(), HOUR, Duration::ZERO),
        ] {
            let watch = BothWays {
                socket: socket.clone(),
                clock: clock.handle(),
                slice,
                outer: after(outer),
            };
            assert_eq!(watch.step(after(end)), step, "{end:?} {outer:?} {slice:?}");
        }
    }

    /// Without input and without room it waits at the socket for as long as that.
    #[cfg(unix)]
    #[test]
    fn an_exchange_waits_at_the_socket() {
        let straumr_test_support::Connection {
            near, far: _far, ..
        } = straumr_test_support::Connection::held();
        near.set_nonblocking(true).unwrap();
        straumr_test_support::fill(&near);
        let short = Duration::from_millis(5);
        let start = Instant::now();
        let watch = BothWays {
            socket: Endpoint::Tcp(Arc::new(near), Security::Plain),
            clock: system(),
            slice: HOUR,
            outer: Deadline::after(straumr_base::time::TimeBase::System.reading(start), short),
        };
        assert!(!watch.wait(Deadline::Never).unwrap(), "there is room");
        assert!(start.elapsed() >= short);
    }

    /// Linux tells nobody who waits for room in a Unix socket that there will never be any.
    #[cfg(unix)]
    #[test]
    fn a_unix_socket_that_is_shut_down_ends_a_write_without_a_timeout() {
        watched(patience(), || {
            let (near, _far) = std::os::unix::net::UnixStream::pair().unwrap();
            near.set_nonblocking(true).unwrap();
            let socket = Endpoint::Unix(Arc::new(near));
            let writer = socket.clone();
            let (full, is_full) = std::sync::mpsc::channel();
            let writing = thread::spawn(move || {
                let waits = TransportWaits::default();
                let call = Taken {
                    waits: &waits,
                    socket: writer.clone(),
                    clock: system(),
                    slice: HOUR,
                };
                let write = |timeout| {
                    call.write(
                        timeout,
                        || Ok(Deadline::Never),
                        || {
                            let sent = writer.try_write(&[0; 1 << 16])?;
                            Ok(sent.map_or(Attempt::Later(PollFlags::OUT), Attempt::Done))
                        },
                    )
                };
                while write(Timeout::After(Duration::ZERO)).is_ok() {}
                full.send(()).unwrap();
                write(Timeout::Off).unwrap_err().kind()
            });
            is_full.recv().unwrap();
            // It waits at the socket by then, and ends the same if not.
            // real-time: nothing tells when it does.
            thread::sleep(Duration::from_millis(50));
            assert!(!writing.is_finished(), "there is room");
            socket.shutdown(std::net::Shutdown::Write).unwrap();
            assert_eq!(writing.join().unwrap(), ErrorKind::BrokenPipe);
        });
    }

    /// Nothing happens on the socket when the clock moves on.
    #[test]
    fn a_wait_goes_by_the_clock_it_was_given() {
        watched(patience(), || {
            for exchanged in [false, true] {
                let (socket, _peer) = pair();
                let clock = HandClock::new();
                let handle = clock.handle();
                let end = Deadline::after(clock.time(), HOUR);
                let tries = Arc::<AtomicUsize>::default();
                let tried = Arc::clone(&tries);
                let waiting = thread::spawn(move || {
                    let waits = TransportWaits::default();
                    let call = Taken {
                        waits: &waits,
                        socket,
                        clock: handle,
                        slice: Duration::from_millis(20),
                    };
                    let read = || {
                        let nothing = || {
                            tried.fetch_add(1, Ordering::SeqCst);
                            Ok(Attempt::<()>::Later(READABLE))
                        };
                        call.read(Timeout::After(HOUR), || Ok(Deadline::Never), nothing)
                            .unwrap_err()
                            .kind()
                    };
                    if !exchanged {
                        return read();
                    }
                    let ended = straumr_host::exchange(&waits.no_room(), |_| {
                        assert_eq!(read(), ErrorKind::WouldBlock);
                        straumr_host::Step::<()>::Blocked
                    });
                    assert!(matches!(ended, straumr_host::Exchanged::NotNow(_)));
                    ErrorKind::TimedOut
                });
                // It comes back from its waits and goes on, while the clock stands still.
                eventually("more tries", || tries.load(Ordering::SeqCst) > 3);
                assert!(!waiting.is_finished(), "by the time of the system");
                assert!(!end.passed(clock.time()).expect("one server clock"));
                clock.slip(HOUR);
                assert_eq!(waiting.join().unwrap(), ErrorKind::TimedOut);
            }
        });
    }
}
