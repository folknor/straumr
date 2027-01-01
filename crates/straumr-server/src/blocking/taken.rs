//! The calls of a stream that an application has taken over.
//!
//! Nothing below waits for them, TLS included. They are attempted at once, and what cannot go on
//! is waited for here, above every record that has begun. So a wait can end at any moment, for a
//! timeout, for a timer of the driver above, see [`TransportWaits`], or for a look at the server, and the
//! same call goes on later. An exchange of HTTP has it the other way round: there a record that is
//! not sent in time is the end of the connection.
use super::endpoint::{Endpoint, READABLE, SAMPLE};
use crate::time::{Deadline, Transfer, for_application};
use rustix::event::PollFlags;
use std::{io, thread, time::Duration};
use straumr_base::time::Clock;
use straumr_base::time::Timeout;
use straumr_host::stream::transport::{
    Attempt as Came, Attempts, Pacing, TransportWaits, Watch, Woke, WrongClock,
};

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
    pub clock: straumr_base::Shared<dyn Clock>,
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
        look: impl FnMut() -> Transfer<Deadline>,
        attempt: impl FnMut() -> Transfer<Attempt<T>>,
    ) -> io::Result<T> {
        let steps = self.steps(look, attempt);
        self.waits.read(timeout, &self.clock, steps)
    }

    /// A write, a flush or the end of the output, in the same way. Without room in time it can be
    /// made again.
    pub fn write<T>(
        &self,
        timeout: Timeout,
        look: impl FnMut() -> Transfer<Deadline>,
        attempt: impl FnMut() -> Transfer<Attempt<T>>,
    ) -> io::Result<T> {
        let steps = self.steps(look, attempt);
        self.waits.write(timeout, &self.clock, steps)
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

    fn steps<L, A>(&self, look: L, attempt: A) -> Steps<'_, L, A> {
        Steps {
            call: self,
            look,
            attempt,
            wants: PollFlags::empty(),
        }
    }
}

/// How long to wait at once, for the sake of what is looked at in between.
fn step(clock: &dyn Clock, slice: Duration, wants: PollFlags, end: Deadline) -> Duration {
    let left = end.left(straumr_base::time::now(clock));
    let step = left.expect("one server clock").capped(slice);
    if wants.contains(PollFlags::OUT) {
        // Nobody may be told that there will never be room.
        step.min(SAMPLE)
    } else {
        step
    }
}

struct Steps<'a, L, A> {
    call: &'a Taken<'a>,
    look: L,
    attempt: A,
    /// What the last attempt lacked.
    wants: PollFlags,
}

impl<T, L, A> Attempts for Steps<'_, L, A>
where
    L: FnMut() -> Transfer<Deadline>,
    A: FnMut() -> Transfer<Attempt<T>>,
{
    type Done = T;
    const PACING: Pacing = Pacing::LAYERED;

    fn look(&mut self) -> io::Result<Deadline> {
        (self.look)().map_err(for_application)
    }
    /// What was interrupted below was made again there, for a turn at most.
    fn attempt(&mut self) -> io::Result<Came<T>> {
        Ok(match (self.attempt)().map_err(for_application)? {
            Attempt::Done(done) => Came::Done(done),
            Attempt::Later(wants) => {
                self.wants = wants;
                Came::NotNow
            }
        })
    }
    fn wait(&mut self, end: Deadline) -> io::Result<Woke> {
        let call = self.call;
        let step = step(call.clock.as_ref(), call.slice, self.wants, end);
        call.socket.wait(self.wants, step)
    }
    fn pause(&mut self, length: Duration) -> io::Result<()> {
        // real-time: it is about a thread that would spin.
        thread::sleep(length.min(self.call.slice));
        Ok(())
    }
    fn watch(&self, outer: Deadline) -> Box<dyn Watch> {
        Box::new(BothWays {
            socket: self.call.socket.clone(),
            clock: self.call.clock.clone(),
            slice: self.call.slice,
            outer,
        })
    }
}

/// For an exchange, whose steps ask the server themselves. So this comes back for that.
struct BothWays {
    socket: Endpoint,
    clock: straumr_base::Shared<dyn Clock>,
    slice: Duration,
    /// The end of the connection. The step behind it says so.
    outer: Deadline,
}

impl BothWays {
    const WANTS: PollFlags = READABLE.union(PollFlags::OUT);

    fn step(&self, end: Deadline) -> Duration {
        let end = end.earlier(self.outer).expect("one connection clock");
        step(self.clock.as_ref(), self.slice, Self::WANTS, end)
    }
}

impl Watch for BothWays {
    fn now(&self) -> straumr_base::time::Reading {
        straumr_base::time::now(self.clock.as_ref())
    }
    /// The step behind it looks at the server too, so it comes as soon as after a wait.
    fn pause(&self, length: Duration) -> Result<(), WrongClock> {
        let most = self.left(self.outer)?.capped(self.slice);
        // real-time: as above.
        thread::sleep(length.min(most).min(Pacing::LAYERED.length()));
        Ok(())
    }
    fn wait(&self, end: Deadline) -> io::Result<Woke> {
        self.socket.wait(Self::WANTS, self.step(end))
    }
}

#[cfg(all(test, feature = "web"))]
mod tests {
    use super::*;
    use crate::tuning::PAUSE;
    use crate::{Cancelled, clock::system};
    use std::sync::Arc;
    use std::{
        cell::Cell,
        io::ErrorKind,
        net::{TcpListener, TcpStream},
        sync::atomic::{AtomicUsize, Ordering},
        time::Instant,
    };
    use straumr_test_support::HandClock;
    use straumr_test_wait::{eventually, patience, watched};

    const HOUR: Duration = Duration::from_secs(3600);

    fn pair() -> (Endpoint, TcpStream) {
        let (socket, peer) = tcp_pair();
        (Endpoint::Tcp(socket), peer)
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
        straumr_host::stream::without_waiting(&waits.no_room(), calls).unwrap();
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
                        straumr_host::socket::at_once(|| {
                            Err::<Attempt<()>, _>(ErrorKind::Interrupted.into())
                        })
                        .map_err(crate::time::Halt::from)
                    },
                )
                .unwrap_err();
            assert!(matches!(
                straumr_host::stream::after_read(&error),
                straumr_host::stream::AfterRead::Deferred
            ));
        };
        read();
        straumr_host::stream::without_waiting(&waits.no_room(), read).unwrap();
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
                    straumr_host::stream::say_loss(|| ErrorKind::BrokenPipe.into());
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
            let until_loss = || straumr_host::stream::read_until_loss(read);
            let (told, lost) = if suspended {
                straumr_host::stream::without_waiting(&waits.no_room(), until_loss).unwrap()
            } else {
                until_loss()
            };
            assert!(
                matches!(
                    straumr_host::stream::after_read(&told),
                    straumr_host::stream::AfterRead::NewsOfLoss
                ),
                "{suspended}: {told:?}"
            );
            assert_eq!(lost.unwrap().kind(), ErrorKind::BrokenPipe);
            assert_eq!(tries.get(), 1);
        }
        // From then on it has the whole time of the stream.
        tries.set(0);
        let (over, _) = straumr_host::stream::read_past_loss(read);
        assert_eq!(over.kind(), ErrorKind::WouldBlock);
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
        let straumr_test_base::Connection {
            near, far: _far, ..
        } = straumr_test_base::Connection::held();
        near.set_nonblocking(true).unwrap();
        straumr_test_base::fill(&near);
        let short = Duration::from_millis(5);
        let start = Instant::now();
        let watch = BothWays {
            socket: Endpoint::Tcp(Arc::new(near)),
            clock: system(),
            slice: HOUR,
            outer: Deadline::after(straumr_base::time::TimeBase::System.reading(start), short),
        };
        assert_eq!(
            watch.wait(Deadline::Never).unwrap(),
            Woke::NothingSeen,
            "there is room"
        );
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
                    let ended = straumr_host::stream::exchange(&waits.no_room(), |_| {
                        assert_eq!(read(), ErrorKind::WouldBlock);
                        straumr_host::stream::Step::<()>::Blocked
                    });
                    assert!(matches!(ended, straumr_host::stream::Exchanged::NotNow(_)));
                    ErrorKind::WouldBlock
                });
                // It comes back from its waits and goes on, while the clock stands still.
                eventually("more tries", || tries.load(Ordering::SeqCst) > 3);
                assert!(!waiting.is_finished(), "by the time of the system");
                assert!(!end.passed(clock.time()).expect("one server clock"));
                clock.slip(HOUR);
                assert_eq!(waiting.join().unwrap(), ErrorKind::WouldBlock);
            }
        });
    }
}
