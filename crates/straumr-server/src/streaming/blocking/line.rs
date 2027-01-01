//! A connection of the blocking driver as the HTTP/2 layer sees it.
use super::{
    Direct, Wire as _,
    asks::{Ask, ParkCell},
    h2,
};
use crate::{
    blocking::{Stream as _, taken::ReadNow, transport::Conn},
    time::{Deadline, Step, Transfer},
};
use rustix::event::PollFlags;
use std::task::{Context, Poll};

/// The socket of an HTTP/2 connection. Nothing here waits, so the connection
/// has its thread only while something moves. What was not ready in the last turn is what it
/// parks for.
pub(super) struct Line<'d> {
    wire: Direct<'d>,
    input: bool,
    room: bool,
    retry: bool,
    /// It has heard of the stop, or that it has to make room.
    told: bool,
    /// Something went either way since it last parked.
    moved: bool,
}
impl h2::Stay for Line<'_> {
    fn poll_wait(&mut self, _: &mut Context<'_>, end: Deadline) -> Poll<()> {
        if end.passed(self.wire.link.now()).unwrap_or(true) {
            return Poll::Ready(());
        }
        self.wire.cell.wait(Ask::Duplex {
            interest: super::Interest::Duplex {
                input: self.input,
                room: self.room,
            },
            retry: self.retry,

            wake: end,
            told: self.told,
            moved: std::mem::take(&mut self.moved),
        })
    }
    fn poll_stop(&mut self, _: &mut Context<'_>) -> Poll<()> {
        if self.wire.life().stopping() {
            self.told = true;
            return Poll::Ready(());
        }
        Poll::Pending
    }
}
impl<'d> Line<'d> {
    pub(super) fn new(wire: Direct<'d>) -> Self {
        Self {
            wire,
            input: false,
            room: false,
            retry: false,
            told: false,
            moved: false,
        }
    }
    /// Even a ready descriptor can keep being interrupted. Ask for a
    /// timed look, leaving the other direction free to make progress.
    fn tried<T>(&mut self, result: Transfer<T>) -> Poll<Transfer<T>> {
        match result {
            Err(crate::time::Halt::Lost(error)) if crate::time::interrupted(&error) => {
                self.retry = true;
                Poll::Pending
            }
            result => Poll::Ready(result),
        }
    }
    fn output<T>(&mut self, result: Transfer<Option<T>>) -> h2::Operation<T> {
        let done = std::task::ready!(self.tried(result))?;
        self.room |= done.is_none();
        self.moved |= done.is_some();
        done.map_or(Poll::Pending, |t| Poll::Ready(Ok(Step::Done(t))))
    }
}
impl<'d> h2::Link for Line<'d> {
    type Wire = Direct<'d>;
    type Left = Ashore<'d>;
    fn wire(&mut self) -> &mut Self::Wire {
        &mut self.wire
    }
    fn begin(&mut self) {
        (self.input, self.room, self.retry) = (false, false, false);
    }
    fn poll_read(&mut self, _: &mut Context<'_>, buf: &mut [u8]) -> h2::Operation<usize> {
        let result = self.wire.link.read_at_once(buf);
        match std::task::ready!(self.tried(result))? {
            ReadNow::Done { count, owes } => {
                if count == 0 {
                    self.wire.link.remaining()?;
                }
                self.room |= owes;
                self.moved = true;
                Poll::Ready(Ok(Step::Done(count)))
            }
            ReadNow::Later(flags) => {
                self.room |= flags.contains(PollFlags::OUT);
                self.input |= flags.intersects(crate::blocking::endpoint::READABLE);
                Poll::Pending
            }
        }
    }
    fn poll_write(&mut self, _: &mut Context<'_>, data: &[u8]) -> h2::Operation<usize> {
        self.output(self.wire.link.write_at_once(data))
    }
    fn poll_flush(&mut self, _: &mut Context<'_>) -> h2::Operation<()> {
        self.output(self.wire.link.flush_at_once())
    }
    fn has_left(&self) -> bool {
        (&self.wire.link.stream).has_left()
    }
    fn poll_evicted(&mut self, _: &mut Context<'_>) -> Poll<()> {
        if self.wire.life().evicted() {
            self.told = true;
            return Poll::Ready(());
        }
        Poll::Pending
    }
    /// The slot has the descriptor for as long as there is a connection, so it is shut here.
    fn release(self) -> Ashore<'d> {
        let Direct { link, cell } = self.wire;
        link.stream.endpoint().end();
        Ashore {
            io: link.io,
            cell,
            told: self.told,
        }
    }
}
/// What is left of the line once the socket is shut. That is always ready, for whoever would
/// ask, so nobody can.
pub(super) struct Ashore<'d> {
    io: Conn,
    cell: &'d ParkCell,
    told: bool,
}
impl h2::Stay for Ashore<'_> {
    fn poll_wait(&mut self, _: &mut Context<'_>, end: Deadline) -> Poll<()> {
        if end.passed(self.io.now()).unwrap_or(true) {
            return Poll::Ready(());
        }
        self.cell.wait(Ask::Duplex {
            interest: super::Interest::Duplex {
                input: false,
                room: false,
            },
            retry: false,

            wake: end,
            told: self.told,
            moved: false,
        })
    }
    fn poll_stop(&mut self, _: &mut Context<'_>) -> Poll<()> {
        if self.io.life().stopping() {
            self.told = true;
            return Poll::Ready(());
        }
        Poll::Pending
    }
}

#[test]
fn interrupted_operations_ask_for_time_without_socket_readiness() {
    use super::h2::{Link as _, Stay as _};
    let pair = straumr_test_support::Connection::tcp();
    let cell = ParkCell::default();
    let link = super::tests::link(pair.near, &super::Config::default());
    let mut line = Line::new(Direct { link, cell: &cell });
    let mut cx = Context::from_waker(std::task::Waker::noop());
    for _ in 0..crate::tuning::PROBE_READS {
        line.begin();
        let cut = || crate::time::Halt::Lost(straumr_host::stream::deferred());
        assert!(line.tried::<ReadNow>(Err(cut())).is_pending());
        assert!(line.output::<usize>(Err(cut())).is_pending());
        assert!(line.output::<()>(Err(cut())).is_pending());
        assert!(line.poll_wait(&mut cx, Deadline::Never).is_pending());
        assert!(matches!(
            cell.take(),
            Some(Ask::Duplex {
                retry: true,
                interest: super::Interest::Duplex {
                    input: false,
                    room: false
                },
                moved: false,
                ..
            })
        ));
    }
    line.begin();
    assert!(
        line.tried::<ReadNow>(Err(std::io::ErrorKind::Interrupted.into()))
            .is_pending()
    );
    assert!(matches!(
        line.output(Ok(Some(3))),
        Poll::Ready(Ok(Step::Done(3)))
    ));
    assert!(line.poll_wait(&mut cx, Deadline::Never).is_pending());
    assert!(matches!(
        cell.take(),
        Some(Ask::Duplex {
            retry: true,
            moved: true,
            ..
        })
    ));
    line.begin();
    assert!(line.output::<usize>(Ok(None)).is_pending());
    assert!(line.poll_wait(&mut cx, Deadline::Never).is_pending());
    assert!(matches!(
        cell.take(),
        Some(Ask::Duplex {
            retry: false,
            interest: super::Interest::Duplex { room: true, .. },
            ..
        })
    ));
}
