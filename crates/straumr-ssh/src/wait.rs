//! One timetable for the core and the driver. The core receives readings only.
use crate::limits;
use straumr_base::time::{Alarm, Deadline, Reading};
use straumr_host::{
    BlockingClock,
    socket::TimedSocket,
    stream::{Bound, BoundedIo, TransportTimeout, WritePolicy},
};

#[derive(Debug, PartialEq, Eq)]
pub enum WaitError {
    ForeignClock,
    Unbounded,
}

/// Independent waits can coexist, including during rekey.
#[derive(Clone, Copy, Debug, Default)]
pub struct Deadlines {
    pub connection: Deadline,
    pub phase: Deadline,
    pub renewal: Deadline,
    pub operation: Deadline,
    pub signer: Deadline,
}

impl Deadlines {
    /// A pending blocking signer is polled again by this absolute time.
    /// Arm once per pending result. Socket activity must not postpone it.
    pub fn retry_signer(&mut self, now: Reading) {
        self.signer = Deadline::after(now, limits::SIGNER_RETRY);
    }

    pub fn next(&self, now: Reading) -> Result<Deadline, WaitError> {
        [
            self.connection,
            self.phase,
            self.renewal,
            self.operation,
            self.signer,
        ]
        .into_iter()
        .try_fold(Deadline::Never, |end, other| {
            other.passed(now).ok_or(WaitError::ForeignClock)?;
            end.earlier(other).ok_or(WaitError::ForeignClock)
        })
    }
}

/// Prepared, connected transport. A custom stream and clock must progress
/// together as required by BoundedIo. An ordinary socket uses system time.
pub struct Blocking<S> {
    stream: S,
    clock: BlockingClock,
    alarm: Alarm,
}

impl Blocking<TimedSocket> {
    pub fn tcp(socket: TimedSocket) -> Result<Self, WaitError> {
        Self::new(socket, BlockingClock::system())
    }
}

impl<S: BoundedIo> Blocking<S> {
    pub fn new(stream: S, clock: BlockingClock) -> Result<Self, WaitError> {
        if !stream.bounded() {
            return Err(WaitError::Unbounded);
        }
        let alarm = Alarm::off(clock.clock().clone());
        Ok(Self {
            stream,
            clock,
            alarm,
        })
    }

    pub fn clock(&self) -> &BlockingClock {
        &self.clock
    }

    /// Check immediately before each read, write or flush. Install the
    /// returned bound with the caller's persistent stream Operation.
    pub fn for_call(&mut self, waits: &Deadlines) -> Result<(&mut S, Bound), WaitError> {
        let end = waits.next(self.alarm.reading())?;
        self.alarm.set(end);
        if !self.stream.bounded() {
            return Err(WaitError::Unbounded);
        }
        Ok((
            &mut self.stream,
            Bound {
                cutoff: self.alarm.cutoff().clone(),
                write: WritePolicy::HardStop,
                transport: TransportTimeout::Keep,
            },
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{self, Read, Write};
    use straumr_base::time::{TimeBase, TimeSource};

    struct Stream(bool);
    impl BoundedIo for Stream {
        fn bounded(&self) -> bool {
            self.0
        }
    }
    impl Read for Stream {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            panic!("unexpected read")
        }
    }
    impl Write for Stream {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            panic!("unexpected write")
        }
        fn flush(&mut self) -> io::Result<()> {
            panic!("unexpected flush")
        }
    }

    #[test]
    fn signer_does_not_extend_login_or_starve_behind_socket_activity() {
        let now = Reading::system();
        let mut waits = Deadlines::default();
        assert_eq!(waits.next(now), Ok(Deadline::Never));
        waits.retry_signer(now);
        let later = now.saturating_add(limits::SIGNER_RETRY / 2);
        assert_eq!(
            waits.next(later),
            Ok(Deadline::after(now, limits::SIGNER_RETRY))
        );
        waits.phase = Deadline::At(later);
        assert_eq!(waits.next(later), Ok(waits.phase));
        waits.renewal = Deadline::At(now);
        assert_eq!(waits.next(later), Ok(waits.renewal));
        let other = TimeSource::new(())
            .base()
            .reading(now.on(TimeBase::System).unwrap());
        waits.operation = Deadline::At(other);
        assert_eq!(waits.next(now), Err(WaitError::ForeignClock));
    }

    #[test]
    fn promises_apply_only_to_the_next_call() {
        let clock = BlockingClock::system();
        assert!(matches!(
            Blocking::new(Stream(false), clock.clone()),
            Err(WaitError::Unbounded)
        ));
        let mut transport = Blocking::new(Stream(true), clock).unwrap();
        let now = Reading::system();
        let other = TimeSource::new(())
            .base()
            .reading(now.on(TimeBase::System).unwrap());
        let mut waits = Deadlines {
            phase: Deadline::At(other),
            ..Default::default()
        };
        assert!(matches!(
            transport.for_call(&waits),
            Err(WaitError::ForeignClock)
        ));
        waits.phase = Deadline::At(now);
        let (stream, bound) = transport.for_call(&waits).unwrap();
        assert_eq!(bound.cutoff.end(), Deadline::At(now));
        assert_eq!(bound.write, WritePolicy::HardStop);
        stream.0 = false;
        assert!(matches!(
            transport.for_call(&waits),
            Err(WaitError::Unbounded)
        ));
    }
}
