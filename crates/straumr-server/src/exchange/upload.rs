//! Upload budgets, parser progress and recovery after a read.
use crate::time::{Budget, Halt, Transfer};
use crate::{
    BodyError, BodyLimit, FailureCause, ServerConn, ServerEvent, UploadLimit,
    failure::Failed,
    pace::{self, Pace},
    time::Deadline,
};
use std::io;

/// How much of one body may be read, counted from its first byte whoever reads
/// it. `consumed` exceeds `ceiling` only after a refusal.
pub(crate) struct BodyBudget {
    ceiling: u64,
    consumed: u64,
}

#[derive(Debug)]
pub(crate) struct TooLarge;

/// The most that one Vec can hold, also on a narrow target.
pub(crate) struct CollectionCapacity(u64);
impl CollectionCapacity {
    pub(crate) fn new(limit: BodyLimit) -> Self {
        Self(limit.0.min(isize::MAX as u64))
    }
    #[cfg(feature = "multipart")]
    pub(crate) fn remaining(self, used: usize) -> usize {
        usize::try_from(self.0)
            .unwrap_or(usize::MAX)
            .saturating_sub(used)
    }
}

impl BodyBudget {
    pub(crate) fn collection(limit: BodyLimit) -> BodyBudget {
        BodyBudget {
            ceiling: CollectionCapacity::new(limit).0,
            consumed: 0,
        }
    }
    #[cfg(feature = "web")]
    pub(crate) fn unlimited() -> BodyBudget {
        BodyBudget {
            ceiling: u64::MAX,
            consumed: 0,
        }
    }

    /// Refuse a body that is known to be too long. This spends nothing.
    pub(crate) fn admit(&self, length: Option<u64>) -> Result<(), TooLarge> {
        if length.is_some_and(|n| n > self.ceiling) {
            Err(TooLarge)
        } else {
            Ok(())
        }
    }

    /// Hold the body to one more limit, or refuse it if it is known to be, or
    /// has already been, longer. A second time changes nothing, and a body that
    /// was refused stays so under a wider limit.
    #[cfg(feature = "web")]
    pub(crate) fn restrict(
        &mut self,
        limit: BodyLimit,
        length: Option<u64>,
    ) -> Result<(), TooLarge> {
        self.ceiling = self.ceiling.min(limit.0);
        self.admit(Some(self.consumed))?;
        self.admit(length)
    }

    pub(crate) fn take(&mut self, n: usize) -> Result<(), TooLarge> {
        let consumed = self.consumed.checked_add(n as u64);
        self.consumed = consumed.filter(|n| *n <= self.ceiling).ok_or(TooLarge)?;
        Ok(())
    }

    /// The cap is on what is still to be read.
    #[cfg(feature = "web")]
    pub(crate) fn restrict_collection(&mut self, cap: BodyLimit) {
        let end = self.consumed.saturating_add(CollectionCapacity::new(cap).0);
        self.ceiling = self.ceiling.min(end);
    }

    /// Bytes that can still be delivered into the caller's buffer.
    #[cfg(feature = "web")]
    pub(crate) fn read_size(&self, available: usize) -> usize {
        let left = self.ceiling.saturating_sub(self.consumed);
        available.min(usize::try_from(left).unwrap_or(usize::MAX))
    }
}

pub(crate) fn declared_length(framing: impl Into<straumr_http_core::BodySize>) -> Option<u64> {
    match framing.into() {
        straumr_http_core::BodySize::Length(n) => Some(n.get()),
        straumr_http_core::BodySize::Empty | straumr_http_core::BodySize::Unmeasured => None,
    }
}

/// The same total covers decoding and delivery, even after the driver
/// has handed buffered bytes to a reader on another thread.
#[derive(Clone)]
pub(crate) struct UploadTime {
    pub end: Deadline,
    clock: std::sync::Arc<dyn straumr_base::time::Clock>,
}
impl UploadTime {
    pub fn new(end: Deadline, clock: &std::sync::Arc<dyn straumr_base::time::Clock>) -> Self {
        Self {
            end,
            clock: std::sync::Arc::clone(clock),
        }
    }
    fn check(&self, now: straumr_base::time::Reading) -> Result<(), BodyError> {
        if self.end.passed(now).expect("one server clock") {
            return Err(BodyError::Timeout(UploadLimit::Total));
        }
        Ok(())
    }
    pub fn in_time(&self) -> Result<(), BodyError> {
        if self.end == Deadline::Never {
            return Ok(());
        }
        self.check(straumr_base::time::now(self.clock.as_ref()))
    }
}

/// The parser and the upload timer advance together. Continue is asked for
/// only once input is needed: content that came with the head answers the
/// expectation by itself (RFC 9110 section 10.1.1).
pub(crate) struct UploadPump {
    pace: Pace,
    total: UploadTime,
    write: straumr_base::time::Timeout,
}
pub(crate) enum UploadStep<'a> {
    Need(UploadNeed),
    Data(&'a [u8]),
    End,
}
/// What has to happen before the parser can go on.
pub(crate) enum UploadNeed {
    Continue(Deadline),
    Read(Deadline, UploadLimit),
}

impl UploadPump {
    pub fn new(
        total: UploadTime,
        window: straumr_base::time::Timeout,
        write: straumr_base::time::Timeout,
    ) -> Self {
        Self {
            pace: Pace::new(window),
            total,
            write,
        }
    }
    pub fn poll<'a>(
        &mut self,
        conn: &'a mut ServerConn,
        now: straumr_base::time::Reading,
    ) -> Result<UploadStep<'a>, BodyError> {
        self.total.check(now)?;
        let due = conn.continue_due();
        match conn.poll().map_err(BodyError::from)? {
            ServerEvent::Body(bytes) => {
                self.total.in_time()?;
                self.pace.moved(bytes.len());
                Ok(UploadStep::Data(bytes))
            }
            ServerEvent::NeedInput => Ok(UploadStep::Need(self.next(now, due))),
            ServerEvent::RequestEnd => self.total.in_time().map(|()| UploadStep::End),
            ServerEvent::Trailers(_)
            | ServerEvent::Request(_)
            | ServerEvent::AwaitingResponse
            | ServerEvent::Upgraded
            | ServerEvent::Closed => Err(BodyError::Invariant),
        }
    }
    /// What to do for the parser once it has asked for input, with its time
    /// counted from now. Asking changes nothing, so whoever may not wait can
    /// leave it to somebody else.
    #[cfg(feature = "web")]
    pub fn need(
        &self,
        now: straumr_base::time::Reading,
        due: bool,
    ) -> Result<UploadNeed, BodyError> {
        self.total.check(now)?;
        Ok(self.next(now, due))
    }
    fn next(&self, now: straumr_base::time::Reading, due: bool) -> UploadNeed {
        if due {
            UploadNeed::Continue(
                Deadline::after(now, self.write)
                    .earlier(self.total.end)
                    .expect("one connection clock"),
            )
        } else {
            let (end, limit) = pace::first(self.pace.from(now), self.total.end);
            UploadNeed::Read(end, limit)
        }
    }
    /// The interim response, to be sent now. It is asked for no more. That the engine
    /// refuses it is no failure of the connection.
    pub fn interim(&mut self, conn: &mut ServerConn) -> Result<Vec<u8>, Failed> {
        let mut out = Vec::new();
        let made = conn.send_continue(&mut out);
        made.map_err(|error| Failed::internal(io::Error::other(error)))?;
        Ok(out)
    }
    /// The client was waited for, from `start` until `now`.
    #[cfg(feature = "web")]
    pub fn waited(&mut self, start: straumr_base::time::Reading, now: straumr_base::time::Reading) {
        self.pace.watch(true, start);
        self.pace.watch(false, now);
    }
}

/// Only a waited read can spend a phase budget. A callback can still
/// answer some failures of its caller-supplied stream.
#[derive(Clone, Copy)]
pub(crate) enum ReadOrigin {
    Callback,
    #[cfg(feature = "web")]
    Waited,
    #[cfg(feature = "web")]
    Gather,
}
pub(crate) enum ReadFailure {
    Body(BodyError),
    Wire(Failed),
    Fault(Failed),
}
/// A parser asks only with space. A short read of zero is therefore EOF.
pub(crate) enum Input {
    Eof,
    Bytes(std::num::NonZeroUsize),
}
impl Input {
    pub fn checked(offered: usize, read: Transfer<usize>) -> Transfer<Self> {
        let n = straumr_base::Transfer::Read
            .check(offered, read?)
            .map_err(io::Error::from)?;
        Ok(std::num::NonZeroUsize::new(n).map_or(Self::Eof, Self::Bytes))
    }
}
impl UploadPump {
    pub fn feed(conn: &mut ServerConn, read: Transfer<Input>) -> Result<(), Failed> {
        match read? {
            Input::Eof => conn.feed_eof(),
            Input::Bytes(n) => conn
                .commit(n.get())
                .map_err(|error| Failed::internal(error.into()))?,
        }
        Ok(())
    }

    pub fn failed(origin: ReadOrigin, failed: Failed) -> ReadFailure {
        if matches!(
            failed.cause,
            FailureCause::Internal | FailureCause::Invariant
        ) {
            return ReadFailure::Fault(failed);
        }
        match &failed.error {
            Halt::Budget(Budget::Body(limit)) => match origin {
                #[cfg(feature = "web")]
                ReadOrigin::Gather => {}
                ReadOrigin::Callback => return ReadFailure::Body(BodyError::Timeout(*limit)),
                #[cfg(feature = "web")]
                ReadOrigin::Waited => return ReadFailure::Body(BodyError::Timeout(*limit)),
            },
            Halt::Lost(error) if matches!(origin, ReadOrigin::Callback) => {
                let kind = crate::time::said(error).kind();
                if !(straumr_host::failure::departed(crate::time::said(error))
                    || kind == io::ErrorKind::TimedOut)
                {
                    return ReadFailure::Body(BodyError::Io(std::sync::Arc::new(
                        failed.into_error(),
                    )));
                }
            }
            Halt::Lost(_) | Halt::Over(_) | Halt::CalledBack | Halt::Budget(_) => {}
        }
        ReadFailure::Wire(failed)
    }
}

#[cfg(all(test, feature = "web"))]
#[test]
fn gathering_cannot_charge_a_phase_timeout() {
    let expired = || Failed::from(Halt::Budget(Budget::Body(UploadLimit::Total)));
    assert!(matches!(
        UploadPump::failed(ReadOrigin::Gather, expired()),
        ReadFailure::Wire(_)
    ));
    for origin in [ReadOrigin::Callback, ReadOrigin::Waited] {
        assert!(matches!(
            UploadPump::failed(origin, expired()),
            ReadFailure::Body(BodyError::Timeout(UploadLimit::Total))
        ));
    }
}
