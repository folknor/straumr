//! Upload budgets, parser progress and recovery after a read.
use crate::time::{Budget, Halt, Transfer};
use crate::{
    BodyLimit, FailureCause, ReceiveError, ServerConn, ServerEvent, UploadLimit,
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
    fn check(&self, now: straumr_base::time::Reading) -> Result<(), ReceiveError> {
        if self.end.passed(now).expect("one server clock") {
            return Err(ReceiveError::Timeout(UploadLimit::Total));
        }
        Ok(())
    }
    pub fn in_time(&self) -> Result<(), ReceiveError> {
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
    /// Decoded bytes still owed, including any buffered input. Unknown for chunked bodies.
    #[cfg(feature = "web")]
    left: Option<u64>,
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
            #[cfg(feature = "web")]
            left: None,
            pace: Pace::new(window),
            total,
            write,
        }
    }
    #[cfg(feature = "web")]
    pub fn expecting(mut self, length: Option<u64>) -> Self {
        self.left = length;
        self
    }

    /// What a look for a disconnect must leave for the parser.
    #[cfg(feature = "web")]
    pub fn owes(&self, conn: &ServerConn) -> Option<u64> {
        self.left
            .map(|left| left.saturating_sub(conn.remaining_input().len() as u64))
    }

    pub fn poll<'a>(
        &mut self,
        conn: &'a mut ServerConn,
        now: straumr_base::time::Reading,
    ) -> Result<UploadStep<'a>, ReceiveError> {
        let step = self.decode(conn, now);
        #[cfg(feature = "web")]
        match &step {
            Ok(UploadStep::Data(bytes)) => {
                if let Some(left) = &mut self.left {
                    *left = left.saturating_sub(bytes.len() as u64);
                }
            }
            Ok(UploadStep::End) | Err(_) => self.left = Some(0),
            Ok(UploadStep::Need(_)) => {}
        }
        step
    }
    fn decode<'a>(
        &mut self,
        conn: &'a mut ServerConn,
        now: straumr_base::time::Reading,
    ) -> Result<UploadStep<'a>, ReceiveError> {
        self.total.check(now)?;
        let due = conn.continue_due();
        match conn.poll().map_err(ReceiveError::from)? {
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
            | ServerEvent::Closed => Err(ReceiveError::Invariant),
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
    ) -> Result<UploadNeed, ReceiveError> {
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
    /// A failed read ends decoding. Only a successful wait spends time
    /// that a later read has to count.
    #[cfg(feature = "web")]
    pub fn received(
        &mut self,
        origin: ReadOrigin,
        result: Result<(), Failed>,
    ) -> Result<(), ReadFailure> {
        if let Err(failed) = result {
            self.left = Some(0);
            return Err(Self::failed(origin, failed));
        }
        if let ReadOrigin::Waited(start) = origin {
            let now = straumr_base::time::now(self.total.clock.as_ref());
            self.pace.watch(true, start);
            self.pace.watch(false, now);
        }
        Ok(())
    }
}

/// A callback can still answer some failures of its caller-supplied stream.
#[derive(Clone, Copy)]
pub(crate) enum ReadOrigin {
    Callback,
    #[cfg(feature = "web")]
    Waited(straumr_base::time::Reading),
    /// The blocking driver checks the body deadline even before an immediate read.
    #[cfg(feature = "web")]
    Probed,
    /// Joining more input to an existing packet checks no phase deadline.
    #[cfg(feature = "web")]
    Gather,
}
pub(crate) enum ReadFailure {
    Body(ReceiveError),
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
                ReadOrigin::Callback => return ReadFailure::Body(ReceiveError::Timeout(*limit)),
                #[cfg(feature = "web")]
                ReadOrigin::Probed | ReadOrigin::Waited(_) => {
                    return ReadFailure::Body(ReceiveError::Timeout(*limit));
                }
            },
            Halt::Lost(error) if matches!(origin, ReadOrigin::Callback) => {
                let kind = crate::time::said(error).kind();
                if !(straumr_host::failure::departed(crate::time::said(error))
                    || kind == io::ErrorKind::TimedOut)
                {
                    return ReadFailure::Body(ReceiveError::Io(std::sync::Arc::new(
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
    for origin in [
        ReadOrigin::Callback,
        ReadOrigin::Probed,
        ReadOrigin::Waited(straumr_base::time::Reading::system()),
    ] {
        assert!(matches!(
            UploadPump::failed(origin, expired()),
            ReadFailure::Body(ReceiveError::Timeout(UploadLimit::Total))
        ));
    }
}

#[cfg(feature = "web")]
#[test]
fn probing_and_gathering_leave_the_wait_budget_to_the_peer() {
    use crate::clock::hand;
    use std::time::Duration;
    use straumr_base::time::Timeout;
    let tick = Duration::from_secs(1);
    let mut pump = UploadPump::new(
        UploadTime::new(Deadline::Never, &hand::clock()),
        Timeout::After(3 * tick),
        Timeout::Off,
    )
    .expecting(Some(6));
    let mut conn = ServerConn::new();
    let head = b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 6\r\n\r\nab";
    assert_eq!(conn.feed(head), head.len());
    assert!(matches!(conn.poll(), Ok(ServerEvent::Request(_))));
    assert_eq!(pump.owes(&conn), Some(4));
    assert!(matches!(
        pump.poll(&mut conn, hand::now()),
        Ok(UploadStep::Data(b"ab"))
    ));
    assert_eq!(pump.owes(&conn), Some(4));
    for origin in [ReadOrigin::Probed, ReadOrigin::Gather] {
        hand::pass(tick);
        assert!(pump.received(origin, Ok(())).is_ok());
        assert_eq!(
            pump.pace.from(hand::now()),
            Deadline::At(hand::now() + 3 * tick)
        );
    }
    let start = hand::now();
    hand::pass(tick);
    assert!(pump.received(ReadOrigin::Waited(start), Ok(())).is_ok());
    assert_eq!(
        pump.pace.from(hand::now()),
        Deadline::At(hand::now() + 2 * tick)
    );
    let start = hand::now();
    hand::pass(tick);
    let failure = Failed::from(Halt::Budget(Budget::Body(UploadLimit::Progress)));
    assert!(matches!(
        pump.received(ReadOrigin::Waited(start), Err(failure)),
        Err(ReadFailure::Body(ReceiveError::Timeout(
            UploadLimit::Progress
        )))
    ));
    assert_eq!(
        pump.pace.from(hand::now()),
        Deadline::At(hand::now() + 2 * tick)
    );
    assert_eq!(pump.owes(&conn), Some(0));
}
