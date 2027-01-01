//! One owner of the wire. Body consumers only take bytes and return credit.
use super::*;
use crate::model::{HttpConnectionEnd, HttpFailure};
use crate::{
    body::Reader,
    tuning::session::{OUTPUT_HIGH_WATER, READ_BLOCK, UPLOAD_BLOCK},
};
use futures_lite::{AsyncRead, AsyncWrite};
use std::{
    collections::BTreeMap,
    panic::{AssertUnwindSafe, catch_unwind},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering::SeqCst},
    },
    task::{Context, Poll},
};
use straumr_base::{
    panics::{Contained, discard, to_each},
    wakers::wake,
};
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Retirement {
    ReuseDisabled,
    Http1Reset,
    Http1NonPersistent,
    #[cfg(any(test, feature = "h2"))]
    GoAway,
    StreamsExhausted,
    #[cfg(feature = "h2")]
    ResetsSpent,
    OutputStalled,
    IdleTimeout,
    IdleLimit,
    EvictedForHost,
    EvictedForClient,
    EvictedForOriginLimit,
    PoolClosed,
    AdmissionAbandoned,
    PeerClosed,
}
impl From<Retirement> for crate::model::HttpRetirement {
    fn from(reason: Retirement) -> Self {
        match reason {
            Retirement::ReuseDisabled => Self::ReuseDisabled,
            Retirement::Http1Reset => Self::Http1Reset,
            Retirement::Http1NonPersistent => Self::Http1NonPersistent,
            #[cfg(any(test, feature = "h2"))]
            Retirement::GoAway => Self::GoAway,
            Retirement::StreamsExhausted => Self::StreamsExhausted,
            #[cfg(feature = "h2")]
            Retirement::ResetsSpent => Self::ResetsSpent,
            Retirement::OutputStalled => Self::OutputStalled,
            Retirement::IdleTimeout => Self::IdleTimeout,
            Retirement::IdleLimit => Self::IdleLimit,
            Retirement::EvictedForHost => Self::EvictedForHost,
            Retirement::EvictedForClient => Self::EvictedForClient,
            Retirement::EvictedForOriginLimit => Self::EvictedForOriginLimit,
            Retirement::PoolClosed => Self::PoolClosed,
            Retirement::AdmissionAbandoned => Self::AdmissionAbandoned,
            Retirement::PeerClosed => Self::PeerClosed,
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stop {
    Retired(Retirement),
    Failure,
    AwaitAlert,
}
impl From<Retirement> for Stop {
    fn from(reason: Retirement) -> Self {
        Self::Retired(reason)
    }
}

use crate::goaway::PeerGoAway;
use straumr_base::{StreamId, time::Reading};
use straumr_host::stream::{Asked, LAST_ANSWER_TIME, ask_past_loss};
use straumr_http_core::ContinueState;

use crate::tuning::session::{FAREWELL_BYTES, FAREWELL_TIME, PUMP_STEPS_PER_POLL};
mod home;
mod http1;
#[cfg(feature = "h2")]
mod http2;

mod shutdown;
use crate::scheduler::{self as waiting, Calls, Claim, Permits, Sequence, Stamp, Waiting, slots};

pub(crate) use home::{Home, HomeId};

#[cfg(test)]
pub(crate) use admission::Line as TestLine;
pub(crate) use admission::Room;
use admission::{Capacity, Ending, Expiry, Job, JobId, Line, Next, Queued, Ready};
pub(crate) use admission::{Entry, Head, Loss, Progress, Reservation};
#[cfg(test)]
use {crate::tuning::pool::EXCESS_TIME, slots::Slots, std::task::Waker};

mod admission;
mod cleanup;
mod engine;
mod exchange;
mod pump;
mod state;
use cleanup::Bin;
use engine::{Engine, ExchangeEvent, Step, header_error};
use exchange::{Exchange, Transmission, WriteSpan};
pub(crate) use pump::spawn;
#[cfg(test)]
use pump::{Pump, pump};
use state::*;
mod submission;
pub(crate) use submission::{Prepared, Submission};

pub(crate) struct SessionConfig {
    pub h1: straumr_http_core::Limits,
    #[cfg(feature = "h2")]
    pub h2: straumr_http_core::h2::conn::ClientConfig,
    pub h1_read_ahead: crate::ReadAheadBytes,
    #[cfg(feature = "h2")]
    pub ping_timeout: straumr_base::time::Timeout<NonZeroDuration>,
    #[cfg(feature = "h2")]
    pub ping_interval: straumr_base::time::Timeout<NonZeroDuration>,
    pub head_timeout: straumr_base::time::Timeout,
    pub idle_timeout: straumr_base::time::Timeout,
    pub continue_timeout: straumr_base::time::Timeout,
    pub idle_pool: Option<straumr_base::time::Timeout>,
}
#[derive(Clone, Copy)]
struct PollInterval {
    asked: Reading,
    now: Reading,
}
#[cfg(test)]
impl PollInterval {
    fn at(now: Reading) -> Self {
        Self { asked: now, now }
    }
}

pub(crate) struct Deadlines {
    pub connect: Deadline,
    pub total: Deadline,
}

struct Timed {
    end: Deadline,
    kind: Reason,
}
impl Timed {
    fn earlier(self, other: Self) -> Self {
        if self.end <= other.end { self } else { other }
    }
}

/// What came of [`Session::judge`].
struct Verdict {
    /// The next deadline it looks at.
    next: Deadline,
    /// An exchange was failed, or there is something new to write.
    acted: bool,
}

mod cycle;
use cycle::{Action, Cycle};
/// One more, for the tests here.
#[cfg(test)]
pub(crate) fn connection() -> ClientConnection {
    ClientConnection::next(ClientPurpose::Application)
}

#[cfg(test)]
trait BeginTest: Engine {
    fn begin(
        &mut self,
        request: &Request,
        host: &OriginHost,
    ) -> Result<(Self::Key, Option<Self::Upload>)> {
        self.begin_prepared(JobId::FIRST, &Prepared::for_engine(request, host))
    }
}
#[cfg(test)]
impl<E: Engine> BeginTest for E {}
#[cfg(test)]
mod tests;
