//! How much of the output can have reached the server.
//!
//! Two questions hang on it. A reply counts only if its request had been sent before the
//! first byte of the reply came. And when a session ends, a request of which the last byte was
//! never offered to the writer was surely not carried out, while any other may have been. A
//! driver must be able to err in one direction alone: towards "may have been".

use std::fmt;
use std::sync::{Arc, OnceLock};

use super::{Session, SessionError, Ticket};
use crate::model::OutputBytes;
use straumr_base::ids::SessionId;

/// A position in all the output of a session.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct OutputPosition(u64);

impl OutputPosition {
    /// Where a request ends that is never sent. No writer gets there.
    pub(super) const NEVER: Self = Self(u64::MAX);

    pub(crate) fn after(self, bytes: usize) -> Self {
        Self(self.0.saturating_add(bytes as u64))
    }
}

/// How a driver has used its session wrongly. What the call was to do has not been done.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Misuse {
    /// More output was said to be consumed than there was.
    OutputCount,
    /// The session has an [`OutputLog`], which alone accounts for its output and its input, or
    /// it was asked for a second one.
    Logged,
    /// The log or the arrival is of another session.
    Foreign,
    /// The log counts bytes that the session never gave out.
    Unaccounted,
    /// A write was offered before the one under way had its result.
    OfferPending,
    /// A result was given for a write that was not offered.
    NoOffer,
    /// The writer claimed more bytes than it was offered. [`OutputLog::lose`] is for a writer
    /// whose word cannot be trusted.
    OfferCount,
    /// A write was offered after the output had ended.
    OutputEnded,
}

impl fmt::Display for Misuse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::OutputCount => "the driver consumed more than the available output",
            Self::Logged => "the output log alone accounts for this session",
            Self::Foreign => "the evidence is of another session",
            Self::Unaccounted => "the output log counts more than the session gave out",
            Self::OfferPending => "a write was offered while another was under way",
            Self::NoOffer => "a write that was not offered has a result",
            Self::OfferCount => "the writer claimed more than it was offered",
            Self::OutputEnded => "a write was offered after the end of the output",
        })
    }
}

impl std::error::Error for Misuse
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for Misuse {}

/// What can have become of a request by the time the output has ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Delivery {
    /// Its last byte was never offered to the writer, so the server cannot have acted on it.
    NotSent,
    /// The server may have all of it.
    MaybeSent,
}

/// What the writer had done by the time when some bytes arrived.
///
/// A read can race the return of a single write. The result of that one is kept apart from
/// later writes, also from a retry of the very same bytes.
#[derive(Clone)]
pub struct Arrival {
    session: SessionId,
    confirmed: OutputPosition,
    possible: OutputPosition,
    offer: Option<Arc<OnceLock<OutputPosition>>>,
}

impl fmt::Debug for Arrival {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Arrival")
            .field("session", &self.session)
            .field("confirmed", &self.confirmed)
            .field("possible", &self.possible)
            .finish_non_exhaustive()
    }
}

impl Arrival {
    pub(super) fn direct(session: SessionId, sent: OutputPosition) -> Self {
        Self {
            session,
            confirmed: sent,
            possible: sent,
            offer: None,
        }
    }

    pub(super) fn session(&self) -> SessionId {
        self.session
    }

    /// How much had been sent, for a request that ends at `end`. `None` as long as that hangs
    /// on a write without a result.
    pub(super) fn sent(&self, end: OutputPosition) -> Option<OutputPosition> {
        if end > self.confirmed
            && end <= self.possible
            && let Some(result) = &self.offer
        {
            return result.get().copied();
        }
        Some(self.confirmed)
    }

    pub(super) fn is_unresolved(&self) -> bool {
        self.offer
            .as_ref()
            .is_some_and(|result| result.get().is_none())
    }

    /// Whether nothing about the writer has changed between the two.
    #[cfg(any(test, straumr_sftp_peer))]
    pub(crate) fn is_same(&self, other: &Self) -> bool {
        self.session == other.session
            && self.confirmed == other.confirmed
            && self.possible == other.possible
            && match (&self.offer, &other.offer) {
                (None, None) => true,
                (Some(a), Some(b)) => Arc::ptr_eq(a, b),
                _ => false,
            }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Writing {
    /// No write is under way.
    Idle,
    /// So many bytes were offered in a write without a result.
    Offered(usize),
    /// So many were offered in the last one, and nobody will ever know how many were taken.
    Lost(usize),
}

/// The account of the one writer of a session, for a driver that queues output or writes on a
/// thread of its own.
///
/// A session gives out one, by [`Session::output_log`], and from then on believes no other
/// account of its output: a second could be behind the first and turn "may have been sent" into
/// "was not". Keep it beside the queue and under the same lock. Offer each write before it
/// begins, and say how it ended before the next.
#[derive(Debug)]
pub struct OutputLog {
    session: SessionId,
    confirmed: OutputPosition,
    writing: Writing,
    /// Allocated only when something arrives during a write.
    result: Option<Arc<OnceLock<OutputPosition>>>,
    /// No other write may begin.
    sealed: bool,
}

impl OutputLog {
    #[cfg(any(test, straumr_sftp_peer))]
    pub(crate) fn session(&self) -> SessionId {
        self.session
    }

    /// A write of `bytes` begins. Without this the writer must not be called.
    pub fn offer(&mut self, bytes: OutputBytes) -> Result<(), Misuse> {
        if self.sealed {
            return Err(Misuse::OutputEnded);
        }
        if self.writing != Writing::Idle {
            return Err(Misuse::OfferPending);
        }
        self.writing = Writing::Offered(bytes.get());
        Ok(())
    }

    /// The write under way took `count` bytes, which can be none. One that ends after the
    /// output has is settled as well.
    pub fn settle(&mut self, count: OutputBytes) -> Result<(), Misuse> {
        let Writing::Offered(offered) = self.writing else {
            return Err(Misuse::NoOffer);
        };
        if count.get() > offered {
            return Err(Misuse::OfferCount);
        }
        self.confirmed = self.confirmed.after(count.get());
        self.writing = Writing::Idle;
        self.publish();
        Ok(())
    }

    /// Nobody will know how much the write under way took: the writer panicked, or claimed an
    /// impossible count. All of it may have arrived, none of it makes a reply valid, and no
    /// other write may follow.
    pub fn lose(&mut self) {
        if let Writing::Offered(offered) = self.writing {
            self.writing = Writing::Lost(offered);
        }
        self.sealed = true;
        self.publish();
    }

    fn publish(&mut self) {
        if let Some(result) = self.result.take() {
            // The log has the only right to it, and takes it out to use it.
            let _published = result.set(self.confirmed);
        }
    }

    /// Goes with the bytes that have just been read.
    pub fn arrival(&mut self) -> Arrival {
        let offer = matches!(self.writing, Writing::Offered(_))
            .then(|| Arc::clone(self.result.get_or_insert_with(Default::default)));
        Arrival {
            session: self.session,
            confirmed: self.confirmed,
            possible: self.possible(),
            offer,
        }
    }

    /// What the writer has taken for certain. Any change is progress.
    pub(crate) fn confirmed(&self) -> OutputPosition {
        self.confirmed
    }

    fn possible(&self) -> OutputPosition {
        match self.writing {
            Writing::Idle => self.confirmed,
            Writing::Offered(bytes) | Writing::Lost(bytes) => self.confirmed.after(bytes),
        }
    }
}

/// Where the output has ended.
#[derive(Debug, Clone, Copy)]
pub(super) struct End {
    /// No more than this can have reached the server.
    possible: OutputPosition,
    /// The reply to what ends behind this would not count, so nobody waits for it. That is
    /// less than `possible` only after [`OutputLog::lose`].
    answerable: OutputPosition,
}

/// Who accounts for what the session has given out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Account {
    /// The driver, which writes all that it takes.
    Direct,
    /// The one [`OutputLog`].
    Logged,
}

impl Session {
    /// The account of a writer with a queue. It begins with what was consumed so far, all of
    /// which the driver has then sent.
    ///
    /// The session gives one, once. From then on it refuses [`Session::receive`] and
    /// [`Session::end_output`], which take it for granted that what was consumed was sent.
    pub fn output_log(&mut self) -> Result<OutputLog, SessionError> {
        if self.account == Account::Logged {
            return Err(Misuse::Logged.into());
        }
        self.account = Account::Logged;
        Ok(OutputLog {
            session: self.id,
            confirmed: self.sent,
            writing: Writing::Idle,
            result: None,
            sealed: self.ended_at.is_some(),
        })
    }

    /// Nothing more will be written, and all that was consumed may have arrived. This is for a
    /// driver without an [`OutputLog`].
    ///
    /// The rest of the output is dropped and no request is taken any more. Replies to what was
    /// sent can still come. [`Session::delivery`] then says of each request whether the server
    /// can have it. Doing this again changes nothing.
    pub fn end_output(&mut self) -> Result<(), SessionError> {
        if self.account == Account::Logged {
            return Err(Misuse::Logged.into());
        }
        self.end_output_at(End {
            possible: self.sent,
            answerable: self.sent,
        });
        Ok(())
    }

    /// As [`Session::end_output`], by the account of the writer, which cannot begin another
    /// write after this. One under way counts in full, however it ends.
    pub fn end_logged_output(&mut self, log: &mut OutputLog) -> Result<(), SessionError> {
        if log.session != self.id {
            return Err(Misuse::Foreign.into());
        }
        if self.ended_at.is_some() {
            // The output is gone by now, and there is nothing to hold the log against.
            log.sealed = true;
            return Ok(());
        }
        let possible = log.possible();
        if possible > self.sent.after(self.output().len()) {
            return Err(Misuse::Unaccounted.into());
        }
        log.sealed = true;
        self.end_output_at(End {
            possible,
            answerable: match log.writing {
                Writing::Lost(_) => log.confirmed,
                Writing::Idle | Writing::Offered(_) => possible,
            },
        });
        Ok(())
    }

    fn end_output_at(&mut self, end: End) {
        if self.ended_at.is_none() {
            self.ended_at = Some(end);
            self.output = Vec::new();
            self.written = 0;
        }
    }

    /// Whether the output has ended.
    pub fn output_has_ended(&self) -> bool {
        self.ended_at.is_some()
    }

    /// What can have become of a request. `None` for one of another session, and before the
    /// output has ended, since until then more can be sent.
    pub fn delivery<R>(&self, ticket: Ticket<R>) -> Option<Delivery> {
        let end = self.ended_at?.possible;
        (ticket.session == self.id).then_some(if ticket.end <= end {
            Delivery::MaybeSent
        } else {
            Delivery::NotSent
        })
    }

    /// Whether INIT or an unanswered request fits within the output handed
    /// to the driver. With a queue this includes bytes still waiting to be
    /// written. After output ends, the frozen writer account determines
    /// which replies can still arrive.
    pub fn awaits_reply(&self) -> bool {
        let sent = self.ended_at.map_or(self.sent, |end| end.answerable);
        !self.has_version() && self.opening <= sent || self.awaits_before(sent)
    }
}
