//! What a final response means on its connection: whether it may be sent, how its body is
//! framed and what becomes of the connection behind it.
//!
//! A plan is made from a description of the exchange, without the connection, so refusing a
//! response cannot have changed anything. [`ServerConn`](super::ServerConn) applies the plan
//! and has nothing left to check.

use super::{
    BodyToken, CloseReason, Persistence, RequestHead, ResponseSource, Version,
    encoder::Encoder,
    lines::{CLOSE, push_framing, write_status_line},
};
use crate::{
    BodyLength, HandOff, InvalidState, OutgoingBody, Output, UsageError,
    field_line::write_field,
    message::{Announced, ResponseRules},
    method::Kind,
    status::ResponseKind,
};

/// What a response answers.
pub(super) struct Answering<'a> {
    /// The request's. For a head that was refused it is that of the request line, and `GET`
    /// if there was none.
    pub(super) method: Kind,
    pub(super) version: Version,
    /// What the request and the connection allow behind the response.
    pub(super) persistence: Persistence,
    /// No byte of the request is still to come.
    pub(super) read: bool,
    /// None for a head that was refused.
    pub(super) request: Option<RequestHead<'a>>,
}

impl Answering<'_> {
    /// The disposition of the connection with a response of this kind.
    fn persistence(
        &self,
        kind: ResponseKind,
        response: &ResponseSource<'_>,
    ) -> Result<Persistence, UsageError> {
        let ResponseKind::HandOff(transition) = kind else {
            return Ok(if response.close {
                self.persistence.restrict(CloseReason::Connection)
            } else if !self.read {
                self.persistence.restrict(CloseReason::UnreadBody)
            } else {
                self.persistence
            });
        };
        let incomplete = UsageError::InvalidState(InvalidState::IncompleteUpgrade);
        let request = self
            .request
            .filter(|request| self.read && (request.is_upgrade() || self.method == Kind::Connect));
        let request = request.ok_or(incomplete)?;
        if transition == HandOff::Upgrade {
            let protocol = response.upgrade.ok_or(incomplete)?;
            if !request.offers(protocol) {
                return Err(UsageError::UpgradeNotOffered);
            }
        }
        Ok(Persistence::HandOff(transition))
    }
}

/// What a response turned out to mean on its connection.
#[derive(Clone, Copy)]
pub(super) struct HeadPlan {
    pub(super) version: Version,
    /// The response brings its own `date`.
    pub(super) has_date: bool,
    pub(super) persistence: Persistence,
    pub(super) delivery: Delivery,
}

#[derive(Clone, Copy)]
pub(super) enum Delivery {
    /// The head is all there is, with the framing that it declares.
    Suppressed(Option<Encoder>),
    Raw(u64),
    Stream(BodyToken, Encoder),
}

impl Delivery {
    fn framing(self) -> Option<Encoder> {
        match self {
            Self::Suppressed(meta) => meta,
            Self::Raw(n) => Some(Encoder::Length(BodyLength::new(n))),
            Self::Stream(_, encoder) => Some(encoder),
        }
    }
}

impl HeadPlan {
    /// Everything that can refuse a response whose own errors have been looked for, which
    /// said whether it `has_date`.
    #[inline]
    pub(super) fn new(
        response: &ResponseSource<'_>,
        has_date: bool,
        to: &Answering<'_>,
    ) -> Result<Self, UsageError> {
        let body = response.body;
        let rules = ResponseRules::new(to.method, response.status.as_status());
        let kind = rules.kind;
        let announced = rules.announce(body)?;
        let mut persistence = to.persistence(kind, response)?;
        let framing = match announced {
            Announced::Nothing => None,
            Announced::Length(n) => Some(Encoder::Length(BodyLength::new(n))),
            Announced::Unmeasured if to.version == Version::Http10 => {
                // HEAD ends at the blank line even without a known length.
                // Whatever else ends the connection, the driver has to know
                // that its end is still part of this reply.
                if kind == ResponseKind::Body {
                    persistence = Persistence::CloseAfter(CloseReason::UntilClose);
                }
                Some(Encoder::CloseDelimited)
            }
            Announced::Unmeasured => Some(Encoder::Chunked),
        };

        // The engine alone decides whether content follows the head. An
        // answer without content (HEAD, 1xx, 204, 304, a tunnel) keeps the
        // framing fields it declared and is complete here, so no driver runs
        // a body producer for it, and body calls after it are refused like
        // after any finished response.
        let delivery = match body {
            _ if kind != ResponseKind::Body => Delivery::Suppressed(framing),
            OutgoingBody::Empty | OutgoingBody::Full(0) => Delivery::Suppressed(framing),
            OutgoingBody::Full(n) => Delivery::Raw(n),
            OutgoingBody::Length(_) | OutgoingBody::Chunked => Delivery::Stream(
                BodyToken::issue(),
                framing.expect("a streaming response announces framing"),
            ),
        };
        Ok(Self {
            version: to.version,
            has_date,
            delivery,
            persistence,
        })
    }

    /// Writes the head of the `response` that this was made for, whole.
    #[inline]
    pub(super) fn write(
        &self,
        response: &ResponseSource<'_>,
        date: Option<&[u8]>,
        out: &mut (impl Output + ?Sized),
    ) {
        write_status_line(out, response.status.as_status());
        if let Some(encoder) = self.delivery.framing() {
            push_framing(out, encoder);
        }
        match self.persistence {
            Persistence::CloseAfter(_) => out.put(CLOSE),
            Persistence::KeepAlive if self.version == Version::Http10 => {
                out.put(b"connection: keep-alive\r\n");
            }
            _ => {}
        }
        if let Some(date) = date.filter(|_| !self.has_date) {
            write_field(out, "date", date);
        }
        response.write_fields(out);
        out.put(b"\r\n");
    }
}
