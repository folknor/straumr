//! Admission, wire announcement and delivery of a final response.
use super::*;
impl ServerConn {
    /// Checks everything about `response` that could refuse it, and holds the
    /// connection until the head is [committed](PreparedResponse::commit) or
    /// the preparation is dropped. Nothing is written and the connection does
    /// not change before the commit, which cannot fail. For a driver that has
    /// something to do only if the response will go out, and that may then
    /// still decide on another one: reserve a worker, say, or run a producer.
    ///
    /// # Errors
    ///
    /// As [`respond`](Self::respond).
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{BodyPlan, FinalStatus, Response, ServerConn, ServerEvent, UsageError};
    ///
    /// let mut conn = ServerConn::new();
    /// let _ = conn.feed(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
    /// while !matches!(conn.poll()?, ServerEvent::RequestEnd) {}
    /// let bad = Response::new(FinalStatus::OK).header("a b", "x").chunked();
    /// assert_eq!(conn.prepare_response(&bad).err(), Some(UsageError::InvalidHeaderName.at(straumr_http_core::FieldSection::Response,0)));
    ///
    /// let stream = Response::new(FinalStatus::OK).chunked();
    /// assert!(conn.prepare_response(&stream)?.streams());
    /// // Nobody can write that body after all, so say so instead.
    /// let busy = Response::new(FinalStatus::SERVICE_UNAVAILABLE);
    /// let mut out = Vec::new();
    /// assert_eq!(conn.prepare_response(&busy)?.commit(None, &mut out), BodyPlan::None);
    /// assert!(out.starts_with(b"HTTP/1.1 503 "));
    /// # Ok::<(), std::io::Error>(())
    /// ```
    pub fn prepare_response<'a>(
        &'a mut self,
        response: impl Into<ResponseSource<'a>>,
    ) -> Result<PreparedResponse<'a>, UsageError> {
        let response = response.into();
        let plan = self.plan_response(&response)?;
        Ok(PreparedResponse {
            conn: self,
            response,
            plan,
        })
    }

    /// The method a response answers: the request's, for a failed head that of
    /// its request line, and `GET` if there was none.
    pub(super) fn answer_method(&self) -> Kind {
        match &self.state {
            RequestPhase::Active(exchange) => exchange.info.method,
            RequestPhase::Upgraded(info, _) => info.method,
            RequestPhase::Failed { method, .. } => method.unwrap_or(Kind::Get),
            _ => Kind::Get,
        }
    }

    fn response_version(&self) -> Result<Version, UsageError> {
        match (&self.state, self.state.response()) {
            (RequestPhase::Active(exchange), ResponsePhase::Idle) => Ok(exchange.info.version),
            (RequestPhase::Failed { version, .. }, ResponsePhase::Idle) => {
                Ok(version.unwrap_or(Version::Http10))
            }
            (RequestPhase::Head | RequestPhase::Preface, _) => {
                Err(UsageError::InvalidState(crate::InvalidState::NoRequest))
            }
            (RequestPhase::Upgraded(..) | RequestPhase::Closed(_), _) => Err(
                UsageError::InvalidState(crate::InvalidState::ConnectionGone),
            ),
            _ => Err(UsageError::InvalidState(
                crate::InvalidState::AlreadyResponding,
            )),
        }
    }

    fn response_persistence(
        &self,
        kind: ResponseKind,
        upgrade: Option<&[u8]>,
        close: bool,
    ) -> Result<Persistence, UsageError> {
        if let ResponseKind::HandOff(transition) = kind {
            let complete = matches!(&self.state, RequestPhase::Active(exchange)
                if exchange.read() && (exchange.info.upgrade || exchange.info.method == Kind::Connect));
            if !complete || (transition == HandOff::Upgrade && upgrade.is_none()) {
                return Err(UsageError::InvalidState(
                    crate::InvalidState::IncompleteUpgrade,
                ));
            }
            if transition == HandOff::Upgrade
                && !upgrade.is_some_and(|p| self.request().is_some_and(|r| r.offers(p)))
            {
                return Err(UsageError::UpgradeNotOffered);
            }
            Ok(Persistence::HandOff(transition))
        } else if close {
            Ok(self.persistence().restrict(CloseReason::Connection))
        } else if matches!(&self.state, RequestPhase::Active(exchange) if !exchange.read()) {
            Ok(self.persistence().restrict(CloseReason::UnreadBody))
        } else {
            Ok(self.persistence())
        }
    }

    /// Everything that can refuse a response, without touching the
    /// connection. The plan holds for as long as neither changes.
    #[inline(always)]
    fn plan_response(&self, spec: &ResponseSource<'_>) -> Result<HeadPlan, UsageError> {
        // Builder errors (a Response) or field errors (a borrowed head)
        // come first, as when a Response is written.
        let has_date = spec.check()?;
        let version = self.response_version()?;
        let (status, body, upgrade, close) = (spec.status, spec.body, spec.upgrade, spec.close);
        let selection = Selection::check(status, upgrade)?;
        let rules = crate::message::ResponseRules::new(self.answer_method(), status.as_status());
        let kind = rules.kind;
        let announced = rules.announce(body)?;
        let mut persistence = self.response_persistence(kind, selection.protocol(), close)?;
        let framing = match announced {
            Announced::Nothing => None,
            Announced::Length(n) => Some(Encoder::Length(BodyLength::new(n))),
            Announced::Unmeasured if version == Version::Http10 => {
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
        Ok(HeadPlan {
            version,
            has_date,
            delivery,
            persistence,
        })
    }

    /// Writes the head `plan` was made for and moves the connection on.
    #[inline(always)]
    fn commit_response<O: Output + ?Sized>(
        &mut self,
        spec: &ResponseSource<'_>,
        plan: HeadPlan,
        date: Option<&[u8]>,
        out: &mut O,
    ) -> BodyPlan {
        let HeadPlan {
            version,
            has_date,
            delivery,
            persistence,
        } = plan;
        write_status_line(out, spec.status.as_status());
        if let Some(encoder) = delivery.framing() {
            push_framing(out, encoder);
        }
        match persistence {
            Persistence::CloseAfter(_) => out.put(crate::wire::CLOSE),
            Persistence::KeepAlive if version == Version::Http10 => {
                out.put(b"connection: keep-alive\r\n");
            }
            _ => {}
        }
        if let Some(date) = date.filter(|_| !has_date) {
            write_field(out, "date", date);
        }
        spec.write_fields(out);
        out.put(b"\r\n");

        match &mut self.state {
            RequestPhase::Active(exchange) => {
                if let Some(transition) = persistence.hand_off() {
                    // A trailer section that was reported is passed over by
                    // the next poll, which will not come. It is still the
                    // request's, not input of the new protocol.
                    if let BodyRead::Reading { decoder, .. } = &exchange.body {
                        decoder.release(&mut self.buf);
                    }
                    self.state = RequestPhase::Upgraded(exchange.info, transition);
                } else {
                    exchange.persistence = persistence;
                }
            }
            RequestPhase::Failed { .. } => self.state = RequestPhase::Closed(persistence),
            _ => unreachable!("response_version checked the phase"),
        }
        match delivery {
            Delivery::Stream(token, encoder) => {
                match &mut self.state {
                    RequestPhase::Active(exchange) => {
                        exchange.response = ResponsePhase::Streaming { token, encoder }
                    }
                    RequestPhase::Closed(close) => {
                        self.state = RequestPhase::Finishing(*close, token, encoder);
                    }
                    _ => unreachable!("a handoff has no streaming body"),
                }
                BodyPlan::Stream(token)
            }
            Delivery::Raw(_) | Delivery::Suppressed(_) => {
                if let RequestPhase::Active(exchange) = &mut self.state {
                    exchange.response = ResponsePhase::Sent;
                }
                self.requests_served += 1;
                if let Delivery::Raw(n) = delivery {
                    BodyPlan::Raw(n)
                } else {
                    BodyPlan::None
                }
            }
        }
    }
}
/// What a response turned out to mean on its connection.
#[derive(Clone, Copy)]
struct HeadPlan {
    version: Version,
    /// The response brings its own `date`.
    has_date: bool,
    persistence: Persistence,
    delivery: Delivery,
}

#[derive(Clone, Copy)]
enum Delivery {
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

enum Selection<'a> {
    Ordinary,
    Switch(&'a [u8]),
    Advertise(&'a [u8]),
}
impl<'a> Selection<'a> {
    fn check(status: crate::FinalStatus, upgrade: Option<&'a [u8]>) -> Result<Self, UsageError> {
        match (status.as_u16(), upgrade) {
            (101, Some(p)) => {
                check_upgrade_protocol(p)?;
                Ok(Self::Switch(p))
            }
            (426, Some(p)) => {
                check_advertised_protocols(p)?;
                Ok(Self::Advertise(p))
            }
            (101 | 426, None) => Err(UsageError::InvalidState(
                crate::InvalidState::MissingUpgrade,
            )),
            (_, Some(_)) => Err(UsageError::InvalidState(
                crate::InvalidState::UpgradeNeeds101Or426,
            )),
            (_, None) => Ok(Self::Ordinary),
        }
    }
    fn protocol(self) -> Option<&'a [u8]> {
        match self {
            Self::Ordinary => None,
            Self::Switch(p) | Self::Advertise(p) => Some(p),
        }
    }
}

/// A response that will be accepted, from
/// [`ServerConn::prepare_response`]. Dropping it leaves the connection as it
/// was, still waiting for a response.
#[must_use]
pub struct PreparedResponse<'a> {
    conn: &'a mut ServerConn,
    response: ResponseSource<'a>,
    plan: HeadPlan,
}

impl PreparedResponse<'_> {
    /// Whether the caller has a body to produce after the head: the commit
    /// will return [`BodyPlan::Stream`].
    #[must_use]
    pub fn streams(&self) -> bool {
        matches!(self.plan.delivery, Delivery::Stream(..))
    }

    /// Makes this the last response of the connection, for a driver that has
    /// learned so since it was prepared. The head says so, and the connection
    /// itself knows from the commit on. A handoff to another protocol stays.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{FinalStatus, Response, ServerConn, ServerEvent};
    ///
    /// let mut conn = ServerConn::new();
    /// let _ = conn.feed(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n");
    /// while !matches!(conn.poll()?, ServerEvent::RequestEnd) {}
    /// let response = Response::new(FinalStatus::NO_CONTENT);
    /// let mut out = Vec::new();
    /// let mut prepared = conn.prepare_response(&response)?;
    /// prepared.close();
    /// prepared.commit(None, &mut out);
    /// assert!(out.ends_with(b"connection: close\r\n\r\n"));
    /// assert!(!conn.persistence().is_keep_alive());
    /// # Ok::<(), std::io::Error>(())
    /// ```
    pub fn close(&mut self) {
        self.plan.persistence = self.plan.persistence.restrict(CloseReason::Disabled);
    }

    /// Writes the head with
    /// `date`, if given, as its `date` field unless the response has its own.
    pub fn commit(self, date: Option<&HttpDate>, out: &mut (impl Output + ?Sized)) -> BodyPlan {
        let date = date.map(|d| &d.as_bytes()[..]);
        self.conn
            .commit_response(&self.response, self.plan, date, out)
    }
}

/// The immutable input to response preparation. Both representations
/// supply the same metadata. Only the storage of their fields differs.
pub struct ResponseSource<'a> {
    status: crate::FinalStatus,
    body: OutgoingBody,
    close: bool,
    upgrade: Option<&'a [u8]>,
    fields: Lines<'a>,
}
enum Lines<'a> {
    Built(&'a Response),
    Borrowed(&'a [(&'a str, &'a [u8])], Option<&'a str>),
}
impl<'a> From<&'a Response> for ResponseSource<'a> {
    fn from(r: &'a Response) -> Self {
        Self {
            status: r.status(),
            body: r.outgoing_body(),
            close: r.close,
            upgrade: r.upgrade_protocol(),
            fields: Lines::Built(r),
        }
    }
}
impl<'a> From<&'a ResponseHeadRef<'a>> for ResponseSource<'a> {
    fn from(r: &'a ResponseHeadRef<'a>) -> Self {
        Self {
            status: r.status,
            body: r.body,
            close: r.close,
            upgrade: r.upgrade.map(str::as_bytes),
            fields: Lines::Borrowed(r.fields, r.upgrade),
        }
    }
}
impl ResponseSource<'_> {
    fn check(&self) -> Result<bool, UsageError> {
        let fields = match self.fields {
            Lines::Built(r) => {
                r.validate()?;
                return Ok(r.has_date());
            }
            Lines::Borrowed(fields, _) => fields,
        };
        if let Some(protocol) = self.upgrade {
            if self.status == 426 {
                check_advertised_protocols(protocol)?;
            } else {
                check_upgrade_protocol(protocol)?;
            }
        }
        let mut has_date = false;
        for (index, &(name, value)) in fields.iter().enumerate() {
            has_date |= check_response_field(name, value)
                .map_err(|e| e.at(crate::FieldSection::Response, index))?;
        }
        Ok(has_date)
    }

    fn write_fields<O: Output + ?Sized>(&self, out: &mut O) {
        let (fields, upgrade) = match self.fields {
            Lines::Built(r) => return out.put(r.fields()),
            Lines::Borrowed(fields, upgrade) => (fields, upgrade),
        };
        if let Some(protocol) = upgrade {
            // The same lines, in the same place, as
            // Response::switching_protocols and upgrade_required write.
            for (name, value) in crate::headers::upgrade_fields(protocol) {
                write_field(out, name, value);
            }
        }
        for &(name, value) in fields {
            write_field(out, name, value);
        }
    }
}
