//! Validate request framing, pipeline admission and upgrade selections.
use super::*;
/// The validated protocols offered by the outstanding request.
#[derive(Debug, Default)]
pub(super) struct UpgradeOffer(Vec<Box<[u8]>>);

impl UpgradeOffer {
    pub(super) fn from_request(request: &Request) -> Self {
        // Only Request::upgrade can add these fields, and it validates each token.
        Self(request.header_list("upgrade").map(Box::from).collect())
    }

    pub(super) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Whether a `101` switches only to protocols the request offered: the
    /// response's `Upgrade` fields name at least one protocol, and every one of
    /// them matches a protocol in the request offer.
    /// Names compare ASCII case-insensitively; a bare name matches a versioned
    /// one either way (`websocket` and `websocket/13`).
    pub(super) fn switches_to_offered(
        &self,
        response: ResponseHead<'_>,
    ) -> Result<(), crate::UpgradeRefusal> {
        if !response
            .header_list("connection")
            .any(|option| option.eq_ignore_ascii_case(b"upgrade"))
        {
            return Err(crate::UpgradeRefusal::MissingConnection);
        }
        let mut named = false;
        for chosen in response.header_list("upgrade") {
            let Ok(chosen) = Protocol::parse(chosen) else {
                return Err(crate::UpgradeRefusal::InvalidSelection);
            };
            named = true;
            let offered = self
                .0
                .iter()
                .filter_map(|o| Protocol::parse(o).ok())
                .any(|offer| chosen.answers(offer, Selection::Receive));
            if !offered {
                return Err(crate::UpgradeRefusal::NotOffered);
            }
        }
        if named {
            Ok(())
        } else {
            Err(crate::UpgradeRefusal::MissingSelection)
        }
    }
}

pub(super) struct RequestSetup {
    pub(super) context: crate::ResponseContext,
    pub(super) has_host: bool,
    pub(super) expect: Continue,
    pub(super) complete: bool,
    pub(super) body: OutgoingBody,
    pub(super) close: bool,
    pub(super) offer: UpgradeOffer,
}
impl RequestSetup {
    pub(super) fn prepare(
        self,
        admission: Admission,
    ) -> Result<(RequestPlan, Encoder), UsageError> {
        if !self.has_host {
            return Err(UsageError::MissingHost);
        }
        if self.expect == Continue::Wait && self.complete {
            return Err(UsageError::InvalidState(
                crate::InvalidState::ExpectNeedsStream,
            ));
        }
        let method = self.context.method;
        let expects_body = method.announce_empty();
        let encoder = match self.body {
            OutgoingBody::Empty | OutgoingBody::Full(0) if !expects_body => Encoder::Discard,
            OutgoingBody::Empty => Encoder::Length(BodyLength::new(0)),
            OutgoingBody::Full(n) | OutgoingBody::Length(n) => Encoder::Length(BodyLength::new(n)),
            OutgoingBody::Chunked => Encoder::Chunked,
        };
        // RFC 9110 section 9.3.6: a CONNECT request has no content. One proxy
        // would read it as a body, another as the start of the tunnel or, once it
        // has refused the tunnel, as the next request.
        // TRACE also forbids content (RFC 9110 section 9.3.8).
        if (method == Kind::Connect && encoder != Encoder::Discard)
            || (method == Kind::Trace && !encoder.is_empty())
        {
            return Err(UsageError::BodyNotAllowed);
        }
        // RFC 9110 section 10.1.1 also applies to a manually supplied Expect.
        if self.expect != Continue::Absent && encoder.is_empty() {
            return Err(UsageError::InvalidState(
                crate::InvalidState::ContinueNeedsBody,
            ));
        }
        let upload = if self.complete {
            ReqWrite::Sent
        } else {
            ReqWrite::Streaming(
                BodyToken::issue(),
                encoder,
                ContinueState::new(self.expect == Continue::Wait),
            )
        };
        let plan = RequestPlan {
            context: self.context,
            persistence: if self.close {
                Persistence::CloseAfter(CloseReason::Connection)
            } else {
                Persistence::KeepAlive
            },
            offer: self.offer,
            upload,
        };
        if matches!(admission, Admission::Pipeline) && !plan.pipelinable() {
            return Err(UsageError::InvalidState(
                crate::InvalidState::NotPipelinable,
            ));
        }
        Ok((plan, encoder))
    }
}

pub(super) fn write_request(
    request: &Request,
    admission: Admission,
    authorization: Option<&[u8]>,
    out: &mut Vec<u8>,
) -> Result<RequestPlan, UsageError> {
    let login = authorization
        .map(|value| {
            request
                .check_proxy_authorization(value)
                .map(|len| (value, len))
        })
        .transpose()?;
    let form = request.form.ok_or(UsageError::InvalidTarget)?;
    let (plan, mut encoder) = RequestSetup {
        context: crate::ResponseContext::new(request.method().into(), form == TargetForm::Absolute),
        has_host: request.has_host,
        expect: request.expect_continue,
        complete: request.body.bytes().is_some(),
        body: request.body.outgoing(),
        close: request.close,
        offer: UpgradeOffer::from_request(request),
    }
    .prepare(admission)?;
    write_request_line(
        out,
        request.method().as_str().as_bytes(),
        request.target().as_bytes(),
    );
    out.extend_from_slice(request.fields());
    push_framing(out, encoder);
    if request.close {
        out.extend_from_slice(crate::wire::CLOSE);
    }
    if let Some((value, len)) = login {
        // A buffered request body always uses fixed length framing.
        out.reserve(len + 2 + request.body_bytes().map_or(0, <[u8]>::len));
        write_field(out, crate::fields::PROXY_AUTHORIZATION, value);
    }
    out.extend_from_slice(b"\r\n");
    if let OutBody::Full(b) = &request.body {
        encoder.write(b, out)?;
    }
    Ok(plan)
}
