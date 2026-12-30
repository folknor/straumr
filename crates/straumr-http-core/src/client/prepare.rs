//! Validate request framing, pipeline admission and upgrade selections.
use super::*;
/// The validated protocols offered by the outstanding request.
#[derive(Default)]
pub(super) struct UpgradeOffer(Vec<crate::grammar::Offered>);
impl std::fmt::Debug for UpgradeOffer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("UpgradeOffer").field(&self.0.len()).finish()
    }
}

impl UpgradeOffer {
    pub(super) fn from_request(request: &Request) -> Self {
        Self(
            request
                .offers
                .iter()
                .map(|(_, offer)| offer.clone())
                .collect(),
        )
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
                .map(crate::grammar::Offered::token)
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

impl crate::Submission<'_> {
    fn check(self) -> Result<(crate::out::request::RequestFacts, usize), UsageError> {
        use crate::FieldSection;
        let request = self.request;
        request.validate()?;
        let mut facts = request.facts;
        let mut size = request.fields().len();
        for product in request.upgrade_protocols() {
            size = field_layout(size, "connection".len(), "upgrade".len(), usize::MAX)
                .map_err(|_| UsageError::OutputTooLarge)?
                .1;
            size = field_layout(size, "upgrade".len(), product.len(), usize::MAX)
                .map_err(|_| UsageError::OutputTooLarge)?
                .1;
        }
        for (group, section, offset) in [
            (self.fields, request.section(), request.field_count()),
            (
                self.generated,
                FieldSection::Generated,
                request.generated as usize,
            ),
        ] {
            for (i, f) in group.iter().enumerate() {
                let locate = |e: crate::FieldRule| e.at(section.field(offset + i));
                let name = std::str::from_utf8(f.name)
                    .map_err(|_| locate(crate::FieldRule::InvalidHeaderName))?;
                facts
                    .observe(request.method(), name, f.value, f.sensitive)
                    .map_err(locate)?;
                size = field_layout(size, f.name.len(), f.value.len(), usize::MAX)
                    .map_err(locate)?
                    .1;
            }
        }
        Ok((facts, size))
    }
}

fn prepare(
    request: &Request,
    facts: crate::out::request::RequestFacts,
    admission: Admission,
) -> Result<(RequestPlan, Encoder), UsageError> {
    let form = request.form.ok_or(UsageError::InvalidTarget)?;
    let context =
        crate::ResponseContext::new(request.method().into(), form == TargetForm::Absolute);
    let complete = request.body.bytes().is_some();
    if !facts.has_host {
        return Err(UsageError::MissingHost);
    }
    if facts.expect == Continue::Wait && complete {
        return Err(UsageError::InvalidState(
            crate::InvalidState::ExpectNeedsStream,
        ));
    }
    let method = context.method;
    use crate::message::Announced;
    let encoder = match request
        .body
        .outgoing()
        .announce_request(method, facts.expect != Continue::Absent)?
    {
        Announced::Nothing => Encoder::Discard,
        Announced::Length(n) => Encoder::Length(BodyLength::new(n)),
        Announced::Unmeasured => Encoder::Chunked,
    };
    let upload = if complete {
        ReqWrite::Sent
    } else {
        ReqWrite::Streaming(
            BodyToken::issue(),
            encoder,
            ContinueState::new(facts.expect == Continue::Wait),
        )
    };
    let plan = RequestPlan {
        context,
        persistence: if request.close {
            Persistence::CloseAfter(CloseReason::Connection)
        } else {
            Persistence::KeepAlive
        },
        offer: UpgradeOffer::from_request(request),
        upload,
    };
    if matches!(admission, Admission::Pipeline) && !plan.pipelinable() {
        return Err(UsageError::InvalidState(
            crate::InvalidState::NotPipelinable,
        ));
    }
    Ok((plan, encoder))
}

impl ClientConn {
    pub(super) fn write_request(
        &self,
        input: crate::Submission<'_>,
        out: &mut impl crate::Output,
    ) -> Result<(Admission, RequestPlan), UsageError> {
        let (facts, size) = input.check()?;
        let admission = self.admission()?;
        let crate::Submission {
            request,
            fields,
            generated,
        } = input;
        let (plan, encoder) = prepare(request, facts, admission)?;
        // Measure the framing through the writer itself. Even an output
        // with exactly enough space can accept the head without growing
        // while a borrowed credential is in its storage.
        struct Count(usize);
        impl crate::Output for Count {
            fn put(&mut self, bytes: &[u8]) {
                self.0 += bytes.len();
            }
        }
        let mut framing = Count(0);
        push_framing(&mut framing, encoder);
        let close = if request.close {
            crate::wire::CLOSE.len()
        } else {
            0
        };
        let total = request_line_len(request.method().as_str().len(), request.target().len())
            .checked_add(size)
            .and_then(|n| n.checked_add(framing.0 + close + 2))
            .and_then(|n| n.checked_add(request.body_bytes().map_or(0, <[u8]>::len)))
            .filter(|&n| n <= out.remaining_capacity())
            .ok_or(UsageError::OutputTooLarge)?;
        out.reserve(total);
        write_request_line(
            out,
            request.method().as_str().as_bytes(),
            request.target().as_bytes(),
        );
        let mut start = 0;
        for (at, offer) in &request.offers {
            out.put(&request.fields()[start..*at]);
            crate::wire::write_upgrade(out, offer.text().as_bytes());
            start = *at;
        }
        out.put(&request.fields()[start..]);
        for f in fields {
            write_field(out, f.name, f.value);
        }
        push_framing(out, encoder);
        if request.close {
            out.put(crate::wire::CLOSE);
        }
        for f in generated {
            write_field(out, f.name, f.value);
        }
        out.put(b"\r\n");
        if let OutBody::Full(b) = &request.body {
            // A buffered request is measured from this very slice.
            out.put(b);
        }
        Ok((admission, plan))
    }
}
