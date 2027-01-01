//! Validate request framing and upgrade selections.
use super::*;
use crate::{
    FieldSection,
    h1::{ResponseContext, Submission, draft::Draft, request::RequestFacts},
};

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

    /// Whether a `101` switches only to protocols the request offered: the
    /// response's `Upgrade` fields name at least one protocol, and every one of
    /// them matches a protocol in the request offer.
    /// Names compare ASCII case-insensitively; a bare name matches a versioned
    /// one either way (`websocket` and `websocket/13`).
    pub(super) fn switches_to_offered(
        &self,
        response: ResponseHead<'_>,
    ) -> Result<(), crate::UpgradeRefusal> {
        match response.connection_upgrade() {
            crate::h1::Membership::Found => {}
            crate::h1::Membership::Missing => return Err(crate::UpgradeRefusal::MissingConnection),
            crate::h1::Membership::Malformed => {
                return Err(crate::UpgradeRefusal::InvalidConnection);
            }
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

impl Submission<'_> {
    fn check(self) -> Result<RequestFacts, UsageError> {
        let request = self.request;
        request.validate()?;
        let mut facts = request.facts;
        let method = request.method();
        facts.observe_all(
            method,
            self.fields,
            request.section(),
            request.field_count(),
        )?;
        let generated = request.generated as usize;
        facts.observe_all(method, self.generated, FieldSection::Generated, generated)?;
        Ok(facts)
    }
}

impl ClientConn {
    pub(super) fn write_request(
        &self,
        input: Submission<'_>,
        out: &mut impl crate::Output,
    ) -> Result<RequestPlan, UsageError> {
        let facts = input.check()?;
        self.admit()?;
        let request = input.request;
        let form = request.form.ok_or(UsageError::InvalidTarget)?;
        let context = ResponseContext::new(request.method().into(), form == TargetForm::Absolute);
        let buffered = request.body.bytes();
        if !facts.has_host {
            return Err(UsageError::MissingHost);
        }
        if facts.expect == Continue::Wait && buffered.is_some() {
            return Err(UsageError::InvalidState(
                crate::InvalidState::ExpectNeedsStream,
            ));
        }
        let method = context.method;
        let announced = request
            .body
            .outgoing()
            .announce_request(method, facts.expect != Continue::Absent)?;
        let framing =
            crate::h1::encoder::StreamFraming::resolve(announced, crate::h1::Version::Http11);
        let draft = Draft {
            method: request.method().as_str(),
            target: request.target(),
            host: None,
            lines: request.fields(),
            offers: request.offers.iter().map(|(at, offer)| (*at, offer.text())),
            fields: input.fields,
            framing,
            close: request.close,
            generated: input.generated,
        };
        // A buffered request is measured from the very slice that is written.
        let body = buffered.unwrap_or_default();
        // Even an output with exactly enough space can accept the message
        // without growing while a borrowed credential is in its storage.
        let total = draft
            .measure()
            .and_then(|n| n.checked_add(body.len()))
            .filter(|&n| n <= out.remaining_capacity())
            .ok_or(UsageError::OutputTooLarge)?;
        out.reserve(total);
        draft.write(out);
        out.put(body);
        let upload = if buffered.is_some() {
            ReqWrite::Sent
        } else {
            ReqWrite::Streaming(
                BodyToken::issue(),
                framing
                    .expect("a streaming request declares framing")
                    .start(),
                ContinueState::new(facts.expect == Continue::Wait),
            )
        };
        Ok(RequestPlan {
            context,
            persistence: if request.close {
                Persistence::CloseAfter(CloseReason::Connection)
            } else {
                Persistence::KeepAlive
            },
            offer: UpgradeOffer::from_request(request),
            upload,
        })
    }
}
