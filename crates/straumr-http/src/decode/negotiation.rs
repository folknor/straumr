use super::*;
/// One decision per hop, taken before the outgoing header budget is charged.
#[derive(Clone)]
pub(crate) enum Plan {
    Automatic,
    PassThrough,
    Range { inserted_identity: bool },
    Resume(std::sync::Arc<resume::Download>),
}

impl Plan {
    pub(crate) fn prepare(
        method: &Method,
        headers: &mut HeaderMap,
        enabled: bool,
    ) -> std::result::Result<Self, LimitKind> {
        let missing = !headers.contains_key(ACCEPT_ENCODING);
        let (plan, offer) = if headers.contains_key(RANGE) {
            (
                Self::Range {
                    inserted_identity: missing,
                },
                straumr_http_core::ContentCoding::Identity.token(),
            )
        } else if enabled && *method != Method::HEAD {
            (Self::Automatic, decode::ACCEPTED_CODINGS.as_str())
        } else {
            return Ok(Self::PassThrough);
        };
        if missing {
            headers
                .try_insert(ACCEPT_ENCODING, HeaderValue::from_static(offer))
                .map_err(|_| LimitKind::HeaderMap)?;
        }
        Ok(plan)
    }

    pub(crate) fn redirect(&self, headers: &mut HeaderMap) {
        // Recompute generated identity on every hop. A later cross-origin
        // redirect can drop Range even after several same-origin hops.
        if matches!(
            self,
            Self::Range {
                inserted_identity: true
            }
        ) {
            headers.remove(ACCEPT_ENCODING);
        }
    }

    pub(crate) fn automatic(&self, status: straumr_http_core::Status) -> bool {
        matches!(self, Self::Automatic) && status.has_complete_representation()
    }
}

impl Plan {
    pub(crate) fn select(&self, head: &session::Head) -> Result<decode::ResponsePlan> {
        Ok(match self {
            Plan::Resume(pin) => {
                decode::ResponsePlan::exact(pin.expected(head.status, &head.headers)?)
            }
            _ if self.automatic(head.status) => decode::ResponsePlan::automatic(&head.headers),
            _ => decode::ResponsePlan::pass(
                &head.headers,
                matches!(self, Plan::Range { .. })
                    || head.status == straumr_http_core::status::PARTIAL_CONTENT,
            ),
        })
    }
}
