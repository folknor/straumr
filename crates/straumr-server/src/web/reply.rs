//! What applications make of a reply.
use super::Reply;

// FieldError needs its operation: a preflight answers 400, authentication
// can demand 401 and an unsupported declaration gets 415. Nor does a cookie
// encoding mistake or a forwarding policy failure specify a client response.
// Leave those choices to the handler that knows the operation.

/// As a [`BodyError::Content`](crate::BodyError::Content), also for a query or a path.
#[cfg(any(
    feature = "json",
    feature = "form",
    feature = "multipart",
    feature = "extract"
))]
impl From<crate::ContentError> for Reply {
    fn from(error: crate::ContentError) -> Self {
        crate::BodyError::from(error).into()
    }
}
impl Reply {
    #[cfg(feature = "compression")]
    pub(super) fn vary(self) -> Self {
        self.map_head(super::coding::Negotiated::vary)
    }
    #[cfg(feature = "json")]
    pub fn json(
        status: crate::FinalStatus,
        value: &impl serde::Serialize,
    ) -> serde_json::Result<Self> {
        Ok(crate::Response::new(status)
            .header("content-type", super::MediaType::JSON.as_str())
            .body(serde_json::to_vec(value)?)
            .into())
    }
}

#[test]
fn body_responses_agree_across_handler_boundaries() {
    use crate::BodyError;
    use crate::issues::{HandlerError, Refusal};
    use std::{io, sync::Arc};
    let callback = Reply::from(BodyError::UnsupportedCoding.response());
    for reply in [
        callback,
        Reply::from(BodyError::UnsupportedCoding),
        Reply::from(io::Error::from(BodyError::UnsupportedCoding)),
    ] {
        assert_eq!(reply.response().status(), 415);
        assert_eq!(
            reply.response().header_value("accept-encoding"),
            Some(&b"identity"[..])
        );
    }
    for reply in [
        Reply::from(BodyError::Receive(crate::ReceiveError::TooLarge)),
        Reply::from(io::Error::from(BodyError::Receive(
            crate::ReceiveError::TooLarge,
        ))),
    ] {
        assert_eq!(reply.response().status(), 413);
        assert!(reply.response().header_value("accept-encoding").is_none());
        assert!(matches!(
            reply.handler_error(),
            Some(HandlerError::Body(BodyError::Receive(
                crate::ReceiveError::TooLarge
            )))
        ));
    }
    let cause = Arc::new(io::Error::other("worker"));
    let body = BodyError::NoThread(Arc::clone(&cause));
    for reply in [
        Reply::from(body.clone()),
        Reply::from(io::Error::from(body)),
    ] {
        assert_eq!(reply.response().status(), 503);
        assert!(
            matches!(reply.outcome().refusal(), Some(Refusal::Upload(e)) if Arc::ptr_eq(e, &cause))
        );
        assert!(reply.outcome().failure().is_none());
    }
}
