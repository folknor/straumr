use super::*;

#[test]
fn body_responses_agree_across_handler_boundaries() {
    use crate::BodyError;
    use crate::issues::{HandlerError, Refusal};
    use std::io;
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
    let cause = straumr_base::Shared::from(io::Error::other("worker"));
    let body = BodyError::NoThread(cause.clone());
    for reply in [
        Reply::from(body.clone()),
        Reply::from(io::Error::from(body)),
    ] {
        assert_eq!(reply.response().status(), 503);
        assert!(
            matches!(reply.outcome().refusal(), Some(Refusal::Upload(e)) if straumr_base::Shared::ptr_eq(e, &cause))
        );
        assert!(reply.outcome().failure().is_none());
    }
}
