use super::*;

#[test]
fn layers_observe_an_upload_and_only_the_final_answer_ends_sequential_input() {
    use crate::{BodyFraming, Deadline, FinalStatus};
    let clock = crate::clock::system();
    for duplex in [false, true] {
        let state = Arc::new(if duplex {
            UploadState::duplex(BodyFraming::Chunked, Deadline::Never, &clock)
        } else {
            UploadState::wire(BodyFraming::Chunked, Deadline::Never, &clock)
        });
        let body = crate::streaming::Body::empty(Arc::clone(&state));
        let answer = body.answer();
        let Ok(reply) = body.answer().layer(FinalStatus::OK.into()) else {
            panic!("healthy upload required a replacement")
        };
        assert!(state.open(true).unwrap());
        let Ok(reply) = answer.finish(reply) else {
            panic!("healthy upload failed at final dispatch")
        };
        assert_eq!(state.closed(), !duplex);
        let late = state.fail(BodyError::Receive(crate::ReceiveError::TooLarge));
        if duplex {
            assert!(matches!(
                late,
                BodyError::Receive(crate::ReceiveError::TooLarge)
            ));
        } else {
            assert!(matches!(late, BodyError::Unavailable));
        }
        assert!(reply.outcome().upload.is_none());
        assert!(!state.finished());
    }
}

#[test]
fn a_later_refusal_preserves_both_failures() {
    let mut reply = Reply::application(io::ErrorKind::InvalidData.into());
    reply.trouble().spoiled = Some(io::ErrorKind::BrokenPipe.into());
    reply.replace_refused(Refusal::Streams.into());
    let outcome = reply.outcome();
    assert_eq!(
        outcome.failure().unwrap().kind(),
        io::ErrorKind::InvalidData
    );
    assert_eq!(outcome.spoiled.unwrap().kind(), io::ErrorKind::BrokenPipe);
    assert!(matches!(outcome.refusal(), Some(Refusal::Streams)));
}
