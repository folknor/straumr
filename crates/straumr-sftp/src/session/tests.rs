use super::*;

#[test]
fn matching_positions_do_not_prove_that_a_foreign_ticket_was_sent() {
    let queue = || {
        let mut session = Session::new();
        session.take_output();
        session.receive(crate::driver::VERSION).unwrap();
        let path = RemotePath::new("p").unwrap();
        let ticket = session.request(calls::remove(&path)).unwrap();
        assert_eq!(session.delivery(ticket), None, "more can still be sent");
        session.take_output();
        session.end_output().unwrap();
        (session, ticket)
    };
    let (session, own) = queue();
    let (_, foreign) = queue();
    assert_eq!(session.delivery(own), Some(Delivery::MaybeSent));
    assert_eq!(session.delivery(foreign), None);
}

#[test]
fn reply_storage_is_charged_until_collection() {
    let mut session = Session::new();
    session.take_output();
    session.receive(&[0, 0, 0, 5, 2, 0, 0, 0, 3]).unwrap();
    let path = RemotePath::new("p").unwrap();
    let ticket = session.request(calls::remove(&path)).unwrap();
    session.take_output();
    let mut reply = [0, 0, 0, 9, 101, 0, 0, 0, 0, 0, 0, 0, 0];
    session.receive(&reply).unwrap();
    assert!(session.reply_bytes > 0);
    assert_eq!(session.take_reply(ticket).unwrap(), Some(Ok(())));
    assert_eq!(session.reply_bytes, 0);
    let _ticket = session.request(calls::remove(&path)).unwrap();
    session.take_output();
    session.reply_bytes = REPLY_BYTES;
    reply[8] = 1;
    assert!(matches!(
        session.receive(&reply),
        Err(SessionError::Limit(SessionLimit::ReplyBytes(REPLY_BYTES)))
    ));
}

#[test]
fn sending_between_fragments_cannot_make_an_early_reply_valid() {
    let reply = [0, 0, 0, 9, 101, 0, 0, 0, 0, 0, 0, 0, 0];
    for cut in 1..reply.len() {
        let mut session = Session::new();
        session.take_output();
        session.receive(&[0, 0, 0, 5, 2, 0, 0, 0, 3]).unwrap();
        let path = RemotePath::new("p").unwrap();
        let ticket = session.request(calls::remove(&path)).unwrap();
        session
            .consume_output(OutputBytes::new(session.output().len() - 1))
            .unwrap();
        session.receive(&reply[..cut]).unwrap();
        session.take_output();
        session.receive(&[]).unwrap();
        assert!(matches!(
            session.receive(&reply[cut..]),
            Err(SessionError::Protocol {
                violation: Violation::EarlyReply(Op::Remove),
                ..
            })
        ));
        assert!(!session.is_usable());
        assert_eq!(session.take_reply(ticket).unwrap(), None);
    }
}

#[test]
fn a_second_frame_in_the_same_input_gets_its_own_send_position() {
    let mut session = Session::new();
    session.take_output();
    session.receive(&[0, 0, 0, 5, 2, 0, 0, 0, 3]).unwrap();
    let path = RemotePath::new("p").unwrap();
    let first = session.request(calls::remove(&path)).unwrap();
    session.take_output();
    session.receive(&[0, 0]).unwrap();
    let second = session.request(calls::remove(&path)).unwrap();
    session.take_output();
    let mut rest = vec![0, 9, 101, 0, 0, 0, 0, 0, 0, 0, 0];
    rest.extend_from_slice(&[0, 0, 0, 9, 101, 0, 0, 0, 1, 0, 0, 0, 0]);
    session.receive(&rest).unwrap();
    assert_eq!(session.take_reply(first).unwrap(), Some(Ok(())));
    assert_eq!(session.take_reply(second).unwrap(), Some(Ok(())));
}

#[test]
fn a_broken_projection_is_an_internal_error_and_leaves_siblings_alone() {
    let mut session = Session::new();
    session.take_output();
    session.receive(&[0, 0, 0, 5, 2, 0, 0, 0, 3]).unwrap();
    let path = RemotePath::new("p").unwrap();
    let mut broken = session.request(calls::stat(&path)).unwrap();
    let sibling = session.request(calls::stat(&path)).unwrap();
    session.take_output();
    for id in [0, 1] {
        session
            .receive(&[0, 0, 0, 9, 105, 0, 0, 0, id, 0, 0, 0, 0])
            .unwrap();
    }
    broken.project = |_| None;
    assert!(matches!(
        session.take_reply(broken),
        Err(SessionError::ReplyType)
    ));
    assert_eq!(
        session.take_reply(sibling).unwrap(),
        Some(Ok(Attrs::default()))
    );
    assert_eq!(session.outstanding().get(), 0);
}
