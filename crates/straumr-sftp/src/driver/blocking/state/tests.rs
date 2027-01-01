use super::*;
use crate::driver::{VERSION, opened};
use crate::model::RemotePath;
use crate::session::{Delivery, Session, SessionError, Ticket, calls};

/// The answer that a request of this number was done.
fn done(id: u8) -> [u8; 21] {
    let mut reply = [0; 21];
    (reply[3], reply[4], reply[8]) = (17, 101, id);
    reply
}

fn ask(session: &mut Session) -> Ticket<()> {
    session
        .request(calls::remove(&RemotePath::new("p").unwrap()))
        .unwrap()
}

/// A session with one request, all of it on its way to the writer.
fn asked() -> (Session, State, Ticket<()>, usize) {
    let (mut session, log) = opened();
    let mut state = State::new(log);
    let ticket = ask(&mut session);
    let length = session.output().len();
    assert!(state.hand_over(&mut session.link()));
    let mut batch = Vec::new();
    assert_eq!(state.next_output(&mut batch), Order::Write);
    assert_eq!(batch.len(), length);
    (session, state, ticket, length)
}

/// Give the session all that the reader has added.
fn deliver(session: &mut Session, state: &mut State) -> Result<(), SessionError> {
    let mut inbox = Inbox::default();
    inbox.fill(state);
    inbox.deliver(&mut session.link()).map_err(|end| match end {
        TransportEnd::Session(error) => error.into_error(),
        TransportEnd::Ended => panic!("the inbox knows of no end"),
    })
}

#[test]
fn a_stop_covers_the_write_that_is_under_way_and_no_later_one() {
    for (taken, answer_counts) in [(0, false), (1, false), (usize::MAX, true)] {
        let (mut session, mut state, first, length) = asked();
        assert_eq!(state.offer(length), Some(length));
        let second = ask(&mut session);
        state.hand_over(&mut session.link());
        state.end_output(&mut session.link());
        assert_eq!(session.delivery(first), Some(Delivery::MaybeSent));
        assert_eq!(session.delivery(second), Some(Delivery::NotSent));
        // It came during the write, so it waits for the result.
        let arrival = state.arrival();
        state.append(&done(0), arrival);
        let taken = taken.min(length);
        state.settle(taken);
        assert_eq!(state.offer(length), None, "nothing else begins");
        assert_eq!(state.next_output(&mut Vec::new()), Order::Finish);
        // However short it was, the word that was given stays.
        assert_eq!(session.delivery(first), Some(Delivery::MaybeSent));
        assert_eq!(deliver(&mut session, &mut state).is_ok(), answer_counts);
    }
}

#[test]
fn a_lost_write_may_have_arrived_and_answers_nothing() {
    let (mut session, mut state, first, length) = asked();
    assert_eq!(state.offer(length), Some(length));
    state.settle(length);
    let second = ask(&mut session);
    state.hand_over(&mut session.link());
    let mut batch = Vec::new();
    assert_eq!(state.next_output(&mut batch), Order::Write);
    assert!(state.offer(batch.len()).is_some());
    let arrival = state.arrival();
    state.lose_write();
    state.writer_has_failed();
    state.writer_has_gone(false);
    // The answer to the first is still to come, and counts.
    assert!(!state.has_ended(&mut session.link()));
    assert_eq!(session.delivery(second), Some(Delivery::MaybeSent));
    state.append(&done(0), arrival.clone());
    deliver(&mut session, &mut state).unwrap();
    assert_eq!(session.take_reply(first).unwrap(), Some(Ok(())));
    // Nobody waits for the other one, and it would be refused.
    assert!(state.has_ended(&mut session.link()));
    state.append(&done(1), arrival);
    assert!(matches!(
        deliver(&mut session, &mut state),
        Err(SessionError::Protocol {
            violation: crate::proto::Violation::EarlyReply(_),
            ..
        })
    ));
}

/// The pipe of a writer that failed can stay open for a while, and answers can come meanwhile.
#[test]
fn a_failed_writer_ends_the_session_once_the_last_answer_is_here() {
    let (mut session, mut state, ticket, length) = asked();
    state.offer(length);
    state.settle(length);
    state.writer_has_failed();
    assert!(state.is_broken());
    assert!(!state.has_ended(&mut session.link()));
    assert_eq!(state.flushed(&session.link()), Flushed::Failed);
    let arrival = state.arrival();
    state.append(&done(0), arrival);
    deliver(&mut session, &mut state).unwrap();
    assert_eq!(session.take_reply(ticket).unwrap(), Some(Ok(())));
    assert!(state.has_ended(&mut session.link()));
    // Nothing that is asked now goes anywhere.
    state.writer_has_gone(true);
    assert!(state.end_is_told());
    assert_eq!(state.flushed(&session.link()), Flushed::Failed);
    state.writer_has_gone(false);
    assert!(!state.end_is_told());
    assert_eq!(state.flushed(&session.link()), Flushed::Failed);
}

/// The loss of one thread is not taken back by what the other still publishes.
#[test]
fn what_is_read_after_the_loss_of_the_writer_does_not_revive_it() {
    let (mut session, mut state, _, length) = asked();
    state.offer(length);
    state.lose_write();
    state.writer_has_failed();
    state.writer_has_gone(false);
    assert!(state.has_ended(&mut session.link()));
    let arrival = state.arrival();
    state.append(&[0], arrival);
    assert!(state.has_ended(&mut session.link()));
    assert!(state.is_broken());
}

#[test]
fn the_last_output_is_written_before_the_writer_finishes() {
    let (mut session, log) = opened();
    let mut state = State::new(log);
    let mut batch = Vec::new();
    assert_eq!(state.next_output(&mut batch), Order::Wait);
    ask(&mut session);
    state.close(&mut session.link());
    assert_eq!(state.next_output(&mut batch), Order::Write);
    assert_eq!(state.next_output(&mut batch), Order::Finish);
    assert_eq!(state.flushed(&session.link()), Flushed::Pending);
    state.writer_has_gone(false);
    assert_eq!(state.flushed(&session.link()), Flushed::Done);
}

/// Nobody has read or written anything, as when a thread could not be started.
#[test]
fn a_stop_before_the_first_call_ends_both_threads() {
    let (mut session, log) = opened();
    let mut state = State::new(log);
    state.stop();
    state.end_output(&mut session.link());
    assert!(state.is_stopped(), "a smaller wish takes nothing back");
    assert_eq!(state.offer(1), None);
    assert_eq!(state.next_output(&mut Vec::new()), Order::Finish);
    let arrival = state.arrival();
    state.append(&vec![0; RECEIVE_BUFFER], arrival);
    assert!(!state.is_full(), "the reader does not wait either");
}

/// A server that is there first has nothing to answer yet.
#[test]
fn the_version_counts_only_behind_the_whole_opening_message() {
    for count in [0, VERSION.len() - 1, VERSION.len()] {
        let mut session = Session::new();
        let mut state = State::new(session.output_log().unwrap());
        let length = session.output().len();
        state.hand_over(&mut session.link());
        state.next_output(&mut Vec::new());
        state.offer(length);
        let arrival = state.arrival();
        state.append(VERSION, arrival);
        let mut inbox = Inbox::default();
        inbox.fill(&mut state);
        assert!(inbox.deliver(&mut session.link()).is_ok());
        assert!(session.is_deferred() && !session.is_ready());
        state.settle(count);
        // A retry completes the rest before the caller gets another turn.
        if count < length {
            state.offer(length - count);
            state.settle(length - count);
        }
        let result = inbox.deliver(&mut session.link());
        assert_eq!(result.is_ok(), count == length);
        assert_eq!(session.is_ready(), count == length);
    }
}

/// The first byte of an answer came before its request was sent, and the rest after.
#[test]
fn what_arrives_in_parts_is_judged_by_its_first_byte() {
    let (mut session, mut state, _, length) = asked();
    let first = state.arrival();
    state.append(&done(0)[..1], first);
    state.offer(length);
    state.settle(length);
    let rest = state.arrival();
    state.append(&done(0)[1..], rest);
    assert!(matches!(
        deliver(&mut session, &mut state),
        Err(SessionError::Protocol {
            violation: crate::proto::Violation::EarlyReply(_),
            ..
        })
    ));
}
