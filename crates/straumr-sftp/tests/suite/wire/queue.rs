//! The session as a driver outside of this crate uses it, whose writer has a queue.

use super::*;
use straumr_sftp::OutputBytes;
use straumr_sftp::session::{Delivery, Misuse, OutputLog};

/// A driver in which the test itself plays the writer.
struct Queue {
    session: Session,
    log: OutputLog,
    waiting: Vec<u8>,
}

impl Queue {
    /// Once the version of the server has come.
    fn new() -> Self {
        let mut session = Session::new();
        let mut log = session.output_log().unwrap();
        let waiting = session.take_output();
        log.offer(OutputBytes::new(waiting.len())).unwrap();
        log.settle(OutputBytes::new(waiting.len())).unwrap();
        let arrival = log.arrival();
        let version = version(&[]);
        let mut input = &version[..];
        session.receive_at(&mut input, &arrival).unwrap();
        assert!(input.is_empty() && session.is_ready());
        Self {
            session,
            log,
            waiting: Vec::new(),
        }
    }

    /// A request, and where it ends in the queue.
    fn ask(&mut self) -> (straumr_sftp::session::Ticket<()>, usize) {
        let path = common::remote("p");
        let ticket = self.session.request(calls::remove(&path)).unwrap();
        self.waiting.extend(self.session.take_output());
        (ticket, self.waiting.len())
    }

    fn offer(&mut self, count: usize) {
        assert!(count <= self.waiting.len());
        self.log.offer(OutputBytes::new(count)).unwrap();
    }

    fn settle(&mut self, count: usize) {
        self.log.settle(OutputBytes::new(count)).unwrap();
        self.waiting.drain(..count);
    }

    fn end(&mut self) {
        self.session.end_logged_output(&mut self.log).unwrap();
    }

    fn hear(&mut self, answer: &[u8]) -> Result<usize, SessionError> {
        let arrival = self.log.arrival();
        let mut input = answer;
        self.session.receive_at(&mut input, &arrival)?;
        Ok(input.len())
    }
}

#[test]
fn a_session_has_one_account_of_its_output() {
    let mut queue = Queue::new();
    let misuse = |error| matches!(error, SessionError::Misuse(Misuse::Logged));
    // A second one could say less than the first.
    assert!(misuse(queue.session.output_log().unwrap_err()));
    // These take it for granted that what was taken was sent.
    assert!(misuse(queue.session.end_output().unwrap_err()));
    assert!(misuse(queue.session.receive(&status(0, 0)).unwrap_err()));
    // Nor does that of another session count.
    let mut other = Queue::new();
    assert!(matches!(
        queue.session.end_logged_output(&mut other.log),
        Err(SessionError::Misuse(Misuse::Foreign))
    ));
    let arrival = other.log.arrival();
    assert!(matches!(
        queue.session.receive_at(&mut &status(0, 0)[..], &arrival),
        Err(SessionError::Misuse(Misuse::Foreign))
    ));
    // A mistake of the driver ends nothing.
    assert!(queue.session.is_usable() && !queue.session.output_has_ended());
}

#[test]
fn each_write_is_offered_and_settled_once() {
    let mut queue = Queue::new();
    queue.ask();
    let log = &mut queue.log;
    let bytes = OutputBytes::new;
    assert_eq!(log.settle(bytes(0)), Err(Misuse::NoOffer));
    log.offer(bytes(5)).unwrap();
    assert_eq!(log.offer(bytes(5)), Err(Misuse::OfferPending));
    assert_eq!(log.settle(bytes(6)), Err(Misuse::OfferCount));
    // The refusal has settled nothing.
    log.settle(bytes(5)).unwrap();
    assert_eq!(log.settle(bytes(0)), Err(Misuse::NoOffer));
    log.lose();
    assert_eq!(log.offer(bytes(1)), Err(Misuse::OutputEnded));
}

#[test]
fn the_end_tells_what_was_offered_from_what_was_not() {
    let mut queue = Queue::new();
    let (first, end) = queue.ask();
    let (second, whole) = queue.ask();
    let (third, _) = queue.ask();
    assert_eq!(queue.session.delivery(first), None, "more can be sent");
    queue.offer(end);
    queue.settle(end);
    // All of the second but its last byte, then all of it.
    queue.offer(whole - end - 1);
    queue.settle(whole - end - 1);
    queue.end();
    let fate = |queue: &Queue| [first, second, third].map(|ticket| queue.session.delivery(ticket));
    let expected = [Delivery::MaybeSent, Delivery::NotSent, Delivery::NotSent].map(Some);
    assert_eq!(fate(&queue), expected);
    // It is final: no write can begin, nothing is taken any more, and a second end is the same.
    let late = queue.log.offer(OutputBytes::new(1));
    assert_eq!(late, Err(Misuse::OutputEnded));
    assert!(matches!(
        queue.session.request(calls::stat(&common::remote("p"))),
        Err(SessionError::OutputEnded)
    ));
    queue.end();
    assert_eq!(fate(&queue), expected);
    // What was sent is still answered, and nothing else is waited for.
    assert!(queue.session.awaits_reply());
    assert_eq!(queue.hear(&status(0, 0)).unwrap(), 0);
    assert_eq!(queue.session.take_reply(first).unwrap(), Some(Ok(())));
    assert!(!queue.session.awaits_reply());
}

/// An answer to an earlier request counts although the write after it was lost.
#[test]
fn a_lost_write_may_have_arrived_and_answers_nothing() {
    let mut queue = Queue::new();
    let (first, end) = queue.ask();
    let (second, whole) = queue.ask();
    queue.offer(end);
    queue.settle(end);
    queue.offer(whole - end);
    queue.log.lose();
    queue.end();
    assert_eq!(queue.session.delivery(second), Some(Delivery::MaybeSent));
    assert_eq!(queue.hear(&status(0, 0)).unwrap(), 0);
    assert_eq!(queue.session.take_reply(first).unwrap(), Some(Ok(())));
    assert!(!queue.session.awaits_reply());
    assert!(matches!(
        queue.hear(&status(1, 0)),
        Err(SessionError::Protocol {
            violation: Violation::EarlyReply(Op::Remove),
            ..
        })
    ));
}

/// What comes during a write waits for its result, and what is behind it stays with the driver.
#[test]
fn an_answer_that_races_its_request_waits_for_the_write() {
    for taken_in_full in [true, false] {
        let mut queue = Queue::new();
        let (first, end) = queue.ask();
        let (second, whole) = queue.ask();
        queue.offer(whole);
        let answers = [status(0, 0), status(1, 0)].concat();
        let arrival = queue.log.arrival();
        let mut input = &answers[..];
        queue.session.receive_at(&mut input, &arrival).unwrap();
        assert!(queue.session.is_deferred());
        assert_eq!(input.len(), status(1, 0).len());
        // Nothing changes by asking again.
        queue.session.receive_at(&mut input, &arrival).unwrap();
        assert!(queue.session.is_deferred());
        queue.settle(if taken_in_full { whole } else { end });
        let result = queue.session.receive_at(&mut input, &arrival);
        assert_eq!(result.is_ok(), taken_in_full);
        assert_eq!(queue.session.take_reply(first).unwrap(), Some(Ok(())));
        let answer = queue.session.take_reply(second).unwrap();
        assert_eq!(answer.is_some(), taken_in_full);
    }
}

/// A driver can also write from the output itself and consume only what was taken. The end drops
/// what is left, and may be told again by whoever finds the writer gone.
#[test]
fn the_end_can_be_told_twice_with_a_lost_write_on_output_that_was_not_taken() {
    let mut queue = Queue::new();
    let path = common::remote("p");
    let ticket = queue.session.request(calls::remove(&path)).unwrap();
    let whole = queue.session.output().len();
    queue.log.offer(OutputBytes::new(whole)).unwrap();
    queue.log.lose();
    for _ in 0..2 {
        queue.end();
        assert!(queue.session.output().is_empty());
        assert_eq!(queue.session.delivery(ticket), Some(Delivery::MaybeSent));
    }
}

/// With no result at all from the final write, the boundary is the end of
/// the offer. A retry after a short write moves it by exactly one byte.
#[test]
fn the_write_carrying_the_last_byte_never_returns() {
    for reaches_end in [false, true] {
        let mut queue = Queue::new();
        let (ticket, end) = queue.ask();
        let (later, _) = queue.ask();
        queue.offer(end);
        queue.settle(end - 2);
        queue.offer(if reaches_end { 2 } else { 1 });
        queue.end();
        let expected = if reaches_end {
            Delivery::MaybeSent
        } else {
            Delivery::NotSent
        };
        assert_eq!(queue.session.delivery(ticket), Some(expected));
        assert_eq!(queue.session.delivery(later), Some(Delivery::NotSent));
    }
}

/// The first length byte decides even when it sat in a transport buffer
/// through a retry, or was already handed to the decoder.
#[test]
fn an_early_first_byte_cannot_be_made_timely_by_finishing_the_request() {
    for racing in [false, true] {
        for buffered in [false, true] {
            let mut queue = Queue::new();
            let (ticket, end) = queue.ask();
            if racing {
                queue.offer(end);
            }
            let first = queue.log.arrival();
            let reply = status(0, 0);
            let mut prefix = &reply[..1];
            if !buffered {
                queue.session.receive_at(&mut prefix, &first).unwrap();
            }
            if racing {
                queue.settle(end - 1);
            }
            let left = queue.waiting.len();
            queue.offer(left);
            queue.settle(left);
            if buffered {
                queue.session.receive_at(&mut prefix, &first).unwrap();
            }
            assert!(prefix.is_empty());
            assert!(matches!(
                queue.hear(&reply[1..]),
                Err(SessionError::Protocol {
                    violation: Violation::EarlyReply(Op::Remove),
                    ..
                })
            ));
            assert!(queue.session.take_reply(ticket).unwrap().is_none());
        }
    }
}
