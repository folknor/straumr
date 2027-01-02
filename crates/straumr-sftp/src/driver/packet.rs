//! Join SSH packet evidence to SFTP request boundaries. Queuing plaintext
//! consumes Link output, but only the authenticated end can confirm it.

use crate::model::OutputBytes;
use crate::session::{Arrival, OutputLog};
use straumr_ssh::packet::Ledger;

impl Ledger for OutputLog {
    type Mark = Arrival;

    fn arrival(&mut self) -> Arrival {
        self.arrival()
    }

    fn offer(&mut self, possible: usize) {
        self.offer(OutputBytes::new(possible))
            .expect("one live writer with one packet");
    }

    fn settle(&mut self, complete: usize) {
        self.settle(OutputBytes::new(complete))
            .expect("only the offered packet can finish");
    }

    fn lose(&mut self) {
        self.lose();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::RemotePath;
    use crate::proto::{Op, Violation};
    use crate::session::{Delivery, Session, SessionError, Ticket, calls};
    use std::num::NonZeroUsize;
    use straumr_ssh::packet::{Marked, Outgoing, PacketMark};

    fn request() -> (Session, OutputLog, Ticket<()>, Outgoing) {
        let (mut session, mut log) = crate::driver::opened();
        let ticket = session
            .request(calls::remove(&RemotePath::new("p").unwrap()))
            .unwrap();
        let mut link = session.link();
        let n = link.output().len();
        link.consume(n - 1);
        Ledger::offer(&mut log, n - 1);
        Ledger::settle(&mut log, n - 1);
        let before = log.confirmed();
        // A control packet between the two parts cannot complete the request.
        let mut control = Outgoing::new(vec![0; 36], 0).unwrap();
        let offer = control.offer(NonZeroUsize::MAX).unwrap();
        Ledger::offer(&mut log, offer.possible());
        Ledger::settle(&mut log, offer.settle(36).unwrap());
        assert_eq!(log.confirmed(), before);
        link.consume(1);
        (session, log, ticket, Outgoing::new(vec![0; 36], 1).unwrap())
    }

    #[test]
    fn cancellation_and_loss_at_every_tag_cut() {
        for tail in 1..=straumr_ssh::limits::TAG {
            for lost in [false, true] {
                let (mut session, mut log, ticket, mut packet) = request();
                let offer = packet.offer(NonZeroUsize::MAX).unwrap();
                Ledger::offer(&mut log, offer.possible());
                let cut = offer.wire().len() - tail;
                Ledger::settle(&mut log, offer.settle(cut).unwrap());
                let retry = packet.offer(NonZeroUsize::MAX).unwrap();
                Ledger::offer(&mut log, retry.possible());
                let expected = if lost {
                    Ledger::lose(&mut log);
                    Delivery::MaybeSent
                } else {
                    Ledger::settle(&mut log, retry.settle(0).unwrap());
                    Delivery::NotSent
                };
                session.link().end_output(&mut log);
                assert_eq!(session.delivery(ticket), Some(expected));
                assert!(!session.awaits_reply());
            }
        }
    }

    #[test]
    fn first_wire_byte_decides_across_every_short_write_and_retry() {
        for tail in 1..=straumr_ssh::limits::TAG {
            for racing in [false, true] {
                let (mut session, mut log, ticket, mut packet) = request();
                let offer = packet.offer(NonZeroUsize::MAX).unwrap();
                if racing {
                    Ledger::offer(&mut log, offer.possible());
                }
                let read = Marked::new(&[0], Ledger::arrival(&mut log)).unwrap();
                let mark = PacketMark::first(&read).unwrap();
                if !racing {
                    Ledger::offer(&mut log, offer.possible());
                }
                let cut = offer.wire().len() - tail;
                Ledger::settle(&mut log, offer.settle(cut).unwrap());
                let retry = packet.offer(NonZeroUsize::MAX).unwrap();
                Ledger::offer(&mut log, retry.possible());
                Ledger::settle(&mut log, retry.settle(tail).unwrap());
                let mut status = [0; 21];
                status[3] = 17;
                status[4] = 101;
                let first = mark.data(&status[..1]).unwrap();
                session
                    .receive_at(&mut first.bytes(), first.mark())
                    .unwrap();
                assert!(matches!(
                    session.receive_at(&mut &status[1..], &log.arrival()),
                    Err(SessionError::Protocol {
                        violation: Violation::EarlyReply(Op::Remove),
                        ..
                    })
                ));
                assert!(session.take_reply(ticket).unwrap().is_none());
            }
        }
    }
}
