//! What the frames of a peer cost it.
//!
//! Each handler names its payment. Control, reset and update credits
//! are spent here. Work earns credit. Other frames consume a finite
//! allowance recorded by the owner of that resource:
//!
//! - Output positions bound unanswered probes, settings and unread answers.
//! - The assembler caps block bytes and continuations before HPACK.
//! - The stream cap bounds pending priorities and unfinished replies.
//! - Retired streams spend their remaining sections and window. Beyond
//!   GOAWAY they share a single frozen connection window instead.
//!
//! Credits saturate so a long history cannot pay for an unlimited burst.

use super::Config;
use super::error::ConnErrorKind;
use crate::h2::tuning::{MAX_UPDATES, UPDATES_PER_KIB};

/// Constructors for debits stay beside the accounts they spend.
#[derive(Debug)]
#[must_use]
pub(super) struct Paid(Charge);
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Charge {
    Control,
    Reset,
    Update,
    Work,
    Bounded(Bound),
}

/// What bounds a frame that no account pays for.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Bound {
    /// It answers one thing this side sent, or a connection has one of it.
    Once,
    /// `DATA` that uses up a window which is never refilled.
    Window,
    /// A part of a field block, which has limits of its own.
    Block,
    /// A stream has only so many of it, and each stream was paid for when it
    /// was opened.
    Stream,
}

impl Paid {
    pub(super) const fn by(bound: Bound) -> Self {
        Self(Charge::Bounded(bound))
    }
}

#[derive(Clone, Copy, Debug)]
struct Budget {
    credit: u32,
    burst: u32,
    /// The credit that one unit of work earns.
    rate: u32,
}

impl Budget {
    const fn full(burst: u32, rate: u32) -> Self {
        Self {
            credit: burst,
            burst,
            rate,
        }
    }

    fn earn(&mut self, units: u32) {
        let earned = self.rate.saturating_mul(units);
        self.credit = self.credit.saturating_add(earned).min(self.burst);
    }

    /// Whether there was credit left.
    fn spend(&mut self) -> bool {
        let left = self.credit.checked_sub(1);
        self.credit = left.unwrap_or(0);
        left.is_some()
    }
}

/// The accounts of one connection.
#[derive(Debug)]
pub(super) struct Ledger {
    #[cfg(test)]
    pub(super) last: Option<Charge>,
    resets: Budget,
    control: Budget,
    /// Window updates that answer the `DATA` sent. They can all come after the
    /// last of it, when nothing else earns anything.
    updates: Budget,
}

impl Ledger {
    pub(super) fn record(&mut self, paid: &Paid) {
        let Paid(_charge) = paid;
        #[cfg(test)]
        {
            self.last = Some(*_charge);
        }
    }

    pub(super) const fn new<P: super::config::Options>(config: &Config<P>) -> Self {
        Self {
            #[cfg(test)]
            last: None,
            resets: Budget::full(config.reset_burst(), config.reset_rate),
            control: Budget::full(config.control_burst(), config.control_rate),
            updates: Budget {
                credit: 0,
                burst: MAX_UPDATES,
                rate: UPDATES_PER_KIB,
            },
        }
    }

    /// A stream reset by the peer, or by this side for the peer's fault. None if
    /// there is no credit left for that, which is no error: see
    /// [`Connection::pay_for_reset`](super::Connection::pay_for_reset).
    pub(super) fn reset(&mut self) -> Option<Paid> {
        self.resets.spend().then_some(Paid(Charge::Reset))
    }

    /// A frame that carries no request, response or body.
    pub(super) fn control(&mut self) -> Result<Paid, ConnErrorKind> {
        if self.control.spend() {
            Ok(Paid(Charge::Control))
        } else {
            Err(ConnErrorKind::Budget(super::ConnectionBudget::Control(
                super::ControlBudget {
                    burst: self.control.burst,
                    per_work: self.control.rate,
                },
            )))
        }
    }

    /// A window update. One that no `DATA` sent accounts for is a control
    /// frame like others.
    pub(super) fn update(&mut self) -> Result<Paid, ConnErrorKind> {
        if self.updates.spend() {
            Ok(Paid(Charge::Update))
        } else {
            self.control()
        }
    }

    /// A request, or a `DATA` frame with something in it, in either direction.
    pub(super) fn work(&mut self) -> Paid {
        self.control.earn(1);
        Paid(Charge::Work)
    }

    /// A `DATA` frame sent with this many bytes.
    pub(super) fn sent(&mut self, bytes: usize) {
        self.control.earn(1);
        let kib = bytes.div_ceil(1024);
        self.updates.earn(u32::try_from(kib).unwrap_or(u32::MAX));
    }

    /// A response that a server sent whole, or that a client received whole.
    pub(super) fn completed(&mut self) {
        self.resets.earn(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::h2::conn::{ControlBudget, ResetBudget};

    fn spendable(budget: &mut Budget) -> u32 {
        let mut n = 0;
        while budget.spend() {
            n += 1;
        }
        assert!(!budget.spend(), "an empty budget stays empty");
        n
    }

    #[test]
    fn a_budget_is_spent_to_the_last_and_never_earns_past_its_burst() {
        for (burst, rate, units, earned) in [
            (5, 2, 1, 2),
            (5, 2, 2, 4),
            (5, 2, 3, 5),
            (5, 0, 9, 0),
            (3, 10, 1, 3),
            (0, 10, 9, 0),
            (7, u32::MAX, u32::MAX, 7),
        ] {
            let mut budget = Budget::full(burst, rate);
            budget.earn(units);
            assert_eq!(spendable(&mut budget), burst, "earned while full");
            budget.earn(units);
            assert_eq!(spendable(&mut budget), earned);
        }
    }

    #[test]
    fn sent_data_pays_for_both_updates_of_every_kib() {
        for (bytes, updates) in [(1, 2), (1024, 2), (1025, 4), (16_384, 32), (131_072, 256)] {
            let mut ledger = Ledger::new(&super::super::ServerConfig::new());
            assert_eq!(ledger.updates.credit, 0);
            ledger.sent(bytes);
            assert_eq!(spendable(&mut ledger.updates), updates, "{bytes}");
        }
    }

    #[test]
    fn updates_beyond_the_bytes_sent_are_control_frames() {
        let mut ledger = Ledger::new(&super::super::ServerConfig::new().control_budget(
            ControlBudget {
                burst: 3,
                per_work: 0,
            },
        ));
        ledger.sent(1);
        for _ in 0..2 + 3 {
            let _paid = ledger.update().unwrap();
        }
        assert_eq!(
            ledger.update().unwrap_err(),
            ConnErrorKind::Budget(crate::h2::conn::ConnectionBudget::Control(ControlBudget {
                burst: 3,
                per_work: 0
            }))
        );

        ledger.sent(usize::MAX);
        assert_eq!(spendable(&mut ledger.updates), 32_768);
    }

    #[test]
    fn the_bursts_follow_the_stream_cap_unless_they_are_set() {
        for (cap, resets, others) in [
            (1, 200, 1000),
            (100, 200, 1000),
            (101, 202, 1010),
            (300, 600, 3000),
            (u32::MAX, u32::MAX, u32::MAX),
        ] {
            let config = super::super::ServerConfig::new()
                .try_max_concurrent_streams(cap)
                .unwrap();
            let ledger = Ledger::new(&config);
            assert_eq!(ledger.resets.credit, resets);
            assert_eq!(ledger.control.credit, others);
            assert_eq!(config.unread_limit(), others);
        }
        let set = |c: Config| {
            c.reset_budget(ResetBudget {
                burst: 1,
                per_response: 2,
            })
            .control_budget(ControlBudget {
                burst: 3,
                per_work: 4,
            })
        };
        let first = set(super::super::ServerConfig::new())
            .try_max_unread_answers(5)
            .unwrap()
            .try_max_concurrent_streams(300)
            .unwrap();
        let last = set(super::super::ServerConfig::new()
            .try_max_concurrent_streams(300)
            .unwrap())
        .try_max_unread_answers(5)
        .unwrap();
        assert_eq!(first, last);
        let ledger = Ledger::new(&last);
        assert_eq!((ledger.resets.credit, ledger.resets.rate), (1, 2));
        assert_eq!((ledger.control.credit, ledger.control.rate), (3, 4));
        assert_eq!(last.unread_limit(), 5);
    }
}
