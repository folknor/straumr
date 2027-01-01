//! Reduce already translated bounds, from the outermost in. No clocks or scopes.
use super::*;

pub(super) struct Plan {
    until: Until,
    first: Option<(Deadline, straumr_base::ids::WaitId)>,
}
impl Plan {
    pub(super) fn new(mut until: Until) -> Self {
        until.end = until.own.timeout;
        until.bar = until.own.given;
        Self { until, first: None }
    }

    pub(super) fn add(
        &mut self,
        end: Deadline,
        mark: straumr_base::ids::WaitId,
        transport: TransportTimeout,
        write: WritePolicy,
    ) {
        if transport == TransportTimeout::Ignore {
            self.until.end = Deadline::Never;
        }
        if end == Deadline::Never {
            return;
        }
        if write == WritePolicy::HardStop {
            self.until.bar = self.until.bar.earlier(end).expect("one transport clock");
        }
        // The outermost bound owns equality among bounds.
        if self.first.is_none_or(|(first, _)| end < first) {
            self.first = Some((end, mark));
        }
    }

    pub(super) fn finish(self) -> Until {
        let mut until = self.until;
        // Configured timeouts win ties with bounds, given deadlines win every tie.
        if let Some((end, mark)) = self.first
            && end < until.end
        {
            (until.end, until.mark) = (end, Some(until.marked(mark)));
        }
        if until.own.given <= until.end {
            (until.end, until.mark) = (until.own.given, None);
        }
        until
    }
}

#[test]
fn an_outer_bound_wins_only_after_configured_and_given_ties() {
    let end = Deadline::At(straumr_base::time::Reading::system());
    let outer = straumr_base::ids::WaitId::next();
    let inner = straumr_base::ids::WaitId::next();
    for (given, transport, owner) in [
        (Deadline::Never, TransportTimeout::Keep, None),
        (Deadline::Never, TransportTimeout::Ignore, Some(outer)),
        (end, TransportTimeout::Ignore, None),
    ] {
        let mut plan = Plan::new(Until {
            own: Own {
                timeout: end,
                given,
            },
            end,
            bar: given,
            transport: TransportId::next(),
            way: Way::Write,
            mark: None,
            inherited: false,
        });
        plan.add(
            end,
            outer,
            TransportTimeout::Keep,
            WritePolicy::FinalAttempt,
        );
        plan.add(end, inner, transport, WritePolicy::HardStop);
        let until = plan.finish();
        assert_eq!((until.end, until.bar), (end, end));
        assert_eq!(until.mark.map(|mark| mark.call), owner);
    }
}
