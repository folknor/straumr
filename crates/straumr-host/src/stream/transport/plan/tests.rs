use super::*;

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
