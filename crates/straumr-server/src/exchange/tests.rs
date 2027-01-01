use super::*;

#[test]
fn a_raw_body_must_match_its_committed_plan() {
    let ok = || Response::new(crate::FinalStatus::OK);
    assert!(raw_body(None, 0).is_err());
    assert!(raw_body(ok().body("abc").body_bytes(), 4).is_err());
    assert_eq!(raw_body(ok().body("abc").body_bytes(), 3).unwrap(), b"abc");
}

#[test]
fn a_claimed_head_checks_time_before_dispatch_and_reports_parse_errors_first() {
    use crate::{Cancelled, Phase};
    for (head, phase, report) in [
        (Ok(()), Phase::Handler, false),
        (Err(HeadFailure::Stalled), Phase::Response, false),
        (
            Err(HeadFailure::Parse(HttpRule::ObsFold)),
            Phase::Response,
            true,
        ),
    ] {
        for kept in [true, false] {
            let (tx, rx) = std::sync::mpsc::sync_channel(2);
            let events = crate::EventSink::new(tx);
            let source = crate::StopSource::new();
            if !kept {
                source.stop();
            }
            let cfg = crate::TransportConfig {
                connection_timeout: straumr_base::time::Timeout::After(std::time::Duration::ZERO),
                ..Default::default()
            };
            let whose = crate::events::Whose {
                events: events.weak(),
                ..Default::default()
            };
            let life = Life::own(&cfg, cfg.clocks.now(), whose, source.token());
            let result = Exchange::claim(&life, head);
            assert_eq!(life.current(), if kept { phase } else { Phase::Setup });
            assert_eq!(rx.try_iter().count(), usize::from(report));
            if let Err(failed) = &result {
                assert_eq!(
                    failed.cause,
                    crate::FailureCause::Cancelled(Cancelled::ConnectionDeadline)
                );
            }
            assert_eq!(matches!(result, Ok(Turn::Close)), !kept);
            assert_eq!(result.is_err(), kept);
        }
    }
}

#[test]
fn a_deferred_probe_needs_a_later_look_even_without_readiness() {
    let mut calls = 0;
    let result: Result<Found, Halt> = probe(
        &mut (),
        |_| usize::MAX,
        |(), _, _| {
            calls += 1;
            crate::time::attempt(straumr_host::socket::at_once(|| {
                Err(io::ErrorKind::Interrupted.into())
            }))
        },
        |(), _| panic!("no bytes arrived"),
    );
    assert_eq!(result.unwrap(), Found::Interrupted);
    assert_eq!(calls, crate::tuning::PROBE_READS);
}
