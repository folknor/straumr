use super::*;
use straumr_base::time::UnixSecond;

fn says(code: u32) -> Answer {
    Answer::new(code, -1, -1)
}

fn unavailable() -> VerifierError {
    crate::PlatformError::Answer(crate::PlatformAnswer::Chain).into()
}

fn report(policy: u32, status: u32, length: usize, last: &[u8]) -> Report<'_> {
    Report {
        policy: says(policy),
        status: decide::TrustBits(status),
        single_chain: true,
        leaf_only: length == 1,
        last,
    }
}

/// An accept with the supplied root that it rests on.
fn verdict(
    report: &Report<'_>,
    extras: &[Extra],
    exempt: bool,
    again: impl FnMut(Allowed) -> Result<Answer, VerifierError>,
) -> Result<Result<Option<u8>, Answer>, VerifierError> {
    let verdict = decide::verdict(report, extras, exempt, again)?;
    Ok(match verdict {
        decide::Verdict::Machine => Ok(None),
        decide::Verdict::Supplied(extra) => Ok(Some(extra.der[0])),
        decide::Verdict::Refused(cause) => Err(Answer::Refused(cause)),
    })
}

#[test]
fn system_verdict_forgives_only_a_supplied_root() {
    let extras = [stand_in(1, true), stand_in(2, false)];
    // Without an exemption, which `system_verdict_forgives_the_name_only_if_exempt`
    // covers.
    let verdict = |report: &Report<'_>, extras: &[Extra], again: &dyn Fn(Allowed) -> _| {
        verdict(report, extras, false, again)
    };
    let never = &|_: Allowed| -> Result<Answer, VerifierError> { panic!("asked again") };
    let unknown = trust::UNTRUSTED_ROOT;
    let ur = code::UNTRUSTED_ROOT;

    // Windows is content.
    for last in [9, 1] {
        let tail = [last];
        let content = report(0, 0, 3, &tail);
        assert_eq!(verdict(&content, &extras, never), Ok(Ok(None)));
    }
    // A supplied root, with or without revocation data, and exact pins.
    for (status, length, last) in [
        (unknown, 3, 1),
        (unknown, 1, 1),
        (unknown | trust::REVOCATION_UNKNOWN, 2, 1),
        (
            unknown | trust::REVOCATION_UNKNOWN | trust::REVOCATION_OFFLINE,
            2,
            1,
        ),
        (unknown, 1, 2),
    ] {
        let tail = [last];
        let r = report(ur, status, length, &tail);
        assert_eq!(
            verdict(&r, &extras, &|allowed| {
                assert!(allowed.root && !allowed.name);
                Ok(says(0))
            }),
            Ok(Ok(Some(last)))
        );
        // The second answer is final, and so is a failure to give one.
        // It is the one reported, with its place in the path.
        let second = Answer::new(code::NAME_MISMATCH, 0, 0);
        assert_eq!(verdict(&r, &extras, &|_| Ok(second)), Ok(Err(second)));
        let failed = unavailable();
        assert_eq!(
            verdict(&r, &extras, &|_| Err(failed.clone())),
            Err(failed.clone())
        );
        assert_eq!(verdict(&r, &[], never), Ok(Err(says(ur))));
    }
    // Another root, or one that may not issue.
    for (length, last) in [(3, 9), (2, 2)] {
        assert_eq!(
            verdict(&report(ur, unknown, length, &[last]), &extras, never),
            Ok(Err(says(ur)))
        );
    }
    // Any other fault of the path, whatever its bit.
    for bit in (0..32).map(|b| 1u32 << b) {
        if [
            trust::UNTRUSTED_ROOT,
            trust::REVOCATION_UNKNOWN,
            trust::REVOCATION_OFFLINE,
        ]
        .contains(&bit)
        {
            continue;
        }
        let r = report(ur, unknown | bit, 2, &[1]);
        assert_eq!(verdict(&r, &extras, never), Ok(Err(says(ur))));
    }
    // A status that does not match the policy, and a policy error of its own.
    for status in [0, 0x40] {
        assert_eq!(
            verdict(&report(ur, status, 2, &[1]), &extras, never),
            Ok(Err(says(ur)))
        );
    }
    assert_eq!(
        verdict(&report(code::REVOKED, unknown, 2, &[1]), &extras, never),
        Ok(Err(says(code::REVOKED)))
    );
    let mut lists = report(ur, unknown, 2, &[1]);
    lists.single_chain = false;
    assert_eq!(verdict(&lists, &extras, never), Ok(Err(says(ur))));
}

/// The name is forgiven only when exempt, only by asking again, and only once.
/// It combines with a supplied root in whichever order Windows names the two.
#[test]
fn system_verdict_forgives_the_name_only_if_exempt() {
    use core::cell::Cell;
    let extras = [stand_in(1, true)];
    let (name, root) = (code::NAME_MISMATCH, code::UNTRUSTED_ROOT);
    // What Windows answers: the first fault in this order not yet allowed.
    let ask = |faults: &[u32], status, last, exempt| {
        let questions = Cell::new(0);
        let answer = |allowed: Allowed| {
            faults
                .iter()
                .copied()
                .find(|fault| {
                    !(*fault == name && allowed.name) && !(*fault == root && allowed.root)
                })
                .unwrap_or(0)
        };
        let tail = [last];
        let first = report(answer(Allowed::default()), status, 2, &tail);
        let result = verdict(&first, &extras, exempt, |allowed| {
            questions.set(questions.get() + 1);
            Ok(says(answer(allowed)))
        });
        (
            result.unwrap().map_err(|a| match a {
                Answer::Refused(cause) => cause.code.get(),
                Answer::Accepted => panic!("expected refusal"),
            }),
            questions.get(),
        )
    };
    let unknown = trust::UNTRUSTED_ROOT;
    assert_eq!(ask(&[], 0, 9, true), (Ok(None), 0));
    // The name alone is no reason to look for a supplied root.
    for last in [9, 1] {
        assert_eq!(ask(&[name], 0, last, true), (Ok(None), 1));
    }
    assert_eq!(ask(&[name], 0, 9, false), (Err(name), 0));
    for faults in [[name, root], [root, name]] {
        assert_eq!(ask(&faults, unknown, 1, true), (Ok(Some(1)), 2));
        assert_eq!(ask(&faults, unknown, 1, false).0, Err(name));
        // A root nobody supplied, and a supplied one below another fault.
        for (status, last) in [(unknown, 9), (unknown | 1, 1)] {
            assert_eq!(ask(&faults, status, last, true).0, Err(root));
        }
    }
    // Everything else counts, whether Windows names it before or after.
    for other in [
        code::EXPIRED,
        code::REVOKED,
        code::CHAINING,
        code::WRONG_USAGE,
        code::EXPLICIT_DISTRUST,
        code::INVALID_NAME,
        code::BAD_SIGNATURE,
        code::BASIC_CONSTRAINTS,
        0x8000_4005,
    ] {
        for faults in [[name, other], [other, name]] {
            assert_eq!(ask(&faults, 0, 9, true).0, Err(other));
        }
    }
    // An answer that ignores what was allowed, and none at all.
    let mismatch = report(name, 0, 2, &[9]);
    assert_eq!(
        verdict(&mismatch, &extras, true, |_| Ok(says(name))),
        Ok(Err(says(name)))
    );
    let failed = unavailable();
    assert_eq!(
        verdict(&mismatch, &extras, true, |_| Err(failed.clone())),
        Err(failed.clone())
    );
    assert_eq!(Allowed::default().checks(), 0);
}

#[test]
fn system_codes_names_and_sizes() {
    // Where a code leaves open what is wrong, it is itself what there is to say.
    let other = |code: u32| Reason::Verifier {
        code: Some(crate::PlatformCode::Windows(code)),
    };
    for (code, reason, classification) in [
        (
            code::EXPIRED,
            Reason::OutsideValidity,
            crate::Classification::Validity,
        ),
        (
            code::VALIDITY_NESTING,
            other(code::VALIDITY_NESTING),
            crate::Classification::Validity,
        ),
        (
            code::REVOKED,
            Reason::Revoked,
            crate::Classification::Revoked,
        ),
        (
            code::REVOKED_BY_ISSUER,
            Reason::Revoked,
            crate::Classification::Revoked,
        ),
        (
            code::CHAINING,
            Reason::UnknownIssuer,
            crate::Classification::Untrusted,
        ),
        (
            code::UNTRUSTED_ROOT,
            Reason::UnknownIssuer,
            crate::Classification::Untrusted,
        ),
        (
            code::WRONG_USAGE,
            Reason::Purpose,
            crate::Classification::Unsupported,
        ),
        (
            code::WRONG_PURPOSE,
            Reason::Purpose,
            crate::Classification::Unsupported,
        ),
        (
            code::NAME_MISMATCH,
            Reason::NameMismatch,
            crate::Classification::Invalid,
        ),
        (
            code::EXPLICIT_DISTRUST,
            Reason::Distrusted,
            crate::Classification::Invalid,
        ),
        (
            code::BAD_SIGNATURE,
            Reason::InvalidSignature(None),
            crate::Classification::Invalid,
        ),
        (
            code::INVALID_NAME,
            other(code::INVALID_NAME),
            crate::Classification::Invalid,
        ),
        (
            code::BASIC_CONSTRAINTS,
            other(code::BASIC_CONSTRAINTS),
            crate::Classification::Invalid,
        ),
        (
            0x8000_4005,
            other(0x8000_4005),
            crate::Classification::Unknown,
        ),
    ] {
        let refusal = decide::refusal(code);
        assert_eq!(
            refusal.platform_code(),
            Some(crate::PlatformCode::Windows(code))
        );
        assert_eq!(refusal.reason(), &reason, "{code:#x}");
        assert_eq!(refusal.classification(), classification, "{code:#x}");
        assert_eq!(refusal.position(), None);
    }
    // -1 is the path or the chain as a whole.
    for (chain, element, place) in [
        (0, 2, Some((0, 2))),
        (0, -1, None),
        (-1, -1, None),
        (-1, 0, None),
    ] {
        let Answer::Refused(failure) = Answer::new(1, chain, element) else {
            panic!("expected refusal")
        };
        assert_eq!(failure.place.map(|(c, e)| (c.0, e.0)), place);
    }
    assert!(decide::malformed(0x8009_310B) && decide::malformed(0x8009_3202));
    for code in [0x8009_3100, 0x8009_3102, 0x8009_33fe, 0x8009_33ff] {
        assert!(decide::malformed(code));
    }
    for code in [0x8009_30ff, 0x8009_3400, 0x8009_3101, 0x8009_3106, 14, 5] {
        assert!(!decide::malformed(code));
    }
    assert_eq!(decide::wide("a.b").unwrap().units(), [97, 46, 98, 0]);
    assert_eq!(decide::wide("::1").unwrap().units().len(), 4);
    for name in ["", "a.b.", "a\0b"] {
        // Our own name and our own fault.
        assert!(matches!(
            decide::wide(name),
            Err(VerifierError::Unavailable(_))
        ));
    }
}

/// The time Windows is asked at, as a `FILETIME`.
#[test]
fn system_filetime() {
    let at = |time: &Time| decide::filetime(CheckedTime::new(time).unwrap());
    let words = |time: &Time| (at(time).low(), at(time).high());
    // 116444736000000000 ticks from 1601 to 1970.
    assert_eq!(
        words(&Time::from_unix(UnixSecond::new(0))),
        (0xD53E_8000, 0x019D_B1DE)
    );
    // 2026-01-01T00:00:00Z, 134116992000000000 ticks.
    let now = Time::fixture();
    assert_eq!(words(&now), (0x9281_0000, 0x01DC_7AB1));
    let last = at(&Time::utc(9999, 12, 31, 23, 59, 59));
    assert_eq!(last.ticks(), 2_650_467_743_990_000_000);
}
