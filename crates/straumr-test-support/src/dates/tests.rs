use super::*;

#[test]
fn recent_certificates_span_ninety_days() {
    assert!((FIXTURE.from()..=FIXTURE.until()).contains(&FIXTURE.at()));
    let recent = recent_validity();
    assert!((recent.from()..=recent.until()).contains(&recent.at()));
    let at = UnixSecond::new;
    assert_eq!(recent_at(at(86_399)), None);
    let dates = recent_at(at(86_400)).unwrap();
    assert_eq!(dates.from(), at(0));
    assert_eq!(dates.at(), at(86_340));
    assert!(UnixValidity::new(at(1), at(0), at(2)).is_none());
    assert!(UnixValidity::new(at(1), at(3), at(2)).is_none());
    assert_eq!(dates.until(), at(90 * 86_400));
    assert_eq!(dates.first_expired(), at(90 * 86_400 + 1));
    assert!(UnixValidity::new(at(1), at(1), at(0)).is_none());
    assert!(UnixValidity::new(at(0), at(0), UnixSecond::MAX).is_none());
}
