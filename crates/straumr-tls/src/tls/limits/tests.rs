use super::*;

#[test]
fn unread_plaintext_error_reports_the_bound() {
    use alloc::format;
    assert!(
        format!("{}", TlsLimit::UnreadPlaintext)
            .contains(&format!("{} bytes", MAX_PENDING_PLAINTEXT.max()))
    );
}

#[test]
fn a_bound_takes_its_maximum_and_no_more() {
    let over = Err(Error::Limit(TlsLimit::EmptyApplicationRecords));
    for max in [0, 7, u8::MAX - 1, u8::MAX] {
        let bound = Bound::new(max, TlsLimit::EmptyApplicationRecords);
        assert_eq!(bound.max(), max);
        let expected = |fits| if fits { Ok(()) } else { over.clone() };
        for used in 0..=u8::MAX {
            assert_eq!(bound.check(used), expected(used <= max));
            assert_eq!(bound.check_next(used), expected(used < max));
            for more in 0..=u8::MAX {
                let fits = u16::from(used) + u16::from(more) <= u16::from(max);
                assert_eq!(
                    bound.check_add(used, more),
                    expected(fits),
                    "{used} {more} {max}"
                );
            }
        }
    }
}
