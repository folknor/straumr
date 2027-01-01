use super::*;

#[test]
fn every_coding_round_trips_at_its_index() {
    for (i, c) in ContentCoding::ALL.into_iter().enumerate() {
        assert_eq!(i, c as usize);
        assert_eq!(ContentCoding::parse(c.token()), Some(c));
    }
    assert_eq!(ContentCoding::parse("X-GZIP"), Some(ContentCoding::Gzip));
}
