use super::*;

#[test]
fn patience_is_a_positive_number_of_seconds() {
    let given = |value: &str| read(Ok(value.to_owned())).ok();
    // The Python gate checks the setting before any test binary runs. Both readers use these cases.
    for row in include_str!("../../testdata/patience.txt").lines() {
        let (seconds, raw) = row.split_once('|').unwrap();
        let value = raw
            .strip_prefix('"')
            .unwrap()
            .strip_suffix('"')
            .unwrap()
            .replace("\\n", "\n");
        let expected = if seconds == "-" {
            None
        } else {
            Some(Duration::from_secs(seconds.parse().unwrap()))
        };
        assert_eq!(given(&value), expected, "{value:?}");
    }
    assert_eq!(
        given(&format!("{}1", "0".repeat(9999))),
        Some(Duration::from_secs(1))
    );
    assert_eq!(read(Err(VarError::NotPresent)), Ok(DEFAULT));
    assert!(read(Err(VarError::NotUnicode("x".into()))).is_err());
}
