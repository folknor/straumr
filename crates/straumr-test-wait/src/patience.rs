//! The one time that every guard against hanging goes by.

use std::{env::VarError, sync::OnceLock, time::Duration};

const VARIABLE: &str = "STRAUMR_TEST_PATIENCE";
const DEFAULT: Duration = Duration::from_secs(10);

/// How long a test waits for what has to happen before it calls it stuck.
///
/// Set STRAUMR_TEST_PATIENCE to a positive number of seconds before starting
/// the test binary. Longer guards for multi-step work can use a multiple.
pub fn patience() -> Duration {
    static LIMIT: OnceLock<Duration> = OnceLock::new();
    *LIMIT.get_or_init(|| read(std::env::var(VARIABLE)).unwrap_or_else(|why| panic!("{why}")))
}

/// `scripts/check_workspace.py` takes the same values, before the gate runs any test.
fn read(value: Result<String, VarError>) -> Result<Duration, String> {
    match value {
        Ok(value) => match value.parse::<u32>() {
            Ok(0) => Err(format!("{VARIABLE} must be positive")),
            Ok(seconds) => Ok(Duration::from_secs(u64::from(seconds))),
            Err(error) => Err(format!("{VARIABLE} in seconds: {value:?}: {error}")),
        },
        Err(VarError::NotPresent) => Ok(DEFAULT),
        Err(error) => Err(format!("{VARIABLE}: {error}")),
    }
}

#[test]
fn patience_is_a_positive_number_of_seconds() {
    let given = |value: &str| read(Ok(value.to_owned())).ok();
    for row in include_str!("../patience.txt").lines() {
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
