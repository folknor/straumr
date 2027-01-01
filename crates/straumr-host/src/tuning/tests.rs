use super::*;

#[test]
fn settings_sampling() {
    assert_eq!(SAMPLE, Duration::from_millis(100));
    let paragraph = straumr_test_support::guide::paragraph_with(
        include_str!("../../../../docs/timeouts-and-errors.md"),
        "every tenth of a second, and the write fails with `BrokenPipe`",
    );
    assert!(
        paragraph.contains("Put the socket into one of these"),
        "{paragraph}"
    );
    #[cfg(feature = "socket")]
    assert_eq!(
        crate::socket::first(&[0; 65537]).len(),
        if cfg!(windows) { 65536 } else { 65537 }
    );
}
