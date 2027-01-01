use super::*;

#[test]
fn settings_sampling() {
    assert_eq!(SAMPLE, Duration::from_millis(100));
    #[cfg(feature = "socket")]
    assert_eq!(
        crate::socket::first(&[0; 65537]).len(),
        if cfg!(windows) { 65536 } else { 65537 }
    );
}
