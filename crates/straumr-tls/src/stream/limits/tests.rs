use super::*;

#[test]
fn guide_signer() {
    use std::time::Duration;
    use straumr_test_support::guide::{GUIDE, contains_in};
    let handbook = include_str!("../../../HANDSHAKE.md");
    assert_eq!(SIGNER_LISTEN_BYTES % 1024, 0);
    contains_in(
        handbook,
        "While an external signer works",
        &format!("{} KiB, since", SIGNER_LISTEN_BYTES / 1024),
    );
    let mut signer = crate::SignerPause::default();
    let longest = SIGNER_LONGEST_PAUSE;
    let mut expected = SIGNER_FIRST_PAUSE;
    while expected < longest {
        assert_eq!(signer.pause(), expected);
        expected += expected / SIGNER_PAUSE_PART.get();
    }
    assert_eq!(signer.pause(), longest);
    assert_eq!(signer.pause(), longest);
    let first = SIGNER_FIRST_PAUSE.as_micros();
    let last = longest.as_millis();
    let part = SIGNER_PAUSE_PART.get();
    contains_in(
        GUIDE,
        "| Signer polling |",
        &format!(
            "| Signer polling | {first} µs to {last} ms | Without a descriptor the driver waits {first} µs before asking again. Each pause grows by 1/{part} up to {last} ms. |"
        ),
    );
    let _ = crate::tls::Readiness::wait_timeout as fn(&crate::tls::Readiness, Duration) -> _;
    contains_in(
        GUIDE,
        "On a blocking transport",
        "`Readiness::wait_timeout(straumr_base::time::Timeout::Off)` waits indefinitely for the signer.",
    );
}
