//! WebSocket limits promised by the settings guide.
use straumr_ws::{ClientHandshake, ConfigError, ConnectionOptions, Limits};

#[test]
fn settings_guide() {
    let guide = include_str!("../../../docs/timeouts-and-errors.md");
    let ConfigError::Limit(head) = ClientHandshake::template()
        .try_with_max_request_head(0)
        .unwrap_err()
    else {
        panic!("expected the request head bounds")
    };
    assert!(guide.contains(&format!("from {} B to {} MiB", head.min, head.max >> 20)));
    assert!(guide.contains(&format!(
        "Input buffer ({} B to {} MiB)",
        Limits::MIN_INPUT_BUFFER,
        Limits::MAX_INPUT_BUFFER >> 20
    )));
    assert!(guide.contains(&format!(
        "at least {} KiB per read",
        ConnectionOptions::MIN_CLOSE_SEARCH_READ >> 10
    )));
}
