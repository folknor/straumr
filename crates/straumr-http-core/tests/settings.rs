//! Effective HTTP/2 settings through the public API.
use straumr_http_core::{Limits, h2::conn::ServerConfig};

#[test]
fn server_defaults_use_shared_limits_with_auto_release_and_extended_connect_off() {
    let config = ServerConfig::new();
    assert_eq!(config.get_message_limits(), Limits::new());
    assert!(!config.get_auto_release());
    assert!(!config.get_connect_protocol());
}

#[test]
fn default_budgets_scale_with_concurrency_above_the_floor() {
    for (streams, basis) in [(1, 100), (100, 100), (101, 101)] {
        let config = ServerConfig::new()
            .try_max_concurrent_streams(streams)
            .unwrap();
        let resets = config.get_reset_budget();
        let controls = config.get_control_budget();
        assert_eq!(resets.burst, 2 * basis);
        assert_eq!(resets.per_response, 4);
        assert_eq!(controls.burst, 10 * basis);
        assert_eq!(controls.per_work, 10);
        assert_eq!(config.get_max_unread_answers(), 10 * basis);
    }
}
