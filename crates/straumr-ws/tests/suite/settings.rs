//! Defaults shared by the opening and connection drivers.
use straumr_base::time::Timeout;
use straumr_ws::{
    AcceptPolicy, ClientHandshake, ConfigError, ConnectionOptions, Keepalive, ServerOpening,
};

#[test]
fn request_head_bounds() {
    let ConfigError::Limit(head) = ClientHandshake::template()
        .try_with_max_request_head(0)
        .unwrap_err()
    else {
        panic!("expected the request head bounds")
    };
    assert!(head.min > 0);
    let min = usize::try_from(head.min).unwrap();
    let max = usize::try_from(head.max).unwrap();
    for bound in [min, max] {
        assert_eq!(
            ClientHandshake::template()
                .try_with_max_request_head(bound)
                .unwrap()
                .max_request_head(),
            bound
        );
    }
    assert!(
        ClientHandshake::template()
            .try_with_max_request_head(max + 1)
            .is_err()
    );
}

#[test]
fn connection_defaults() {
    let keep = Keepalive::default();
    assert_eq!(keep.ping_interval(), Timeout::Off);
    assert_eq!(keep.idle_timeout(), Timeout::Off);
    assert_eq!(
        keep.close_timeout(),
        Timeout::After(Keepalive::DEFAULT_CLOSE_TIMEOUT)
    );
    assert_eq!(
        keep.message_timeout(),
        Timeout::After(Keepalive::DEFAULT_MESSAGE_TIMEOUT)
    );
    assert_eq!(
        AcceptPolicy::new(),
        AcceptPolicy::new()
            .with_connection(ConnectionOptions::new().with_write_timeout(Timeout::Off))
    );
    let (server, client) = (ServerOpening::new(), ClientHandshake::template());
    assert_eq!(server.max_request_head(), client.max_request_head());
}
