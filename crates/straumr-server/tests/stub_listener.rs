#![cfg(feature = "stub")]
use straumr_server::stub::Stub;
#[test]
fn stub_listener_is_loopback_only_and_urls_follow_the_bound_family() {
    use std::net::TcpListener;
    let mut tested = 0;
    for address in ["127.0.0.1:0", "[::1]:0"] {
        let listener = match TcpListener::bind(address) {
            Ok(listener) => listener,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::AddrNotAvailable | std::io::ErrorKind::Unsupported
                ) =>
            {
                continue;
            }
            Err(error) => panic!("{address} failed {error}"),
        };
        let actual = listener.local_addr().unwrap();
        let stub = Stub::from_listener(listener, vec![], Default::default(), 0).unwrap();
        assert_eq!(stub.url(), format!("http://{actual}"));
        assert_eq!(stub.addr, actual);
        tested += 1;
    }
    assert!(tested > 0);
    let listener = TcpListener::bind(
        &[
            "0.0.0.0:0".parse::<std::net::SocketAddr>().unwrap(),
            "[::]:0".parse().unwrap(),
        ][..],
    )
    .unwrap();
    let error = Stub::from_listener(listener, vec![], Default::default(), 0)
        .err()
        .unwrap();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    assert_eq!(
        straumr_server::InvalidSetting::of(&error),
        Some(straumr_server::InvalidSetting::NotLoopback)
    );
}
