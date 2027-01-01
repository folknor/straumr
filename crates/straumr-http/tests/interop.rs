use std::time::Duration;
use straumr_dial::HttpProtocol;
use straumr_http::*;

#[test]
#[ignore = "requires public Internet and trusted roots"]
#[expect(
    clippy::print_stderr,
    reason = "identify the public server and response in the live test"
)]
fn interop_public_https() {
    for (host, policy, protocol) in [
        (
            "https://example.com/",
            ProtocolPolicy::Http1,
            HttpProtocol::Http1,
        ),
        (
            "https://www.cloudflare.com/",
            ProtocolPolicy::NegotiateHttp2OverTls,
            HttpProtocol::Http2,
        ),
    ] {
        let cfg = Config {
            protocol: policy,
            total_timeout: straumr_base::time::Timeout::After(Duration::from_secs(20)),
            ..Config::default()
        };
        let response = BlockingClient::try_new(cfg.clone())
            .unwrap()
            .send(Request::get(host).build().unwrap())
            .unwrap();
        eprintln!(
            "blocking {host} {:?} {}",
            response.protocol, response.status
        );
        assert_eq!(response.protocol, protocol);
        assert!(!response.bytes().unwrap().is_empty());
        #[cfg(feature = "tokio")]
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let r = Client::try_tokio(cfg)
                    .unwrap()
                    .send(Request::get(host).build().unwrap())
                    .await
                    .unwrap();
                eprintln!("tokio {host} {:?} {}", r.protocol, r.status);
                assert_eq!(r.protocol, protocol);
                assert!(!r.bytes().await.unwrap().is_empty());
            });
    }
}
