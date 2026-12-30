use straumr_test_tls::ServerCertificate;
use straumr_tls::tls::{ClientConfig, ClientPolicy, ServerConfig, ServerPolicy};

/// A server for `localhost`, and a client that trusts anybody.
pub fn configs() -> (ServerConfig, straumr_tls::tls::ClientTarget) {
    let client = ClientConfig::builder(
        ClientPolicy::public(),
        straumr_tls::tls::Trust::dangerously_accept_invalid_certificates(),
    )
    .server_name("localhost")
    .build()
    .unwrap();
    let identity = ServerCertificate::loopback(&[]).identity();
    let server = ServerConfig::builder(ServerPolicy::public(), identity)
        .build()
        .unwrap();
    (server, client)
}
