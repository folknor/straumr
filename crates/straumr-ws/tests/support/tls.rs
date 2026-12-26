use straumr_tls::{
    tls::{ClientConfig, ClientPolicy, Identity, ServerConfig, ServerPolicy, SigningKey},
    x509::{Certificate, Time, Validity},
};

/// A server for `localhost`, and a client that trusts anybody.
pub fn configs() -> (ServerConfig, ClientConfig) {
    let valid = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2045, 1, 1, 0, 0, 0),
    );
    let (cert, key) = Certificate::loopback_server(&valid, &[]).unwrap();
    let client = ClientConfig::builder(
        ClientPolicy::public(),
        straumr_tls::tls::Trust::dangerously_accept_invalid_certificates(),
    )
    .server_name("localhost")
    .build()
    .unwrap();
    let identity = Identity::new(vec![cert.to_der().to_vec()], SigningKey::Ecdsa(key)).unwrap();
    let server = ServerConfig::builder(ServerPolicy::public(), identity)
        .build()
        .unwrap();
    (server, client)
}
