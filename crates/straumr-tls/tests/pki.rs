use straumr_pki::{
    CertificatePolicy, ReferenceName, RootCertStore,
    x509::{Certificate, Time},
};
use straumr_tls::tls::{Identity, ServerConfig, ServerPolicy};

use straumr_test_tls::validity;

fn now() -> Time {
    Time::from_unix(straumr_test_support::UnixValidity::CHECK_AT)
}
#[test]
fn pki_names_and_loopback() {
    let (cert, k) = Certificate::loopback_server(
        &validity(),
        &["::1", "localhost", "sæhrimnir.test", "saehrimnir.test"]
            .map(|name| ReferenceName::parse(name).unwrap()),
    )
    .unwrap();
    let mut roots = RootCertStore::new();
    roots.add_pem(&cert.to_pem()).unwrap();
    let chain = [cert.to_der().to_vec()];
    let policy = CertificatePolicy::new(roots);
    for host in [
        "127.0.0.1",
        "::1",
        "0:0::1",
        "localhost",
        "SÆHRIMNIR.test.",
        "saehrimnir.test",
    ] {
        let verified = policy
            .verify_server_chain(&chain, &ReferenceName::parse(host).unwrap(), &now())
            .unwrap();
        assert_eq!(verified.anchor(), cert.fingerprint());
        assert_eq!(verified.crl_checked(), 0);
    }
    for host in [
        "127.1",
        "127.0.0.1.",
        "127.0.0.01",
        "１２７。０。０。１",
        "::1:",
        "127.0.0.1::",
        "localhost..",
        "localhost\0",
        "*.test",
    ] {
        assert!(ReferenceName::parse(host).is_err(), "{host}");
    }
    let attacker = ReferenceName::parse("saehrimnir.test.attacker").unwrap();
    assert!(
        policy
            .verify_server_chain(&chain, &attacker, &now())
            .is_err()
    );
    let key = straumr_tls::tls::SigningKey::Ecdsa(k);
    let identity = Identity::new(chain.to_vec(), key).unwrap();
    // What is generated is fit for both profiles.
    for policy in [ServerPolicy::public(), ServerPolicy::private()] {
        let server = ServerConfig::builder(policy, identity.clone());
        server.build().unwrap();
    }
    assert!(policy.verify_client_chain(&chain, &now()).is_err());
}
