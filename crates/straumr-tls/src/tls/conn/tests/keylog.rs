use super::*;
use crate::test_dates::validity;

use crate::tls::WriterKeyLog;
use alloc::{collections::BTreeMap, sync::Arc};

fn same(label: &str, field: &str, client: &str, server: &str) {
    let mismatch = client.bytes().zip(server.bytes()).position(|(a, b)| a != b);
    if mismatch.is_some() || client.len() != server.len() {
        panic!(
            "{label} {field}: client length {}, server length {}, first difference at {}",
            client.len(),
            server.len(),
            mismatch.unwrap_or(client.len().min(server.len()))
        );
    }
}

fn check_logs(client: &[u8], server: &[u8], labels: &[&str], width: usize) {
    let read = |side: &str, log| {
        let mut entries = BTreeMap::new();
        for line in core::str::from_utf8(log).unwrap().lines() {
            let mut fields = line.split_ascii_whitespace();
            let Some(label) = fields.next().filter(|label| labels.contains(label)) else {
                panic!("{side}: missing or unexpected label");
            };
            let mut field = |name, length| {
                let value = fields.next().unwrap_or_default();
                assert_eq!(value.len(), length, "{side} {label} {name}");
                assert!(
                    value.bytes().all(|b| b.is_ascii_hexdigit()),
                    "{side} {label} {name}"
                );
                value
            };
            let random = field("client random", 64);
            let secret = field("secret", width);
            assert!(fields.next().is_none(), "{side} {label}: extra fields");
            assert!(
                entries.insert(label, (random, secret)).is_none(),
                "{side}: duplicate {label}"
            );
        }
        assert_eq!(entries.len(), labels.len(), "{side} label count");
        entries
    };
    let client = read("client", client);
    let server = read("server", server);
    let random = client[labels[0]].0;
    for &label in labels {
        same(label, "client random", random, client[label].0);
        same(label, "server random", random, server[label].0);
        same(label, "secret", client[label].1, server[label].1);
    }
}

#[test]
fn keylog_mismatch_omits_the_values() {
    let panic = std::panic::catch_unwind(|| same("KNOWN", "secret", "marker-one", "marker-two"))
        .unwrap_err();
    let text = panic.downcast_ref::<alloc::string::String>().unwrap();
    assert!(text.contains("KNOWN secret") && text.contains("difference at 7"));
    assert!(!text.contains("marker"));
}

#[test]
fn keylog_tls13_loopback_agrees() {
    let (mut server_config, cert_der) = rsa_server();
    let clients = Arc::new(WriterKeyLog::new(Vec::new()));
    let servers = Arc::new(WriterKeyLog::new(Vec::new()));
    server_config.options().key_log =
        Some(std::sync::Arc::<_>::clone(&servers) as std::sync::Arc<dyn crate::tls::KeyLog>);

    let mut roots = RootCertStore::new();
    roots.add_der(cert_der).unwrap();

    let mut crng = crate::test_util::drbg(b"kl-client", b"nonce");
    let srng = crate::test_util::drbg(b"kl-server", b"nonce");
    let mut client_config = CompiledClient::trusting(roots);
    client_config.options().key_log =
        Some(std::sync::Arc::<_>::clone(&clients) as std::sync::Arc<dyn crate::tls::KeyLog>);
    let mut client = ClientConnection::new_with_offer(
        client_config,
        loopback(),
        &mut crng,
        &[CipherSuite::AES_128_GCM_SHA256],
        &[GroupCode::X25519],
    );
    let mut server = ServerConnection::new(server_config, srng);

    drive_pair(&mut client, &mut server);

    let want_labels = [
        "CLIENT_HANDSHAKE_TRAFFIC_SECRET",
        "SERVER_HANDSHAKE_TRAFFIC_SECRET",
        "CLIENT_TRAFFIC_SECRET_0",
        "SERVER_TRAFFIC_SECRET_0",
        "EXPORTER_SECRET",
    ];
    check_logs(
        &clients.writer_lock_for_test(),
        &servers.writer_lock_for_test(),
        &want_labels,
        64,
    );
}

#[test]
fn keylog_tls12_loopback_agrees() {
    let mut crng = crate::test_util::drbg(b"kl12-client", b"nonce");
    let srng = crate::test_util::drbg(b"kl12-server", b"nonce");

    // Generate an ECDSA P-256 server cert.
    let mut keyrng = crate::test_util::drbg(b"kl12-key", b"nonce");
    let key = straumr_crypto::ec::EcdsaPrivateKey::try_generate(
        straumr_crypto::ec::CurveId::P256,
        &mut keyrng,
    )
    .unwrap();
    let validity = validity();
    let cert = Certificate::self_signed_general(
        &CertSigner::Ecdsa(&key),
        &DistinguishedName::common_name("kl12.example"),
        &validity,
        1,
        crate::x509::DeclaredRole::EndEntity,
        &["kl12.example"],
    )
    .unwrap();
    let cert_der = cert.to_der().to_vec();

    let clients = Arc::new(WriterKeyLog::new(Vec::new()));
    let servers = Arc::new(WriterKeyLog::new(Vec::new()));

    let mut server_config = ServerConfig12::with_ecdsa(alloc::vec![cert_der.clone()], key);
    server_config.options().key_log =
        Some(std::sync::Arc::<_>::clone(&servers) as std::sync::Arc<dyn crate::tls::KeyLog>);

    let mut roots = RootCertStore::new();
    roots.add_der(cert_der).unwrap();

    let mut client_config = CompiledClient::trusting12(roots);
    client_config.options().key_log =
        Some(std::sync::Arc::<_>::clone(&clients) as std::sync::Arc<dyn crate::tls::KeyLog>);

    let mut client =
        ClientConnection12::new(client_config, host("kl12.example"), &mut crng).unwrap();
    let mut server = ServerConnection12::new(server_config, srng);

    drive_pair(&mut client, &mut server);

    check_logs(
        &clients.writer_lock_for_test(),
        &servers.writer_lock_for_test(),
        &["CLIENT_RANDOM"],
        96,
    );
}
