use super::*;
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

/// What both ends of one handshake write, with nothing between them and their sinks.
fn logs(version: ProtocolVersion) -> [Arc<WriterKeyLog<Vec<u8>>>; 2] {
    let sinks = [(); 2].map(|()| Arc::new(WriterKeyLog::new(Vec::new())));
    let [of_client, of_server] = sinks.clone();
    let (server, der) = p256_server(version);
    let client = client_of(version, roots_of(&der)).key_log(of_client);
    let mut client = Connection::client(&client.build().unwrap()).unwrap();
    let mut server = Connection::server(&server.key_log(of_server).build().unwrap());
    drive_pair(&mut client, &mut server);
    sinks
}

#[test]
fn keylog_tls13_loopback_agrees() {
    let [client, server] = logs(V13);
    let want_labels = [
        "CLIENT_HANDSHAKE_TRAFFIC_SECRET",
        "SERVER_HANDSHAKE_TRAFFIC_SECRET",
        "CLIENT_TRAFFIC_SECRET_0",
        "SERVER_TRAFFIC_SECRET_0",
        "EXPORTER_SECRET",
    ];
    check_logs(
        client.writer_lock_for_test().sink(),
        server.writer_lock_for_test().sink(),
        &want_labels,
        64,
    );
}

#[test]
fn keylog_tls12_loopback_agrees() {
    let [client, server] = logs(V12);
    check_logs(
        client.writer_lock_for_test().sink(),
        server.writer_lock_for_test().sink(),
        &["CLIENT_RANDOM"],
        96,
    );
}
