//! What is left of a connection that failed, was aborted or said goodbye.
use super::*;
use std::panic::{AssertUnwindSafe, catch_unwind};

const FAULT: AlertDescription = AlertDescription::InternalError;

/// A client and a server of each version, and of both.
fn versions() -> [(crate::tls::ClientTarget, ServerConfig); 3] {
    [
        (tls12_client_cfg(), tls12_server_cfg()),
        (tls13_client_cfg(), tls13_server_cfg()),
        (auto_client_cfg(), auto_server_cfg()),
    ]
}

fn exports(conn: &Connection) -> Result<(), Error> {
    conn.tls_exporter(b"EXPORTER-test", None, &mut [0; 16])
}

/// There is no engine any more, and so none of its secrets. Nothing brings one back.
fn is_over(conn: &mut Connection) {
    let refused = Err(Error::InappropriateState);
    assert!(!conn.session.is_live());
    assert_eq!(
        exports(conn),
        Err(Error::Exporter(crate::tls::ExporterFault::Ended))
    );
    assert_eq!(conn.send(b"x"), refused);
    assert_eq!(conn.request_key_update(), refused);
    assert_eq!(conn.provide_signature(vec![0; 64]), refused);
    assert_eq!(conn.feed(&[]), Err(Error::InappropriateState));
    let queued = conn.pending_output();
    conn.close().unwrap();
    conn.abort_with_alert(FAULT);
    assert_eq!(conn.pending_output(), queued);
    if queued > 0 {
        assert!(matches!(conn.drive(), Ok(Step::WantWrite)));
        assert_eq!(conn.pop().len(), queued);
    }
    assert!(conn.drive().is_err() && conn.pop().is_empty());
}

/// Wherever the handshake is when it fails, and whoever ends it.
#[test]
fn a_failed_handshake_leaves_no_engine() {
    for (version, (client, server)) in versions().into_iter().enumerate() {
        for flights in 0..3 {
            for client_ends in [true, false] {
                let mut client = Connection::client(&client).unwrap();
                let mut server = Connection::server(&server);
                if flights > 0 {
                    server.feed(&client.pop()).unwrap();
                }
                if flights > 1 {
                    client.feed(&server.pop()).unwrap();
                }
                let (own, peer) = if client_ends {
                    (&mut client, &mut server)
                } else {
                    (&mut server, &mut client)
                };
                let complete = own.is_handshake_complete();
                own.abort_with_alert(FAULT);
                let last = own.pop();
                is_over(own);
                assert_eq!(own.is_handshake_complete(), complete);
                // The alert comes with what was still queued, and is understood wherever
                // the peer is. That can complete the handshake before it ends.
                let error = peer.feed(&last).unwrap_err();
                assert_eq!(error.peer_alert(), Some(FAULT), "{error:?}");
                is_over(peer);
                let done = if client_ends {
                    flights == 2
                } else {
                    version > 0 && flights > 0
                };
                assert_eq!(peer.is_handshake_complete(), done);
            }
        }
    }
}

/// The application data of an authenticated peer and all that was negotiated can still be
/// read, whether the failure came with the data or behind it.
#[test]
fn a_connection_that_fails_later_keeps_what_was_settled() {
    let modern = (
        tls13_client_builder().alpn(vec![b"h2".to_vec()]),
        tls13_server_builder().alpn(vec![b"h2".to_vec()]),
    );
    let modern = (modern.0.build().unwrap(), modern.1.build().unwrap());
    for (client, server) in versions().into_iter().chain([modern]) {
        for (at_server, together) in [(false, false), (false, true), (true, false), (true, true)] {
            let mut client = Connection::client(&client).unwrap();
            let mut server = Connection::server(&server);
            drive_pair(&mut client, &mut server);
            let (own, peer) = if at_server {
                (&mut server, &mut client)
            } else {
                (&mut client, &mut server)
            };
            let seen = |conn: &Connection| {
                (
                    conn.handshake_info(),
                    conn.negotiated_version(),
                    conn.alpn_selected().map(<[u8]>::to_vec),
                    conn.peer_certificates().cloned(),
                    conn.peer_server_name()
                        .map(|s| alloc::string::String::from(s.as_str())),
                    conn.extended_master_secret(),
                    conn.record_size_limit_negotiated(),
                    (conn.peer_key_updates(), conn.sent_key_updates()),
                )
            };
            assert_eq!(exports(own), Ok(()));
            if own.negotiated_version() == Some(ProtocolVersion::TLSv1_3) {
                peer.request_key_update().unwrap();
                own.feed(&peer.pop()).unwrap();
                peer.feed(&own.pop()).unwrap();
                assert_eq!((own.peer_key_updates(), own.sent_key_updates()), (1, 1));
            }
            let before = seen(own);
            assert!(before.0.is_some() && before.3.is_some() != at_server);

            peer.send(b"last words").unwrap();
            let mut wire = peer.pop();
            if !together {
                own.feed(&wire).unwrap();
                wire.clear();
            }
            peer.abort_with_alert(FAULT);
            wire.extend(peer.pop());
            assert_eq!(own.feed(&wire), Err(Error::AlertReceived(FAULT)));
            is_over(own);
            assert_eq!(seen(own), before);
            assert_eq!(own.recv(), b"last words");
            assert!(own.recv().is_empty());
        }
    }
}

/// A goodbye is no failure: what was established can still be exported.
#[test]
fn a_goodbye_after_the_handshake_keeps_the_exporter() {
    for (client, server) in versions() {
        let mut client = Connection::client(&client).unwrap();
        let mut server = Connection::server(&server);
        drive_pair(&mut client, &mut server);
        client.close().unwrap();
        server.feed(&client.pop()).unwrap();
        server.close().unwrap();
        client.feed(&server.pop()).unwrap();
        for conn in [&client, &server] {
            assert!(conn.received_close_notify() && exports(conn).is_ok());
        }
    }
}

/// A client that says goodbye behind its first Finished still has the key for the answer.
/// The server completes the handshake, the client does not.
#[test]
fn a_tls12_client_that_leaves_early_can_read_the_answer() {
    let mut client = Connection::client(&tls12_client_cfg()).unwrap();
    let mut server = Connection::server(&tls12_server_cfg());
    server.feed(&client.pop()).unwrap();
    client.feed(&server.pop()).unwrap();
    client.close().unwrap();
    server.feed(&client.pop()).unwrap();
    assert!(server.is_handshake_complete() && server.received_close_notify());
    // Its Finished opens, or this would be `BadRecordMac` or a `Protocol` fault.
    let error = client.feed(&server.pop());
    assert_eq!(error, Err(Error::HandshakeCancelled));
    assert_eq!(
        Error::HandshakeCancelled.disposition(),
        crate::tls::Disposition::Failed
    );
    assert_eq!(
        client.fatal_alert_outcome(),
        AlertOutcome::Suppressed(FAULT)
    );
    assert!(client.pop().is_empty(), "nothing follows a goodbye");
    assert!(!client.is_handshake_complete());
    is_over(&mut client);
}

#[test]
fn a_panic_after_completion_preserves_only_the_fact_of_completion() {
    for (client, server) in versions() {
        let mut client = Connection::client(&client).unwrap();
        let mut server = Connection::server(&server);
        drive_pair(&mut client, &mut server);
        for conn in [&mut client, &mut server] {
            assert!(conn.is_handshake_complete());
            catch_unwind(AssertUnwindSafe(|| {
                conn.session
                    .advance::<()>(|_, _| panic!("during a later step"))
            }))
            .unwrap_err();
            is_over(conn);
            assert!(conn.is_handshake_complete());
            assert!(conn.handshake_info().is_none());
        }
    }
}

/// Panics when it is told the secret with this label.
struct Fragile(&'static str);
impl crate::tls::KeyLog for Fragile {
    fn log(&self, record: crate::tls::KeyLogRecord<'_>) {
        let label = record.label();
        assert_ne!(label, self.0, "asked for");
    }
}

/// Whoever catches a panic of his own code is not left with an engine that stopped half
/// way: neither while input is read nor while a signature is put to use.
#[test]
fn a_panic_in_the_callers_code_ends_the_connection() {
    for label in ["SERVER_HANDSHAKE_TRAFFIC_SECRET", "SERVER_TRAFFIC_SECRET_0"] {
        let (key, leaf) = ecdsa_p256_identity();
        let external = crate::tls::SigningKey::External {
            schemes: vec![SignatureScheme::ECDSA_SECP256R1_SHA256],
        };
        let config = ServerConfig::builder(
            ServerPolicy::public(),
            Identity::new(vec![leaf], external).unwrap(),
        )
        .key_log(Arc::new(Fragile(label)))
        .build()
        .unwrap();
        let mut client = Connection::client(&tls13_client_cfg()).unwrap();
        let mut server = Connection::server(&config);
        let hello = client.pop();
        let fed = catch_unwind(AssertUnwindSafe(|| server.feed(&hello)));
        if let Ok(fed) = fed {
            fed.unwrap();
            let request = server.signature_request().unwrap();
            let signature = key.sign::<Sha256>(&request.message).unwrap().to_der();
            catch_unwind(AssertUnwindSafe(|| server.provide_signature(signature))).unwrap_err();
        } else {
            assert_eq!(label, "SERVER_HANDSHAKE_TRAFFIC_SECRET");
        }
        assert!(!server.is_handshake_complete() && server.signature_request().is_none());
        is_over(&mut server);
    }
}

#[test]
fn a_refusal_preserves_the_engine_but_a_sealing_failure_drops_it() {
    use crate::tls::{Disposition, InternalFault, Negotiation, TlsLimit, WriteLimit};
    for (config, server) in versions() {
        let mut client = Connection::client(&config).unwrap();
        assert!(matches!(client.negotiation(), Negotiation::Pending { .. }));
        let mut peer = Connection::server(&server);
        drive_pair(&mut client, &mut peer);
        let settled = Negotiation::Complete(client.handshake_info().unwrap());
        let limit = Error::Limit(TlsLimit::WriteKeyRecords(42));
        let refusal = client
            .session
            .write(|_| Err(limit.clone().before_write()))
            .unwrap_err();
        assert_eq!(refusal, Error::WriteRefused(WriteLimit::Records(42)));
        assert_eq!(refusal.disposition(), Disposition::Unchanged);
        client.send(b"ok").unwrap();
        peer.feed(&client.pop()).unwrap();
        assert_eq!(peer.recv(), b"ok");
        let fault = Error::Internal(InternalFault::RecordEpoch);
        let failed = client.session.write(|_| Err(fault.clone())).unwrap_err();
        assert_eq!(failed, fault);
        assert_eq!(failed.disposition(), Disposition::Failed);
        assert_eq!(client.negotiation(), settled);
        assert_eq!(client.fatal_alert_outcome(), AlertOutcome::Queued(FAULT));
        let alert = peer.feed(&client.pop()).unwrap_err();
        assert_eq!(alert.disposition(), Disposition::Peer(FAULT));
        assert!(peer.pop().is_empty());
        is_over(&mut client);
        is_over(&mut peer);
    }
}
