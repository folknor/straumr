use super::*;

/// `resumed` / `early_data_*` follow a PSK resumption with 0-RTT.
#[test]
fn resumption_and_early_data_are_reported() {
    let server_cfg = {
        let mut c = tls13_server_cfg(true);
        c.edit(|c| c.max_early_data_size = core::num::NonZeroU32::new(4096));
        c
    };
    let mut client = Connection::client(&tls13_client_cfg(None)).unwrap();
    let mut server = Connection::server(&server_cfg).unwrap();
    drive_pair(&mut client, &mut server);
    let session = client.take_session().expect("ticket");
    let mut client = Connection::client(&tls13_client_cfg(Some(session))).unwrap();
    client.write_early_data(b"0rtt").unwrap();
    let mut server = Connection::server(&server_cfg).unwrap();
    drive_pair(&mut client, &mut server);
    for c in [&client, &server] {
        assert!(c.resumed());
        assert!(c.early_data_offered());
        assert!(c.early_data_accepted());
        assert!(!c.hello_retry_request_used());
    }
    assert_eq!(server.take_early_data().unwrap(), b"0rtt");
}

/// RFC 8446 §4.2.9 `psk_ke`: when both sides allow PSK-only key
/// exchange the resumed handshake carries no `key_share`, the (EC)DHE
/// input of the key schedule is the zero string (§7.1) and 0-RTT works
/// as under `psk_dhe_ke`. The mode is the SERVER's preference among
/// the client's advertised ones, and a client that did not advertise
/// `psk_ke` is never served it.
#[test]
fn psk_ke_resumption_with_early_data() {
    use crate::tls::PskKeyExchangeMode::{self, PskDheKe, PskKe};
    let session_from = |server_cfg: &Config, client_cfg: &Config| {
        let mut client = Connection::client(client_cfg).unwrap();
        let mut server = Connection::server(server_cfg).unwrap();
        drive_pair(&mut client, &mut server);
        client.take_session().expect("ticket")
    };
    let server_cfg = |modes: &[PskKeyExchangeMode]| {
        let mut c = tls13_server_builder()
            .ticket_key([0x5a; 32])
            .psk_modes(modes)
            .build()
            .unwrap();
        c.edit(|c| c.max_early_data_size = core::num::NonZeroU32::new(4096));
        c
    };
    let client_cfg = |modes: &[PskKeyExchangeMode], session: Option<ResumptionSession>| {
        let mut b = tls13_client_builder().psk_modes(modes);
        if let Some(s) = session {
            b = b.resumption_session(s);
        }
        b.build().unwrap()
    };
    for (server_modes, client_modes, expect) in [
        // The server prefers psk_ke; the client allows it.
        (&[PskKe, PskDheKe][..], &[PskDheKe, PskKe][..], PskKe),
        // The server allows only psk_ke; the client allows both.
        (&[PskKe][..], &[PskKe, PskDheKe][..], PskKe),
        // The server prefers psk_dhe_ke.
        (&[PskDheKe, PskKe][..], &[PskKe, PskDheKe][..], PskDheKe),
        // The client did not advertise psk_ke: the server may prefer
        // it, but "MUST NOT select a key exchange mode that is not
        // listed by the client".
        (&[PskKe, PskDheKe][..], &[PskDheKe][..], PskDheKe),
    ] {
        let scfg = server_cfg(server_modes);
        let session = session_from(&scfg, &client_cfg(client_modes, None));
        let mut client = Connection::client(&client_cfg(client_modes, Some(session))).unwrap();
        client.write_early_data(b"0rtt").unwrap();
        let mut server = Connection::server(&scfg).unwrap();
        drive_and_exchange(&mut client, &mut server);
        for c in [&client, &server] {
            assert!(c.resumed(), "{server_modes:?} / {client_modes:?}");
            assert!(c.early_data_accepted());
            assert_eq!(c.psk_key_exchange_mode(), Some(expect));
            assert_eq!(c.negotiated_group().is_none(), expect == PskKe);
            assert!(c.external_psk_identity().is_none());
        }
        assert_eq!(server.take_early_data().unwrap(), b"0rtt");
        // The resumed connection is itself resumable (a fresh ticket
        // came with it).
        assert!(client.take_session().is_some());
    }

    // No common mode: the server refuses the PSK and the handshake is a
    // full one - and a client that advertised only psk_ke can use no
    // ticket from a psk_dhe_ke-only server, so it is issued none
    // (§4.2.9). The full handshake itself is unaffected.
    let scfg = server_cfg(&[PskDheKe]);
    let mut client = Connection::client(&client_cfg(&[PskKe], None)).unwrap();
    let mut server = Connection::server(&scfg).unwrap();
    drive_and_exchange(&mut client, &mut server);
    assert!(client.take_session().is_none(), "no usable ticket");
    // With the ticket from a psk_ke-capable server and only psk_ke
    // advertised, a psk_dhe_ke-only server falls back to a full
    // handshake rather than pick a mode the client did not list.
    let session = session_from(&server_cfg(&[PskKe]), &client_cfg(&[PskKe], None));
    let mut client = Connection::client(&client_cfg(&[PskKe], Some(session))).unwrap();
    let mut server = Connection::server(&scfg).unwrap();
    drive_and_exchange(&mut client, &mut server);
    assert!(!client.resumed() && !server.resumed());
    assert_eq!(client.psk_key_exchange_mode(), None);
    // An empty mode list: no PSK offer, no ticket.
    let session = session_from(&server_cfg(&[PskKe]), &client_cfg(&[PskKe], None));
    let mut client = Connection::client(&client_cfg(&[], Some(session))).unwrap();
    let mut server = Connection::server(&server_cfg(&[PskKe, PskDheKe])).unwrap();
    drive_and_exchange(&mut client, &mut server);
    assert!(!client.resumed() && client.take_session().is_none());
}

/// `take_session` yields `None` on a server engine and before any ticket;
/// `write_early_data` is rejected on a non-(TLS 1.3 client) engine.
#[test]
fn session_and_early_data_guards() {
    let server_cfg = tls13_server_cfg(true);
    let mut server = Connection::server(&server_cfg).unwrap();
    assert!(server.take_session().is_none());
    assert!(matches!(
        server.write_early_data(b"x"),
        Err(Error::InappropriateState)
    ));
}
