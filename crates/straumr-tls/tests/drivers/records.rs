use super::*;
#[test]
fn tamper() {
    for v in [TLSv1_2, TLSv1_3] {
        let (cfg, roots) = local();
        let mut server = Connection::server(&cfg);
        let mut client = Connection::client(
            &ClientConfig::builder(
                ClientPolicy::public().versions(&[v]),
                Trust::roots(roots).unwrap(),
            )
            .server_name("localhost")
            .build()
            .unwrap(),
        )
        .unwrap();
        for _ in 0..8 {
            server.feed(&client.pop()).unwrap();
            client.feed(&server.pop()).unwrap();
            if client.is_handshake_complete() && server.is_handshake_complete() {
                break;
            }
        }
        client.send(b"protected").unwrap();
        let mut record = client.pop();
        *record.last_mut().unwrap() ^= 1;
        assert!(server.feed(&record).is_err());
        assert!(server.recv().is_empty());
    }
}
#[test]
fn excluded_configuration() {
    use straumr_tls::tls::NamedGroup;
    let hybrid = NamedGroup::Secp384r1MlKem1024;
    assert_eq!(NamedGroup::from_codepoint(0x11ed), Some(hybrid));
    assert_eq!(NamedGroup::from_name("SecP384r1MLKEM1024"), Some(hybrid));
    assert_eq!(hybrid.name(), "SecP384r1MLKEM1024");
    assert_eq!(hybrid.codepoint(), 0x11ed);
    for code in [0x19, 0x11eb, 0x100, 0x101, 0x102, 0x103, 0x104] {
        assert_eq!(NamedGroup::from_codepoint(code), None);
    }
    for code in [0x002f, 0x009c] {
        assert!(straumr_tls::tls::SupportedCipherSuite::from_codepoint(code).is_none());
    }
    use straumr_tls::tls::ProtocolVersion;
    for bad in [0x0300, 0x0301, 0x0302, 0xaaaa] {
        for codes in [[bad, 0x0304], [0x0304, bad]] {
            let mixed: Option<Vec<_>> = codes
                .into_iter()
                .map(ProtocolVersion::from_codepoint)
                .collect();
            assert_eq!(mixed, None);
        }
    }
    let policy = ClientPolicy::private().versions(&[TLSv1_2, TLSv1_3]);
    let trust = Trust::dangerously_accept_invalid_certificates();
    let config = ClientConfig::builder(policy, trust).server_name("localhost");
    assert_eq!(
        config.build().err(),
        Some(straumr_tls::tls::ConfigError::NotInProfile(
            straumr_tls::tls::PolicySetting::Versions(TLSv1_2)
        ))
    );
}
