use super::*;
use crate::tls::codec::write_record;
use crate::tls::codec::{CipherSuite, ClientHello, ServerHello, hs_type, read_record};
use crate::tls::refusal::expect::{Fault, *};
use crate::tls::{FormRule, HandshakeField as Field, ProtocolFault, RecordRule, VersionFault};

fn test_rsa_server_config() -> ServerConfig12 {
    use crate::test_util::rsa_test_key_a;
    use crate::x509::{Certificate, DistinguishedName, Time, Validity};
    let key = rsa_test_key_a();
    let name = DistinguishedName::common_name("test.example");
    let validity = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2034, 1, 1, 0, 0, 0),
    );
    let cert = Certificate::self_signed(&key, &name, &validity, 1, false).unwrap();
    let boxed = RsaPrivateKey::from_pkcs1_der(&key.to_pkcs1_der()).unwrap();
    ServerConfig12::with_rsa(alloc::vec![cert.to_der().to_vec()], boxed)
}

/// The TLS 1.2 server's `ServerKeyExchange` scheme for an RSA identity
/// against the client's offer: RSA-PSS when offered, else PKCS#1 v1.5
/// (RFC 5246 §7.4.1.4.1 - a client such as Mbed TLS's lists no RSA-PSS
/// for 1.2), else `handshake_failure`. A key certified as
/// `id-RSASSA-PSS` never falls back to PKCS#1 v1.5.
#[test]
fn server12_rsa_scheme_follows_the_client_offer() {
    let s = |v: &[u16]| {
        v.iter()
            .map(|&c| SignatureScheme::numbered(c))
            .collect::<Vec<_>>()
    };
    let cfg = test_rsa_server_config();
    assert_eq!(
        cfg.signature_scheme(&s(&[0x0403, 0x0401, 0x0501])).unwrap(),
        SignatureScheme::RSA_PKCS1_SHA256
    );
    assert_eq!(
        cfg.signature_scheme(&s(&[0x0401, 0x0804])).unwrap(),
        SignatureScheme::RSA_PSS_RSAE_SHA256
    );
    assert!(matches!(
        cfg.signature_scheme(&s(&[0x0403, 0x0807])),
        Err(Error::NothingInCommon(Negotiated::SignatureScheme))
    ));
    let mut pss = cfg;
    let identity = Arc::make_mut(&mut pss.identity);
    let form = LeafRsaForm::RsaPss(straumr_crypto::keys::PssRestriction::for_hash(
        straumr_crypto::hash::HashId::Sha256,
    ));
    identity.schemes12 = identity.key.schemes(ProtocolVersion::TLSv1_2, Some(form));
    assert!(matches!(
        pss.signature_scheme(&s(&[0x0401, 0x0804])),
        Err(Error::NothingInCommon(Negotiated::SignatureScheme))
    ));
    assert_eq!(
        pss.signature_scheme(&s(&[0x0401, 0x0809])).unwrap(),
        SignatureScheme::RSA_PSS_PSS_SHA256
    );
}

/// A Finished that has not the length of one is told that, also before the keys changed.
#[test]
fn server12_reads_a_finished_before_it_asks_for_the_keys() {
    let rng = crate::test_util::drbg(b"s12-finished", b"nonce");
    let mut server = ServerConnection12::new(test_rsa_server_config(), rng);
    let length = Message::Finished
        .field(Field::Body)
        .breaks(FormRule::Length);
    for (len, expected, code) in [
        (11, length, 50),
        (12, ProtocolFault::FinishedBeforeChange.into(), 10),
    ] {
        let result = server.on_client_finished(hs_type::FINISHED, &[0; 12][..len], &[]);
        let error = result.unwrap_err();
        assert_eq!(error, expected);
        assert_eq!(error.alert().as_u8(), code);
    }
}

/// A peer that claims a giant handshake-message length in the 3-byte
/// header and then dribbles fragments that never complete the message
/// must be rejected with our own limit once the reassembly buffer
/// would exceed `MAX_HANDSHAKE_REASSEMBLY`, rather than growing without
/// bound (memory DoS, pre-authentication).
#[test]
fn server12_caps_handshake_reassembly() {
    let cfg = test_rsa_server_config();
    let rng = crate::test_util::drbg(b"s12-reasm", b"nonce");
    let mut s = ServerConnection12::new(cfg, rng);

    // First fragment: a handshake header claiming a ~16 MiB Certificate
    // (0xFFFFFF body), with a small slice of body so `pop_handshake`
    // can never complete. Subsequent records dribble more body bytes.
    let mut first = alloc::vec![hs_type::CERTIFICATE, 0xFF, 0xFF, 0xFF];
    first.extend_from_slice(&[0u8; 16 * 1024 - 4]);
    let mut rec = Vec::new();
    write_record(
        &mut rec,
        ContentType::Handshake,
        ProtocolVersion::TLSv1_2,
        &first,
    )
    .unwrap();
    s.read_tls(&rec);
    // The first record alone is under the cap; draining it yields no
    // complete message yet (Ok(None) - buffer just grows).
    s.process_new_packets().unwrap();

    // Records of 16 KiB fill the buffer to its bound, and the next one is too much.
    let chunk = alloc::vec![0u8; 16 * 1024];
    let fits = MAX_HANDSHAKE_REASSEMBLY.max() / chunk.len() - 1;
    let over = Err(Error::Limit(crate::tls::TlsLimit::HandshakeReassembly));
    for n in 0..=fits {
        let mut rec = Vec::new();
        write_record(
            &mut rec,
            ContentType::Handshake,
            ProtocolVersion::TLSv1_2,
            &chunk,
        )
        .unwrap();
        s.read_tls(&rec);
        let expected = if n < fits { Ok(()) } else { over.clone() };
        assert_eq!(s.process_new_packets(), expected, "{n}");
    }
}

/// A server with no offered cipher suites matching ours says so.
#[test]
fn server12_rejects_no_overlap_suite() {
    let cfg = test_rsa_server_config();
    let rng = crate::test_util::drbg(b"s12-bad", b"nonce");
    let mut s = ServerConnection12::new(cfg, rng);

    // Build a synthetic CH that lists only TLS_NULL_WITH_NULL_NULL.
    let mut crng = crate::test_util::drbg(b"s12-bad-c", b"nonce");
    let mut random = [0u8; 32];
    crng.try_fill_bytes(&mut random).unwrap();
    let ch = ClientHello {
        legacy_version: 0x0303,
        random,
        session_id: Vec::new(),
        cipher_suites: alloc::vec![CipherSuite::numbered(0x0000)],
        extensions: alloc::vec![
            ext::signature_algorithms(),
            ext::supported_groups_list(&[NamedGroup::X25519]),
            ext::ec_point_formats(),
            ext::extended_master_secret_empty(),
        ],
    }
    .encode();
    let mut rec = Vec::new();
    write_record(
        &mut rec,
        ContentType::Handshake,
        ProtocolVersion::TLSv1_2,
        &ch,
    )
    .unwrap();
    s.read_tls(&rec);
    assert!(matches!(
        s.process_new_packets(),
        Err(Error::NothingInCommon(Negotiated::CipherSuite))
    ));
}

fn rsa_hello(extra: Option<crate::tls::codec::RawExtension>) -> Vec<u8> {
    let mut extensions = alloc::vec![
        ext::signature_algorithms(),
        ext::extended_master_secret_empty()
    ];
    extensions.extend(extra);
    ClientHello {
        legacy_version: 0x0303,
        random: [42; 32],
        session_id: Vec::new(),
        cipher_suites: alloc::vec![CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
        extensions,
    }
    .encode()
}

/// RFC 5246 §§7.4.1.3, 7.4.3. Suite selection needs a signing
/// kind. An inconsistent local identity is an internal error (§7.2.2).
#[test]
fn hello_without_a_local_signing_kind() {
    let mut config = test_rsa_server_config();
    let identity = Arc::make_mut(&mut config.identity);
    identity.key = SigningKey::External {
        schemes: identity.schemes12.clone(),
    };
    let rng = crate::test_util::drbg(b"no-signing-kind", b"nonce");
    let mut server = ServerConnection12::new(config, rng);
    let mut record = Vec::new();
    write_record(
        &mut record,
        ContentType::Handshake,
        ProtocolVersion::TLSv1_2,
        &rsa_hello(None),
    )
    .unwrap();
    server.read_tls(&record);
    assert_eq!(server.process_new_packets(), Err(Error::UnsupportedKeyType));
    assert_eq!(server.write_tls(), [21, 3, 3, 0, 2, 2, 80]);
}

#[test]
fn tls12_optional_ec_extensions_and_explicit_versions() {
    let hello = |extra| {
        let raw = rsa_hello(extra);
        let rng = crate::test_util::drbg(b"ec-formats", b"nonce");
        let mut server = ServerConnection12::new(test_rsa_server_config(), rng);
        server.on_client_hello(hs_type::CLIENT_HELLO, &raw[4..], &raw)?;
        Ok::<_, Error>(server.peer_formats)
    };
    assert_eq!(hello(None), Ok(false));
    assert_eq!(
        hello(Some(ext::client_supported_versions_with_tls12())),
        Ok(false)
    );
    assert_eq!(
        hello(Some((
            ExtensionType::SUPPORTED_VERSIONS,
            alloc::vec![3, 3, 3, 0]
        ))),
        Err(Message::ClientHello
            .extension(ExtensionType::SUPPORTED_VERSIONS)
            .breaks(FormRule::CutEntry))
    );
    // TLS 1.2 has no key_share and ignores its contents.
    assert_eq!(
        hello(Some((ExtensionType::KEY_SHARE, Vec::new()))),
        Ok(false)
    );
    assert_eq!(hello(Some(ext::ec_point_formats())), Ok(true));
    assert_eq!(
        hello(Some((ExtensionType::EC_POINT_FORMATS, alloc::vec![1, 1]))),
        Err(ProtocolFault::PointFormats(Message::ClientHello).into())
    );
    assert_eq!(
        hello(Some(ext::client_supported_versions())),
        Err(VersionFault::NoTls12Offered.into())
    );
}

/// A CH missing `signature_algorithms` has no scheme in common with us.
#[test]
fn server12_requires_signature_algorithms() {
    let cfg = test_rsa_server_config();
    let rng = crate::test_util::drbg(b"s12-nosig", b"nonce");
    let mut s = ServerConnection12::new(cfg, rng);

    let mut crng = crate::test_util::drbg(b"s12-nosig-c", b"nonce");
    let mut random = [0u8; 32];
    crng.try_fill_bytes(&mut random).unwrap();
    let ch = ClientHello {
        legacy_version: 0x0303,
        random,
        session_id: Vec::new(),
        cipher_suites: alloc::vec![CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
        extensions: alloc::vec![
            ext::supported_groups_list(&[NamedGroup::X25519]),
            ext::ec_point_formats(),
            ext::extended_master_secret_empty(),
        ],
    }
    .encode();
    let mut rec = Vec::new();
    write_record(
        &mut rec,
        ContentType::Handshake,
        ProtocolVersion::TLSv1_2,
        &ch,
    )
    .unwrap();
    s.read_tls(&rec);
    assert!(matches!(
        s.process_new_packets(),
        Err(Error::NothingInCommon(Negotiated::SignatureScheme))
    ));
}

/// The server defaults to
/// `require_extended_master_secret = true` and rejects any CH that
/// doesn't offer the EMS extension. Without EMS the master secret
/// is not bound to the handshake transcript, opening the
/// triple-handshake family of cross-protocol attacks (RFC 7627
/// §5.3). Configuring the server out of strict mode lets the
/// handshake proceed for legacy clients.
#[test]
fn server12_rejects_client_without_extended_master_secret_by_default() {
    let cfg = test_rsa_server_config();
    let rng = crate::test_util::drbg(b"s12-noems", b"nonce");
    let mut s = ServerConnection12::new(cfg, rng);

    let mut crng = crate::test_util::drbg(b"s12-noems-c", b"nonce");
    let mut random = [0u8; 32];
    crng.try_fill_bytes(&mut random).unwrap();
    let ch = ClientHello {
        legacy_version: 0x0303,
        random,
        session_id: Vec::new(),
        cipher_suites: alloc::vec![CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
        extensions: alloc::vec![
            ext::signature_algorithms(),
            ext::supported_groups_list(&[NamedGroup::X25519]),
            ext::ec_point_formats(),
            // (no extended_master_secret)
        ],
    }
    .encode();
    let mut rec = Vec::new();
    write_record(
        &mut rec,
        ContentType::Handshake,
        ProtocolVersion::TLSv1_2,
        &ch,
    )
    .unwrap();
    s.read_tls(&rec);
    assert!(matches!(
        s.process_new_packets(),
        Err(Error::ExtendedMasterSecretRequired)
    ));
}

/// `with_require_ems(false)` opts the server out
/// of the EMS requirement and a CH lacking the extension is
/// accepted (the handshake then proceeds to the SH).
#[test]
fn server12_accepts_no_ems_when_requirement_disabled() {
    let cfg =
        test_rsa_server_config().configure(|opts| opts.require_extended_master_secret = false);
    let rng = crate::test_util::drbg(b"s12-noems-ok", b"nonce");
    let mut s = ServerConnection12::new(cfg, rng);

    let mut crng = crate::test_util::drbg(b"s12-noems-ok-c", b"nonce");
    let mut random = [0u8; 32];
    crng.try_fill_bytes(&mut random).unwrap();
    let ch = ClientHello {
        legacy_version: 0x0303,
        random,
        session_id: Vec::new(),
        cipher_suites: alloc::vec![CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
        extensions: alloc::vec![
            ext::signature_algorithms(),
            ext::supported_groups_list(&[NamedGroup::X25519]),
            ext::ec_point_formats(),
        ],
    }
    .encode();
    let mut rec = Vec::new();
    write_record(
        &mut rec,
        ContentType::Handshake,
        ProtocolVersion::TLSv1_2,
        &ch,
    )
    .unwrap();
    s.read_tls(&rec);
    // The CH is now accepted; the handshake reached the SH-emit
    // step without erroring out.
    assert!(s.process_new_packets().is_ok());
}

/// RFC 8446 §4.1.3 - the `DOWNGRD\x01` sentinel is set ONLY by a
/// TLS-1.3-capable server that negotiated TLS 1.2 (`supports_tls13`). A
/// pinned (pure) TLS 1.2 server MUST NOT set it, or 1.3-capable clients
/// abort. This checks both arms of the gate.
#[test]
fn server12_downgrade_sentinel_gated_on_tls13_support() {
    const DOWNGRD_13: [u8; 8] = [0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, 0x01];

    // A legacy TLS 1.2 ClientHello (no supported_versions), reused for both
    // server variants.
    let build_ch = || {
        let mut crng = crate::test_util::drbg(b"s12-dgrd-c", b"nonce");
        let mut random = [0u8; 32];
        crng.try_fill_bytes(&mut random).unwrap();
        let ch = ClientHello {
            legacy_version: 0x0303,
            random,
            session_id: Vec::new(),
            cipher_suites: alloc::vec![CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
            extensions: alloc::vec![
                ext::signature_algorithms(),
                ext::supported_groups_list(&[NamedGroup::X25519]),
                ext::ec_point_formats(),
                ext::extended_master_secret_empty(),
                ext::renegotiation_info_empty(),
            ],
        }
        .encode();
        let mut rec = Vec::new();
        write_record(
            &mut rec,
            ContentType::Handshake,
            ProtocolVersion::TLSv1_2,
            &ch,
        )
        .unwrap();
        rec
    };

    let server_random = |supports_tls13: bool| -> [u8; 32] {
        let cfg = test_rsa_server_config().with_supports_tls13(supports_tls13);
        let rng = crate::test_util::drbg(b"s12-dgrd", b"nonce");
        let mut s = ServerConnection12::new(cfg, rng);
        s.read_tls(&build_ch());
        s.process_new_packets().unwrap();
        let out = s.write_tls();
        let parsed = read_record(&out).unwrap().unwrap();
        assert_eq!(parsed.fragment[0], hs_type::SERVER_HELLO);
        ServerHello::decode(&parsed.fragment[4..]).unwrap().random
    };

    // 1.3-capable deployment (version-spanning server downgraded to 1.2):
    // the sentinel IS present.
    assert_eq!(&server_random(true)[24..], &DOWNGRD_13);
    // Pinned 1.2-only server: the sentinel is NOT present.
    assert_ne!(&server_random(false)[24..], &DOWNGRD_13);
}

/// A normal CH yields a complete server flight: SH || Certificate ||
/// ServerKeyExchange || ServerHelloDone.
#[test]
fn server12_emits_full_server_flight() {
    let cfg = test_rsa_server_config();
    let rng = crate::test_util::drbg(b"s12-flight", b"nonce");
    let mut s = ServerConnection12::new(cfg, rng);

    let mut crng = crate::test_util::drbg(b"s12-flight-c", b"nonce");
    let mut random = [0u8; 32];
    crng.try_fill_bytes(&mut random).unwrap();
    let ch = ClientHello {
        legacy_version: 0x0303,
        random,
        session_id: Vec::new(),
        cipher_suites: alloc::vec![CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
        extensions: alloc::vec![
            ext::signature_algorithms(),
            ext::supported_groups_list(&[NamedGroup::X25519]),
            ext::ec_point_formats(),
            ext::extended_master_secret_empty(),
            ext::renegotiation_info_empty(),
        ],
    }
    .encode();
    let mut rec = Vec::new();
    write_record(
        &mut rec,
        ContentType::Handshake,
        ProtocolVersion::TLSv1_2,
        &ch,
    )
    .unwrap();
    s.read_tls(&rec);
    s.process_new_packets().unwrap();
    assert_eq!(
        s.negotiated_cipher_suite(),
        Some(SupportedCipherSuite::EcdheRsaAes128GcmSha256)
    );

    // Walk the emitted records and confirm we see four handshake messages
    // in the right order.
    let out = s.write_tls();
    let mut consumed = 0;
    let mut types: Vec<u8> = Vec::new();
    while consumed < out.len() {
        let rec = read_record(&out[consumed..]).unwrap().unwrap();
        consumed += rec.len;
        // Each record carries one handshake message in this implementation.
        assert_eq!(rec.content_type, ContentType::Handshake);
        types.push(rec.fragment[0]);
    }
    assert_eq!(
        types,
        alloc::vec![
            hs_type::SERVER_HELLO,
            hs_type::CERTIFICATE,
            hs_type::SERVER_KEY_EXCHANGE,
            hs_type::SERVER_HELLO_DONE,
        ],
    );
}

/// RFC 5246 §6.2.1: a zero-length plaintext Handshake fragment must be
/// rejected rather than absorbed into the reassembly buffer.
#[test]
fn server12_rejects_empty_handshake_fragment() {
    let cfg = test_rsa_server_config();
    let rng = crate::test_util::drbg(b"s12-empty-hs", b"nonce");
    let mut s = ServerConnection12::new(cfg, rng);
    let mut rec = Vec::new();
    write_record(
        &mut rec,
        ContentType::Handshake,
        ProtocolVersion::TLSv1_2,
        &[],
    )
    .unwrap();
    s.read_tls(&rec);
    assert_eq!(
        s.process_new_packets(),
        Err(RecordRule::EmptyHandshake.into())
    );
}

/// Builds a TLS 1.2 `Certificate` handshake message (header + body) and
/// returns `(body, raw)` from a single-cert chain.
fn encode_client_certificate_12(cert_der: &[u8]) -> (Vec<u8>, Vec<u8>) {
    // CertificateList: u24 outer length wrapping u24-prefixed entries.
    let mut entries = Vec::new();
    let len = cert_der.len();
    entries.extend_from_slice(&[
        len.to_le_bytes()[2],
        len.to_le_bytes()[1],
        len.to_le_bytes()[0],
    ]);
    entries.extend_from_slice(cert_der);
    let mut body = Vec::new();
    let outer = entries.len();
    body.extend_from_slice(&[
        outer.to_le_bytes()[2],
        outer.to_le_bytes()[1],
        outer.to_le_bytes()[0],
    ]);
    body.extend_from_slice(&entries);
    let mut raw = Vec::with_capacity(4 + body.len());
    raw.push(hs_type::CERTIFICATE);
    let bl = body.len();
    raw.extend_from_slice(&[
        bl.to_le_bytes()[2],
        bl.to_le_bytes()[1],
        bl.to_le_bytes()[0],
    ]);
    raw.extend_from_slice(&body);
    (body, raw)
}

/// A TLS 1.2 mTLS server enforces the client certificate's
/// `notBefore`/`notAfter` validity period. With a pinned verification time,
/// an expired client cert is rejected and an in-window one is accepted.
/// (The leaf is self-signed, so it is also its own trust anchor.)
#[test]
fn tls12_mtls_rejects_expired_client_cert() {
    use crate::tls::pki::RootCertStore;
    use crate::x509::{CertSigner, Certificate, DistinguishedName, Time, Validity};

    // A client cert valid only during 2020 - long expired relative to the
    // 2026 verification time we pin below.
    let key = crate::test_util::p384_key(b"f1-expired-client");
    let name = DistinguishedName::common_name("expired-client");
    let validity = Validity::new(
        Time::utc(2020, 1, 1, 0, 0, 0),
        Time::utc(2020, 12, 31, 23, 59, 59),
    );
    let cert = Certificate::self_signed_general(
        &CertSigner::Ecdsa(&key),
        &name,
        &validity,
        1,
        false,
        &["expired-client"],
    )
    .unwrap();
    let cert_der = cert.to_der().to_vec();

    let mut roots = RootCertStore::new();
    roots.add_der(cert_der.clone()).unwrap();

    // Pin the verification clock to 2026, well after the cert expired.
    let server_cfg = test_rsa_server_config()
        .configure(|opts| {
            opts.client_auth = Some(crate::tls::ClientAuth::new(roots, true).unwrap());
        })
        .configure(|opts| opts.verification_time = Some(Time::utc(2026, 1, 1, 0, 0, 0)));
    let rng = crate::test_util::drbg(b"f1-s12", b"nonce");
    let mut s = ServerConnection12::new(server_cfg, rng);
    s.state = State::WaitClientCertificate;

    let (body, raw) = encode_client_certificate_12(&cert_der);
    // Expired cert must be rejected now that `now` is enforced (F1).
    assert_eq!(
        why(s.on_client_certificate(hs_type::CERTIFICATE, &body, &raw)),
        Fault::at(Reason::Expired, 0)
    );
}

/// An in-window client cert is still accepted under the same
/// enforced verification time, confirming the time check did not break the
/// happy path.
#[test]
fn tls12_mtls_accepts_valid_client_cert() {
    use crate::tls::pki::RootCertStore;
    use crate::x509::{CertSigner, Certificate, DistinguishedName, Time, Validity};

    let key = crate::test_util::p384_key(b"f1-valid-client");
    let name = DistinguishedName::common_name("valid-client");
    let validity = Validity::new(
        Time::utc(2024, 1, 1, 0, 0, 0),
        Time::utc(2034, 1, 1, 0, 0, 0),
    );
    let cert = Certificate::self_signed_general(
        &CertSigner::Ecdsa(&key),
        &name,
        &validity,
        1,
        false,
        &["valid-client"],
    )
    .unwrap();
    let cert_der = cert.to_der().to_vec();

    let mut roots = RootCertStore::new();
    roots.add_der(cert_der.clone()).unwrap();

    let server_cfg = test_rsa_server_config()
        .configure(|opts| {
            opts.client_auth = Some(crate::tls::ClientAuth::new(roots, true).unwrap());
        })
        .configure(|opts| opts.verification_time = Some(Time::utc(2026, 1, 1, 0, 0, 0)));
    let rng = crate::test_util::drbg(b"f1-s12-ok", b"nonce");
    let mut s = ServerConnection12::new(server_cfg, rng);
    s.state = State::WaitClientCertificate;

    let (body, raw) = encode_client_certificate_12(&cert_der);
    s.on_client_certificate(hs_type::CERTIFICATE, &body, &raw)
        .expect("in-window client cert should be accepted");
    assert_eq!(s.client_cert_chain.as_ref().unwrap().as_slice().len(), 1);
    assert!(s.client_leaf_key.is_some());
    assert_eq!(s.state, State::WaitClientKeyExchange);
}

/// RFC 5246 §7.4.1.2: `SessionID<0..32>`. A longer one is `decode_error`.
#[test]
fn server12_rejects_oversized_session_id() {
    let cfg = test_rsa_server_config();
    let rng = crate::test_util::drbg(b"s12-sid", b"nonce");
    let mut s = ServerConnection12::new(cfg, rng);

    let mut crng = crate::test_util::drbg(b"s12-sid-c", b"nonce");
    let mut random = [0u8; 32];
    crng.try_fill_bytes(&mut random).unwrap();
    let ch = ClientHello {
        legacy_version: 0x0303,
        random,
        session_id: alloc::vec![0x5a; 33],
        cipher_suites: alloc::vec![CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
        extensions: alloc::vec![
            ext::signature_algorithms(),
            ext::supported_groups_list(&[NamedGroup::X25519]),
            ext::ec_point_formats(),
            ext::extended_master_secret_empty(),
        ],
    }
    .encode();
    let mut rec = Vec::new();
    write_record(
        &mut rec,
        ContentType::Handshake,
        ProtocolVersion::TLSv1_2,
        &ch,
    )
    .unwrap();
    s.read_tls(&rec);
    let id = Message::ClientHello.field(Field::SessionId);
    assert_eq!(s.process_new_packets(), Err(id.breaks(FormRule::TooLong)));
}

/// RFC 8449 §4: "A server MUST NOT enforce this restriction" - a client
/// advertising a `record_size_limit` above the protocol maximum is
/// clamped, not refused, while a value below 64 stays `illegal_parameter`.
#[test]
fn server12_clamps_record_size_limit_above_protocol_max() {
    fn hello_with_limit(limit: u16) -> Vec<u8> {
        let mut crng = crate::test_util::drbg(b"s12-rsl-c", b"nonce");
        let mut random = [0u8; 32];
        crng.try_fill_bytes(&mut random).unwrap();
        let ch = ClientHello {
            legacy_version: 0x0303,
            random,
            session_id: Vec::new(),
            cipher_suites: alloc::vec![CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
            extensions: alloc::vec![
                ext::signature_algorithms(),
                ext::supported_groups_list(&[NamedGroup::X25519]),
                ext::ec_point_formats(),
                ext::extended_master_secret_empty(),
                ext::record_size_limit(limit),
            ],
        }
        .encode();
        let mut rec = Vec::new();
        write_record(
            &mut rec,
            ContentType::Handshake,
            ProtocolVersion::TLSv1_2,
            &ch,
        )
        .unwrap();
        rec
    }

    let cfg = test_rsa_server_config();
    let rng = crate::test_util::drbg(b"s12-rsl", b"nonce");
    let mut s = ServerConnection12::new(cfg, rng);
    s.read_tls(&hello_with_limit(65535));
    assert!(s.process_new_packets().is_ok());
    assert!(s.peer_offered_record_size_limit);

    let cfg = test_rsa_server_config();
    let rng = crate::test_util::drbg(b"s12-rsl", b"nonce");
    let mut s = ServerConnection12::new(cfg, rng);
    s.read_tls(&hello_with_limit(63));
    assert_eq!(
        s.process_new_packets(),
        Err(ProtocolFault::RecordSizeLimit(Message::ClientHello).into())
    );
}
