mod support;
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    process::{Child, Stdio},
    time::{Duration, Instant},
};
use straumr_tls::{
    TlsStream,
    tls::{Config, Connection, ProtocolVersion::*},
};

struct Peer(Child);
impl Drop for Peer {
    fn drop(&mut self) {
        drop(self.0.kill());
        drop(self.0.wait());
    }
}
/// Reads the address a `s_server -accept 127.0.0.1:0` bound from its
/// `ACCEPT` line, then keeps draining its output so it never blocks on it.
/// The peer owns its port from the start, so nothing can take it in between,
/// and a peer that fails to start is reported here at once.
fn accept_addr(peer: &mut Peer) -> std::net::SocketAddr {
    let mut out = BufReader::new(peer.0.stdout.take().unwrap());
    let mut line = String::new();
    loop {
        line.clear();
        if out.read_line(&mut line).unwrap() == 0 {
            panic!(
                "openssl s_server exited before listening: {:?}",
                peer.0.wait()
            );
        }
        if let Some(addr) = line.trim_end().strip_prefix("ACCEPT ") {
            let addr = addr.parse().unwrap();
            std::thread::spawn(move || std::io::copy(&mut out, &mut std::io::sink()));
            return addr;
        }
    }
}
fn bound(s: TcpStream) -> TcpStream {
    // A socket accepted from the non-blocking listener is non-blocking too
    // on Windows (Unix does not pass the mode on).
    s.set_nonblocking(false).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(4))).unwrap();
    s
}

fn exchange(code: u16, suite: &str, group: &str, kind: &str, scheme: &str) {
    scenario(code, suite, group, kind, scheme, Case::Normal);
}

#[derive(Copy, Clone, PartialEq, Debug)]
enum Case {
    Normal,
    Legacy,
    Strict,
    /// Strict by default alone, with TLS 1.3 offered as well.
    StrictHybrid,
    Mutual,
    Retry,
    Resume,
    Hybrid,
}

fn scenario(code: u16, suite: &str, group: &str, kind: &str, scheme: &str, case: Case) {
    use straumr_tls::tls::{ClientAuth, Error, NamedGroup};
    eprintln!("{suite} {group} {scheme} {case:?}");
    let (key, cert, pem, roots) = support::identity(kind);
    let scratch = straumr_test_support::Scratch::new("peer");
    let dir = scratch.path();
    fs::write(dir.join("cert.pem"), cert.to_pem()).unwrap();
    fs::write(dir.join("key.pem"), pem).unwrap();
    let v13 = code >> 8 == 0x13;
    let v = if v13 { TLSv1_3 } else { TLSv1_2 };
    let target = NamedGroup::from_name(group).unwrap();
    let mut groups = vec![target];
    let mut openssl_groups = group.to_owned();
    // In TLS 1.2 the offer also constrains the certificate's curve.
    if !v13
        && let Some(curve) = match kind {
            "p256" => Some(NamedGroup::Secp256r1),
            "p384" => Some(NamedGroup::Secp384r1),
            _ => None,
        }
        && curve != target
    {
        groups.push(curve);
        openssl_groups.push(':');
        openssl_groups.push_str(curve.name());
    }
    let cfg = |server: bool| {
        let hybrid = !server
            && (matches!(case, Case::Hybrid | Case::StrictHybrid)
                || (!v13 && case == Case::Mutual && !scheme.is_empty()));
        let suites = [code, 0x1301]
            .map(|id| straumr_tls::tls::SupportedCipherSuite::from_codepoint(id).unwrap());
        let builder = Config::builder()
            .os_rng()
            .versions(v, if hybrid { TLSv1_3 } else { v })
            .cipher_suites(if hybrid { &suites } else { &suites[..1] })
            .alpn(vec![b"http/1.1".to_vec()]);
        if case == Case::StrictHybrid {
            builder
        } else {
            builder.require_extended_master_secret(case != Case::Legacy)
        }
    };
    for server in [false, true] {
        // Against s_client we listen; s_server binds a port of its own.
        let listen = server.then(|| {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            listener
        });
        let mut peer_addr = None;
        let mut stored = None;
        let mut persistent = None;
        for second in [false, true] {
            if second && case != Case::Resume {
                break;
            }
            let mut cmd = straumr_test_support::require_peer("openssl");
            cmd.current_dir(dir)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped());
            if server {
                cmd.args([
                    "s_client",
                    "-connect",
                    &listen.as_ref().unwrap().local_addr().unwrap().to_string(),
                    "-servername",
                    "localhost",
                    "-CAfile",
                    "cert.pem",
                    "-verify_return_error",
                    "-verify_hostname",
                    "localhost",
                    "-quiet",
                ]);
            } else {
                cmd.args([
                    "s_server",
                    "-accept",
                    "127.0.0.1:0",
                    "-cert",
                    "cert.pem",
                    "-key",
                    "key.pem",
                    "-rev",
                ]);
            }
            cmd.args(if v13 {
                ["-tls1_3", "-ciphersuites"]
            } else {
                ["-tls1_2", "-cipher"]
            })
            .arg(suite)
            .args([
                "-groups",
                if server && case == Case::Retry {
                    "X25519:secp384r1"
                } else {
                    &openssl_groups
                },
                "-alpn",
                "http/1.1",
            ]);
            if !scheme.is_empty() {
                cmd.args(["-sigalgs", scheme]);
            }
            match case {
                Case::Legacy | Case::Strict | Case::StrictHybrid => {
                    cmd.arg("-no_ems");
                }
                Case::Mutual if server => {
                    cmd.args(["-cert", "cert.pem", "-key", "key.pem"]);
                }
                Case::Mutual => {
                    cmd.args([
                        "-Verify",
                        "1",
                        "-verify_return_error",
                        "-CAfile",
                        "cert.pem",
                    ]);
                }
                Case::Resume if server => {
                    cmd.args([if second { "-sess_in" } else { "-sess_out" }, "session.pem"]);
                }
                _ => (),
            }
            let mut peer = persistent
                .take()
                .unwrap_or_else(|| Peer(cmd.spawn().unwrap()));
            if !server && peer_addr.is_none() {
                peer_addr = Some(accept_addr(&mut peer));
            }
            let start = Instant::now();
            let socket = loop {
                if let Ok(s) = match &listen {
                    Some(l) => l.accept().map(|x| x.0),
                    None => TcpStream::connect(peer_addr.unwrap()),
                } {
                    break bound(s);
                }
                assert!(
                    peer.0.try_wait().unwrap().is_none()
                        && start.elapsed() < Duration::from_secs(4)
                );
                std::thread::sleep(Duration::from_millis(10));
            };
            let mut builder = cfg(server);
            if !matches!(case, Case::Retry | Case::Hybrid | Case::StrictHybrid) {
                builder = builder.key_exchange_groups(&groups);
                if v13 && !server {
                    builder = builder.key_shares(&[target]);
                }
            }
            if server || case == Case::Mutual {
                builder = builder.identity(vec![cert.to_der().to_vec()], key.clone());
            }
            if case == Case::Retry {
                builder = if server {
                    builder.key_exchange_groups(&[NamedGroup::Secp384r1])
                } else {
                    builder
                        .key_exchange_groups(&[NamedGroup::X25519, NamedGroup::Secp384r1])
                        .key_shares(&[NamedGroup::X25519])
                };
            }
            let conn = if server {
                if case == Case::Mutual {
                    builder = builder.client_auth(ClientAuth::new(roots.clone(), true));
                }
                if case == Case::Resume || case == Case::Legacy {
                    builder = builder.ticket_key([42; 32]);
                }
                Connection::server(&builder.build().unwrap())
            } else {
                if second {
                    builder = builder.resumption_session(stored.take().unwrap());
                }
                Connection::client(
                    &builder
                        .roots(roots.clone())
                        .server_name("localhost")
                        .build()
                        .unwrap(),
                )
            }
            .unwrap();
            assert_eq!(conn.extended_master_secret(), None);
            let handshake = TlsStream::new(socket, conn);
            // Modern verification policy excludes PKCS#1 SHA-512. A server
            // restricted to it must fail to find a shared signature scheme.
            // The reverse direction tests signing for a peer requesting it.
            if !server && scheme == "rsa_pkcs1_sha512" {
                use straumr_tls::tls::{AlertDescription, Error};
                let err = handshake.expect_err("client offered a prohibited scheme");
                assert!(matches!(
                    err.get_ref().and_then(|e| e.downcast_ref::<Error>()),
                    Some(Error::AlertReceived(AlertDescription::HandshakeFailure))
                ));
                continue;
            }
            if matches!(case, Case::Strict | Case::StrictHybrid) {
                let e = handshake.expect_err("missing EMS");
                let cause = e.get_ref().and_then(|e| e.downcast_ref::<Error>());
                assert!(
                    matches!(cause, Some(Error::ExtendedMasterSecretRequired)),
                    "{e:?}"
                );
                break;
            }
            let mut tls = handshake.unwrap();
            assert_eq!(tls.connection().resumed(), second);
            assert_eq!(
                tls.connection().extended_master_secret(),
                (!v13).then_some(case != Case::Legacy)
            );
            if case == Case::Legacy {
                assert!(
                    tls.connection()
                        .tls_exporter(b"test", &[], &mut [0; 16])
                        .is_err()
                );
                assert!(tls.take_session().is_none());
            }
            if case == Case::Mutual || (!server && second) {
                assert_eq!(
                    tls.connection().peer_certificates().unwrap().leaf(),
                    cert.to_der()
                );
            }
            if case == Case::Retry {
                assert!(tls.connection().hello_retry_request_used());
            }
            assert_eq!(tls.connection().negotiated_version(), Some(v));
            assert_eq!(
                tls.connection()
                    .negotiated_cipher_suite()
                    .map(straumr_tls::tls::SupportedCipherSuite::codepoint),
                Some(code)
            );
            assert_eq!(tls.connection().alpn_selected(), Some(&b"http/1.1"[..]));
            if !second || v13 {
                assert!(
                    tls.connection()
                        .negotiated_group()
                        .unwrap()
                        .name()
                        .eq_ignore_ascii_case(group)
                );
            }
            if server {
                peer.0.stdin.as_mut().unwrap().write_all(b"gnip\n").unwrap();
            }
            tls.write_all(b"ping\n").unwrap();
            let mut buf = [0; 5];
            tls.read_exact(&mut buf).unwrap();
            assert_eq!(&buf, b"gnip\n");
            if !server && case == Case::Resume && !second {
                stored = Some(tls.take_session().expect("ticket"));
            }
            tls.close().unwrap();
            if server {
                let mut line = String::new();
                BufReader::new(peer.0.stdout.take().unwrap())
                    .read_line(&mut line)
                    .unwrap();
                assert_eq!(line, "ping\n");
            } else if !second && case == Case::Resume {
                persistent = Some(peer);
            }
        }
    }
}

const RSA: &[(&str, &str)] = &[
    ("rsa", "rsa_pss_rsae_sha256"),
    ("rsa", "rsa_pss_rsae_sha384"),
    ("rsa", "rsa_pss_rsae_sha512"),
    ("pss256", "rsa_pss_pss_sha256"),
    ("pss384", "rsa_pss_pss_sha384"),
    ("pss512", "rsa_pss_pss_sha512"),
];
const EC: &[(&str, &str)] = &[("p256", ""), ("p384", ""), ("ed", "")];

macro_rules! suite {
    ($test:ident, $id:expr, $name:expr, $keys:expr) => {
        #[test]
        fn $test() {
            let v13 = $id >> 8 == 0x13;
            for (kind, scheme) in $keys {
                for group in ["X25519", "secp256r1", "secp384r1"] {
                    exchange($id, $name, group, kind, scheme);
                }
                if v13 {
                    exchange($id, $name, "X25519MLKEM768", kind, scheme);
                }
            }
            let kind = if $name.contains("ECDHE-RSA") {
                "rsa"
            } else {
                "p256"
            };
            for case in [Case::Mutual, Case::Resume] {
                scenario($id, $name, "secp256r1", kind, "", case);
            }
            if v13 {
                scenario($id, $name, "secp384r1", kind, "", Case::Retry);
            }
        }
    };
}

fn rsa12() -> impl Iterator<Item = (&'static str, &'static str)> {
    RSA.iter().copied().chain([
        ("rsa", "rsa_pkcs1_sha256"),
        ("rsa", "rsa_pkcs1_sha384"),
        ("rsa", "rsa_pkcs1_sha512"),
    ])
}

fn keys13() -> impl Iterator<Item = (&'static str, &'static str)> {
    RSA.iter()
        .chain(EC)
        .copied()
        .chain([("p521", ""), ("rsa", "")])
}

suite!(
    openssl_rsa_aes128,
    0xc02f,
    "ECDHE-RSA-AES128-GCM-SHA256",
    rsa12()
);
suite!(
    openssl_rsa_aes256,
    0xc030,
    "ECDHE-RSA-AES256-GCM-SHA384",
    rsa12()
);
suite!(
    openssl_rsa_chacha,
    0xcca8,
    "ECDHE-RSA-CHACHA20-POLY1305",
    rsa12()
);
suite!(
    openssl_ec_aes128,
    0xc02b,
    "ECDHE-ECDSA-AES128-GCM-SHA256",
    EC
);
suite!(
    openssl_ec_aes256,
    0xc02c,
    "ECDHE-ECDSA-AES256-GCM-SHA384",
    EC
);
suite!(
    openssl_ec_chacha,
    0xcca9,
    "ECDHE-ECDSA-CHACHA20-POLY1305",
    EC
);
suite!(
    openssl_tls13_aes128,
    0x1301,
    "TLS_AES_128_GCM_SHA256",
    keys13()
);
suite!(
    openssl_tls13_aes256,
    0x1302,
    "TLS_AES_256_GCM_SHA384",
    keys13()
);
suite!(
    openssl_tls13_chacha,
    0x1303,
    "TLS_CHACHA20_POLY1305_SHA256",
    keys13()
);

#[test]
fn openssl_extended() {
    for scheme in ["rsa_pkcs1_sha256", "rsa_pss_rsae_sha256"] {
        scenario(
            0xc02f,
            "ECDHE-RSA-AES128-GCM-SHA256",
            "X25519",
            "rsa",
            scheme,
            Case::Mutual,
        );
    }
    for case in [Case::Legacy, Case::Strict, Case::StrictHybrid, Case::Hybrid] {
        scenario(
            0xc02f,
            "ECDHE-RSA-AES128-GCM-SHA256",
            "X25519",
            "rsa",
            "rsa_pkcs1_sha256",
            case,
        );
    }
}

/// An OpenSSL server staples a response for the leaf and one for the
/// intermediate, and each is judged against its own certificate.
#[test]
fn openssl_staples_for_the_whole_chain() {
    use straumr_tls::ec::{BoxedEcdsaPrivateKey, CurveId};
    use straumr_tls::rng::OsRng;
    use straumr_tls::tls::{Error, RootCertStore};
    use straumr_tls::x509::{
        AnyPublicKey, CertSigner, Certificate, DistinguishedName, Extension, GeneralName,
        OcspResponseBuilder, Time, Validity, extension,
    };
    let key = || BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut OsRng).unwrap();
    let (root_key, middle_key, leaf_key) = (key(), key(), key());
    let [root_signer, middle_signer, leaf_signer] =
        [&root_key, &middle_key, &leaf_key].map(CertSigner::Ecdsa);
    let root_name = DistinguishedName::common_name("stapling root");
    let middle_name = DistinguishedName::common_name("stapling middle");
    let leaf_name = DistinguishedName::common_name("localhost");
    let until = Time::utc(2045, 1, 1, 0, 0, 0);
    let validity = Validity::new(Time::utc(2024, 1, 1, 0, 0, 0), until.clone());
    let root = Certificate::self_signed_general(&root_signer, &root_name, &validity, 1, true, &[])
        .unwrap();
    let issue = |signer: &CertSigner<'_>,
                 issuer: &DistinguishedName,
                 name: &DistinguishedName,
                 public: &AnyPublicKey,
                 serial,
                 extensions: &[Extension]| {
        Certificate::issue_with_extensions(
            signer, issuer, name, public, &validity, serial, extensions,
        )
        .unwrap()
    };
    let middle = issue(
        &root_signer,
        &root_name,
        &middle_name,
        &middle_signer.public_key(),
        2,
        &[extension::basic_constraints(true, None)],
    );
    let leaf = issue(
        &middle_signer,
        &middle_name,
        &leaf_name,
        &leaf_signer.public_key(),
        3,
        &[
            extension::basic_constraints(false, None),
            extension::subject_alt_name(&[GeneralName::Dns("localhost".into())]),
        ],
    );
    let response = |cert: &Certificate, issuer: &Certificate, signer: &CertSigner<'_>, revoked| {
        let from = Time::utc(2025, 1, 1, 0, 0, 0);
        let until = Some(until.clone());
        let builder = if revoked {
            OcspResponseBuilder::revoked(cert, issuer, from.clone(), until, from, None)
        } else {
            OcspResponseBuilder::good(cert, issuer, from, until)
        };
        let signed = builder.unwrap().sign(signer).unwrap();
        signed.to_der().to_vec()
    };
    let scratch = straumr_test_support::Scratch::new("stapling-peer");
    let dir = scratch.path();
    fs::write(dir.join("cert.pem"), leaf.to_pem()).unwrap();
    fs::write(dir.join("chain.pem"), middle.to_pem()).unwrap();
    fs::write(dir.join("key.pem"), leaf_key.to_pkcs8_pem()).unwrap();
    let mut roots = RootCertStore::new();
    roots.add_der(root.to_der().to_vec()).unwrap();

    for (leaf_revoked, middle_revoked) in [(false, false), (false, true), (true, false)] {
        let staples = [
            response(&leaf, &middle, &middle_signer, leaf_revoked),
            response(&middle, &root, &root_signer, middle_revoked),
        ];
        for (name, staple) in ["leaf.ocsp", "middle.ocsp"].iter().zip(&staples) {
            fs::write(dir.join(name), staple).unwrap();
        }
        let mut cmd = straumr_test_support::require_peer("openssl");
        cmd.current_dir(dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .args(["s_server", "-accept", "127.0.0.1:0", "-rev", "-tls1_3"])
            .args(["-cert", "cert.pem", "-key", "key.pem"])
            .args(["-cert_chain", "chain.pem", "-status_all"])
            .args(["-status_file", "leaf.ocsp", "-status_file", "middle.ocsp"]);
        let mut peer = Peer(cmd.spawn().unwrap());
        let socket = bound(TcpStream::connect(accept_addr(&mut peer)).unwrap());
        let config = Config::builder()
            .os_rng()
            .versions(TLSv1_3, TLSv1_3)
            .roots(roots.clone())
            .server_name("localhost")
            .build()
            .unwrap();
        let handshake = TlsStream::new(socket, Connection::client(&config).unwrap());
        if leaf_revoked || middle_revoked {
            let error = handshake.expect_err("a revoked certificate");
            let cause = error.get_ref().and_then(|e| e.downcast_ref::<Error>());
            let refusal = cause.and_then(Error::certificate);
            let refusal = refusal.unwrap_or_else(|| panic!("{error:?}"));
            assert_eq!(
                refusal.reason(),
                &straumr_tls::tls::CertificateReason::Revoked
            );
            let at = Some(usize::from(middle_revoked));
            assert_eq!((refusal.position(), refusal.ocsp_position()), (at, at));
        } else {
            let tls = handshake.unwrap();
            for (index, staple) in staples.iter().enumerate() {
                assert_eq!(
                    tls.connection().peer_ocsp_response(index),
                    Some(&staple[..])
                );
            }
        }
    }
}
