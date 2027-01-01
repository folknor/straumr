use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    process::Stdio,
};
use straumr_crypto::{ec::CurveId as Curve, hash::HashId, mldsa::ParameterSet};
use straumr_test_host::Peer as Socket;
use straumr_test_support::{child::Running, eventually, patience};
use straumr_test_tls::KeyKind;
use straumr_tls::{
    TlsStream,
    tls::{
        ClientConfig, ClientPolicy, Connection, Identity, PrivateAuthentication, PrivateExchange,
        ProtocolVersion::*, ServerConfig, ServerPolicy, Trust,
    },
};

/// Wait for one line of interest, then drain the rest so the peer can keep
/// writing. Only the reader owns the pipe. The test can still reap the peer
/// if the line never arrives or a descendant keeps stdout open.
fn peer_line(peer: &mut Running, prefix: &'static str) -> String {
    let mut out = BufReader::new(peer.stdout.take().unwrap());
    let (send, receive) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut line = String::new();
        loop {
            line.clear();
            match out.read_line(&mut line) {
                Ok(0) => return,
                Ok(_) => {}
                Err(error) => {
                    let _sent = send.send(Err(error));
                    return;
                }
            }
            if let Some(value) = line.strip_prefix(prefix) {
                if send.send(Ok(value.to_owned())).is_ok() {
                    let _drained = std::io::copy(&mut out, &mut std::io::sink());
                }
                return;
            }
        }
    });
    receive
        .recv_timeout(patience())
        .unwrap_or_else(|error| {
            panic!(
                "waiting for OpenSSL output {prefix:?}: {error}, status {:?}",
                peer.try_wait()
            )
        })
        .unwrap()
}

/// s_server owns its ephemeral port from the start.
fn accept_addr(peer: &mut Running) -> std::net::SocketAddr {
    peer_line(peer, "ACCEPT ").trim_end().parse().unwrap()
}

fn bound(s: TcpStream) -> Socket {
    Socket::new(s, patience())
}

fn exchange(code: u16, suite: &str, group: &str, kind: KeyKind, scheme: &str) {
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
    MutualRetry,
    Hybrid,
    BadShare(Damage),
}

#[derive(Copy, Clone, PartialEq, Debug)]
enum Damage {
    Short,
    Long,
    CompressedTag,
    OutOfRange,
    OffCurve,
    InvalidEncapsulationKey,
    ChangedCiphertext,
}

/// OpenSSL supplies a real hello. Change just its key_exchange and keep
/// every enclosing TLS vector well framed, so rejection tests the group.
fn damaged_hello(socket: &mut Socket, client_hello: bool, damage: Damage) -> Vec<u8> {
    fn length(bytes: &[u8], at: usize) -> usize {
        usize::from(u16::from_be_bytes([bytes[at], bytes[at + 1]]))
    }
    let mut hello = Vec::new();
    loop {
        let mut header = [0; 5];
        socket.read_exact(&mut header).unwrap();
        assert_eq!(header[0], 22);
        let start = hello.len();
        hello.resize(start + length(&header, 3), 0);
        socket.read_exact(&mut hello[start..]).unwrap();
        if hello.len() >= 4 && hello.len() >= 4 + length(&hello, 2) {
            break;
        }
    }
    assert_eq!(hello[0], if client_hello { 1 } else { 2 });
    assert_eq!(hello[1], 0);
    assert_eq!(hello.len(), 4 + length(&hello, 2));
    // Header, version, random, session ID, suites, compression.
    let mut at = 4 + 2 + 32;
    at += 1 + usize::from(hello[at]);
    if client_hello {
        at += 2 + length(&hello, at);
        at += 1 + usize::from(hello[at]);
    } else {
        at += 2 + 1;
    }
    let mut lengths = vec![2, at];
    at += 2;
    while length(&hello, at) != 51 {
        at += 4 + length(&hello, at + 2);
    }
    lengths.push(at + 2);
    let end = at + 4 + length(&hello, at + 2);
    at += 4;
    if client_hello {
        lengths.push(at);
        at += 2;
    }
    assert_eq!(length(&hello, at), 0x11ed);
    assert_eq!(length(&hello, at + 2), 1665);
    lengths.push(at + 2);
    at += 4;
    assert_eq!(end, at + 1665);
    assert_eq!(hello[at], 4);
    match damage {
        Damage::Short | Damage::Long => {
            let delta = if damage == Damage::Short {
                hello.remove(end - 1);
                -1
            } else {
                hello.insert(end, 0);
                1
            };
            for offset in lengths {
                let len = length(&hello, offset).checked_add_signed(delta).unwrap();
                hello[offset..offset + 2]
                    .copy_from_slice(&u16::try_from(len).unwrap().to_be_bytes());
            }
        }
        Damage::CompressedTag => hello[at] = 2,
        Damage::OutOfRange => hello[at + 1..at + 49].fill(0xff),
        Damage::OffCurve => hello[at + 1..at + 97].fill(0),
        Damage::InvalidEncapsulationKey => hello[at + 97..at + 100].fill(0xff),
        Damage::ChangedCiphertext => hello[at + 97] ^= 1,
    }
    let mut record = vec![22, 3, 3];
    record.extend_from_slice(&u16::try_from(hello.len()).unwrap().to_be_bytes());
    record.extend_from_slice(&hello);
    record
}

#[test]
fn openssl_secp384r1_mlkem1024() {
    for case in [Case::Normal, Case::Retry, Case::Mutual] {
        scenario(
            0x1302,
            "TLS_AES_256_GCM_SHA384",
            "SecP384r1MLKEM1024",
            KeyKind::Ec(Curve::P384),
            "",
            case,
        );
    }
}

/// OpenSSL clients with the groups that such programs have, and a server of ours that has only
/// the defaults: the hybrids first, whatever there is a share for, and no curve of 256 bits
/// by itself.
#[test]
fn openssl_clients_meet_the_groups_of_a_public_server() {
    use straumr_tls::tls::NamedGroup::{Secp384r1, Secp384r1MlKem1024, X25519MlKem768};
    use straumr_tls::tls::{Error, Mismatch};
    let Some(openssl) = straumr_test_support::test_peer(straumr_test_support::HostTool::OpenSsl)
    else {
        return;
    };
    let (key, cert, _, _) = straumr_test_tls::identity(KeyKind::Rsa);
    let scratch = straumr_test_support::Scratch::new("public-server");
    let dir = scratch.path();
    fs::write(dir.join("cert.pem"), cert.to_pem()).unwrap();
    let identity = Identity::new(vec![cert.to_der().to_vec()], key).unwrap();
    let ours = ServerConfig::builder(ServerPolicy::public(), identity)
        .build()
        .unwrap();
    // It has a key for each group with an asterisk.
    for (flag, groups, expected) in [
        (
            "-tls1_3",
            "*X25519MLKEM768:*X25519:secp256r1",
            Some((X25519MlKem768, false)),
        ),
        (
            "-tls1_3",
            "*X25519:*secp384r1:SecP384r1MLKEM1024",
            Some((Secp384r1MlKem1024, true)),
        ),
        (
            "-tls1_3",
            "*X25519:secp256r1:secp384r1",
            Some((Secp384r1, true)),
        ),
        ("-tls1_3", "*X25519:*secp256r1", None),
        (
            "-tls1_2",
            "X25519:secp256r1:secp384r1",
            Some((Secp384r1, false)),
        ),
        ("-tls1_2", "X25519:secp256r1", None),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut cmd = openssl.command();
        cmd.current_dir(dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .args(["s_client", "-quiet", flag, "-groups", groups])
            .args(["-connect", &listener.local_addr().unwrap().to_string()])
            .args(["-servername", "localhost", "-verify_hostname", "localhost"])
            .args(["-CAfile", "cert.pem", "-verify_return_error"]);
        let mut peer = Running::spawn(&mut cmd).unwrap();
        peer.stdin.as_mut().unwrap().write_all(b"gnip\n").unwrap();
        let socket = Socket::accept(&listener, patience());
        let handshake = TlsStream::new(socket, Connection::server(&ours));
        let Some(expected) = expected else {
            let error = handshake.expect_err(groups);
            assert_eq!(
                Error::of(&error),
                Some(&Error::NothingInCommon(Mismatch::Group)),
                "{flag} {groups}"
            );
            continue;
        };
        let mut tls = handshake.unwrap();
        let info = tls.connection().handshake_info().unwrap();
        assert_eq!((info.group(), info.retried()), expected, "{flag} {groups}");
        let mut buf = [0; 5];
        tls.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"gnip\n");
        tls.close().unwrap();
    }
}

/// A public client with HTTP/2 and both versions, and OpenSSL servers with one group each. It
/// still reaches those that have only a curve of 256 bits, unless it is told not to, and
/// then P-384 does for HTTP/2 in TLS 1.2.
#[test]
fn openssl_servers_meet_the_groups_of_a_public_client() {
    use straumr_tls::tls::Error;
    use straumr_tls::tls::NamedGroup::{Secp256r1, Secp384r1, Secp384r1MlKem1024, X25519};
    let Some(openssl) = straumr_test_support::test_peer(straumr_test_support::HostTool::OpenSsl)
    else {
        return;
    };
    let (_, cert, pem, roots) = straumr_test_tls::identity(KeyKind::Rsa);
    let scratch = straumr_test_support::Scratch::new("public-client");
    let dir = scratch.path();
    fs::write(dir.join("cert.pem"), cert.to_pem()).unwrap();
    fs::write(dir.join("key.pem"), pem).unwrap();
    for (flag, group, retried, narrow_too) in [
        ("-tls1_3", Secp384r1MlKem1024, true, true),
        ("-tls1_3", Secp384r1, false, true),
        ("-tls1_3", X25519, true, false),
        ("-tls1_3", Secp256r1, true, false),
        ("-tls1_2", Secp384r1, false, true),
        ("-tls1_2", X25519, false, false),
        ("-tls1_2", Secp256r1, false, false),
    ] {
        let mut cmd = openssl.command();
        cmd.current_dir(dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .args(["s_server", "-accept", "127.0.0.1:0", "-rev", flag])
            .args(["-groups", group.name(), "-alpn", "h2"])
            .args(["-cert", "cert.pem", "-key", "key.pem"]);
        let mut peer = Running::spawn(&mut cmd).unwrap();
        let addr = accept_addr(&mut peer);
        for (policy, reaches) in [
            (ClientPolicy::public(), true),
            (ClientPolicy::public().no_256_bit_key_exchange(), narrow_too),
        ] {
            let what = format!("{flag} {group} {policy:?}");
            let config = ClientConfig::builder(policy, Trust::roots(roots.clone()).unwrap())
                .alpn(vec![b"h2".to_vec(), b"http/1.1".to_vec()])
                .server_name("localhost")
                .build()
                .unwrap();
            let socket = bound(TcpStream::connect(addr).unwrap());
            let handshake = TlsStream::new(socket, Connection::client(&config).unwrap());
            if !reaches {
                let error = handshake.expect_err(&what);
                assert!(
                    matches!(Error::of(&error), Some(Error::OfferRefused(_))),
                    "{what}: {error:?}"
                );
                continue;
            }
            let mut tls = handshake.unwrap();
            let info = tls.connection().handshake_info().unwrap();
            assert_eq!((info.group(), info.retried()), (group, retried), "{what}");
            assert_eq!(tls.connection().alpn_selected(), Some(&b"h2"[..]), "{what}");
            tls.write_all(b"ping\n").unwrap();
            let mut buf = [0; 5];
            tls.read_exact(&mut buf).unwrap();
            assert_eq!(&buf, b"gnip\n", "{what}");
            tls.close().unwrap();
        }
    }
}

#[test]
fn openssl_secp384r1_mlkem1024_malformed_shares() {
    for damage in [
        Damage::Short,
        Damage::Long,
        Damage::CompressedTag,
        Damage::OutOfRange,
        Damage::OffCurve,
        Damage::InvalidEncapsulationKey,
        Damage::ChangedCiphertext,
    ] {
        scenario(
            0x1301,
            "TLS_AES_128_GCM_SHA256",
            "SecP384r1MLKEM1024",
            KeyKind::Ec(Curve::P384),
            "",
            Case::BadShare(damage),
        );
    }
}

#[test]
fn openssl_mldsa() {
    for (set, scheme) in [
        (ParameterSet::MlDsa44, "mldsa44"),
        (ParameterSet::MlDsa65, "mldsa65"),
        (ParameterSet::MlDsa87, "mldsa87"),
    ] {
        for case in [Case::Normal, Case::Mutual, Case::Retry, Case::MutualRetry] {
            for (code, suite, group) in [
                (0x1302, "TLS_AES_256_GCM_SHA384", "SecP384r1MLKEM1024"),
                (0x1301, "TLS_AES_128_GCM_SHA256", "X25519MLKEM768"),
            ] {
                scenario(code, suite, group, KeyKind::MlDsa(set), scheme, case);
            }
        }
    }
}

fn scenario(code: u16, suite: &str, group: &str, kind: KeyKind, scheme: &str, case: Case) {
    let openssl = straumr_test_support::test_peer(straumr_test_support::HostTool::OpenSsl);
    use straumr_tls::tls::{AlertDescription, ClientAuth, Error, Mismatch, NamedGroup};
    eprintln!("{suite} {group} {scheme} {case:?}");
    let (key, cert, pem, roots) = straumr_test_tls::identity(kind);
    let scratch = straumr_test_support::Scratch::new("peer");
    let dir = scratch.path();
    fs::write(dir.join("cert.pem"), cert.to_pem()).unwrap();
    fs::write(dir.join("key.pem"), pem).unwrap();
    let v13 = code >> 8 == 0x13;
    let v = if v13 { TLSv1_3 } else { TLSv1_2 };
    let target = NamedGroup::from_name(group).unwrap();
    let retry = matches!(case, Case::Retry | Case::MutualRetry);
    let mutual = matches!(case, Case::Mutual | Case::MutualRetry);
    let pq = match kind {
        KeyKind::MlDsa(ParameterSet::MlDsa44) => Some(0x0904),
        KeyKind::MlDsa(ParameterSet::MlDsa65) => Some(0x0905),
        KeyKind::MlDsa(ParameterSet::MlDsa87) => Some(0x0906),
        _ => None,
    };
    let auth = if pq.is_some() {
        PrivateAuthentication::MlDsa
    } else {
        PrivateAuthentication::P384
    };
    let exchange = match target {
        NamedGroup::Secp384r1MlKem1024 => Some(PrivateExchange::Secp384r1MlKem1024),
        NamedGroup::X25519MlKem768 if pq.is_some() => Some(PrivateExchange::X25519MlKem768),
        _ => None,
    };
    let private = exchange.is_some();
    let mut groups = vec![target];
    let mut openssl_groups = group.to_owned();
    let retry_groups = format!("X25519:{group}");
    // In TLS 1.2 the offer also constrains the certificate's curve.
    if !v13
        && let Some(curve) = match kind {
            KeyKind::Ec(Curve::P256) => Some(NamedGroup::Secp256r1),
            KeyKind::Ec(Curve::P384) => Some(NamedGroup::Secp384r1),
            _ => None,
        }
        && curve != target
    {
        groups.push(curve);
        openssl_groups.push(':');
        openssl_groups.push_str(curve.name());
    }
    let id = |code| straumr_tls::tls::SupportedCipherSuite::from_codepoint(code).unwrap();
    // Our client, with the groups that the OpenSSL server has too.
    let client = || {
        let both = matches!(case, Case::Hybrid | Case::StrictHybrid)
            || (!v13 && mutual && !scheme.is_empty());
        let policy = if let Some(exchange) = exchange {
            ClientPolicy::private_with(exchange, auth).cipher_suites(&[id(code)])
        } else if both {
            ClientPolicy::public().cipher_suites(&[id(code), id(0x1301)])
        } else {
            ClientPolicy::public()
                .versions(&[v])
                .cipher_suites(&[id(code)])
        };
        let policy = match case {
            Case::Hybrid | Case::StrictHybrid => policy,
            Case::Retry | Case::MutualRetry if private => policy.first_shares(&[]),
            Case::Retry => policy
                .key_exchange_groups(&[NamedGroup::X25519, NamedGroup::Secp384r1])
                .first_shares(&[]),
            _ => policy.key_exchange_groups(&groups),
        };
        let mut builder = ClientConfig::builder(policy, Trust::roots(roots.clone()).unwrap())
            .alpn(vec![b"http/1.1".to_vec()])
            .server_name("localhost");
        // Left alone, it is strict by default.
        if case != Case::StrictHybrid {
            builder = builder.require_extended_master_secret(case != Case::Legacy);
        }
        if mutual {
            let identity = Identity::new(vec![cert.to_der().to_vec()], key.clone());
            builder = builder.identity(identity.unwrap());
        }
        builder.build().unwrap()
    };
    // The groups say nothing of the certificate here. P-256 is none that a server has.
    let server_policy = if let Some(exchange) = exchange {
        ServerPolicy::private_with(exchange, auth)
    } else {
        ServerPolicy::public()
    }
    .versions(&[v])
    .cipher_suites(&[id(code)]);
    let no_group = matches!(target, NamedGroup::Secp256r1 | NamedGroup::X25519);
    let server_policy = if no_group {
        server_policy
    } else {
        server_policy.key_exchange_groups(&[target])
    };
    let identity = Identity::new(vec![cert.to_der().to_vec()], key.clone()).unwrap();
    let mut ours = ServerConfig::builder(server_policy, identity)
        .alpn(vec![b"http/1.1".to_vec()])
        .require_extended_master_secret(case != Case::Legacy);
    if mutual {
        ours = ours.client_auth(
            ClientAuth::new(roots.clone(), straumr_tls::tls::ClientAuthMode::Required).unwrap(),
        );
    }
    let ours = ours.build();
    for server in [false, true] {
        if matches!(
            (server, case),
            (true, Case::BadShare(Damage::ChangedCiphertext))
                | (false, Case::BadShare(Damage::InvalidEncapsulationKey))
        ) {
            continue;
        }
        if server && kind == KeyKind::Ec(Curve::P521) {
            assert_eq!(
                ours.as_ref().err(),
                Some(&straumr_tls::tls::ConfigError::IdentityNotPermitted(
                    if v == TLSv1_2 {
                        straumr_tls::tls::IdentityRefusal::Tls12(
                            straumr_tls::tls::IdentityExclusion::NoScheme,
                        )
                    } else {
                        straumr_tls::tls::IdentityRefusal::Tls13(
                            straumr_tls::tls::IdentityExclusion::NoScheme,
                        )
                    }
                ))
            );
            continue;
        }
        // The curve of the certificate is among the client's groups, and then it is used.
        if server && no_group && openssl_groups != group {
            continue;
        }
        let conn = if server {
            Connection::server(ours.as_ref().unwrap())
        } else {
            Connection::client(&client()).unwrap()
        };
        assert_eq!(conn.extended_master_secret(), None);
        // What is above needs no peer.
        let Some(openssl) = &openssl else {
            continue;
        };
        // Against s_client we listen; s_server binds a port of its own.
        let listen = server.then(|| {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            listener
        });
        let mut cmd = openssl.command();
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
            // Its own list as a server says nothing of its certificate, but it does of
            // that of a client.
            match (server, case) {
                (true, _) if retry => &retry_groups,
                (true, _) | (false, Case::Mutual) => &openssl_groups,
                (false, _) => group,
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
            Case::Mutual | Case::MutualRetry if server => {
                cmd.args(["-cert", "cert.pem", "-key", "key.pem"]);
            }
            Case::Mutual | Case::MutualRetry => {
                cmd.args([
                    "-Verify",
                    "1",
                    "-verify_return_error",
                    "-CAfile",
                    "cert.pem",
                ]);
            }
            _ => (),
        }
        let mut peer = Running::spawn(&mut cmd).unwrap();
        let peer_addr = (!server).then(|| accept_addr(&mut peer));
        let mut found = None;
        eventually("a connection", || {
            let socket = match &listen {
                Some(l) => l.accept().map(|x| x.0),
                None => TcpStream::connect(peer_addr.unwrap()),
            };
            found = socket.ok();
            assert!(found.is_some() || peer.try_wait().unwrap().is_none());
            found.is_some()
        });
        let socket = bound(found.unwrap());
        if let Case::BadShare(damage) = case {
            let mut socket = socket;
            let mut conn = conn;
            if !server {
                socket.write_all(&conn.pop()).unwrap();
            }
            let hello = damaged_hello(&mut socket, server, damage);
            if damage == Damage::ChangedCiphertext {
                // A full-length ciphertext passes share parsing. The changed
                // secret and transcript cannot authenticate the next flight.
                assert_eq!(conn.feed(&hello), Ok(hello.len()));
                let mut buf = [0; 4096];
                loop {
                    let n = socket.read(&mut buf).unwrap();
                    assert_ne!(n, 0);
                    if let Err(error) = conn.feed(&buf[..n]) {
                        assert_eq!(error, Error::BadRecordMac);
                        break;
                    }
                }
            } else {
                use straumr_tls::tls::{HandshakeMessage, KeyShareRule, ProtocolFault};
                let from = if server {
                    HandshakeMessage::ClientHello
                } else {
                    HandshakeMessage::ServerHello
                };
                let rule = match damage {
                    Damage::Short | Damage::Long => KeyShareRule::Length,
                    Damage::CompressedTag => KeyShareRule::Form,
                    Damage::OutOfRange | Damage::OffCurve => KeyShareRule::Point,
                    Damage::InvalidEncapsulationKey => KeyShareRule::EncapsulationKey,
                    Damage::ChangedCiphertext => unreachable!(),
                };
                let fault = ProtocolFault::KeyShare(from, rule);
                assert_eq!(conn.feed(&hello), Err(Error::Protocol(fault)));
                assert_eq!(conn.pop(), [21, 3, 3, 0, 2, 2, 47]);
            }
            continue;
        }
        let handshake = TlsStream::new(socket, conn);
        // No handshake is signed with PKCS#1 and SHA-512 or with P-521, whoever is the
        // server, and ours has neither X25519 nor P-256 for the key exchange.
        let no_scheme = scheme == "rsa_pkcs1_sha512" || kind == KeyKind::Ec(Curve::P521);
        if no_scheme || (server && no_group) {
            let error = handshake.expect_err("nothing in common");
            let cause = error.get_ref().and_then(|e| e.downcast_ref::<Error>());
            if server {
                let what = if no_scheme {
                    Mismatch::SignatureScheme
                } else {
                    Mismatch::Group
                };
                assert_eq!(cause, Some(&Error::NothingInCommon(what)));
            } else {
                let Some(Error::OfferRefused(refusal)) = cause else {
                    panic!("{error:?}")
                };
                assert_eq!(refusal.alert(), AlertDescription::HandshakeFailure);
                assert_eq!(refusal.offer().groups(), groups);
                assert_eq!(refusal.after_retry(), None);
            }
            continue;
        }
        if matches!(case, Case::Strict | Case::StrictHybrid) {
            let e = handshake.expect_err("missing EMS");
            let cause = e.get_ref().and_then(|e| e.downcast_ref::<Error>());
            assert!(
                matches!(cause, Some(Error::ExtendedMasterSecretRequired)),
                "{e:?}"
            );
            continue;
        }
        let mut tls = handshake.unwrap();
        assert_eq!(
            tls.connection().extended_master_secret(),
            (!v13).then_some(case != Case::Legacy)
        );
        if case == Case::Legacy {
            assert!(
                tls.connection()
                    .tls_exporter(b"test", None, &mut [0; 16])
                    .is_err()
            );
        }
        if mutual {
            assert_eq!(
                tls.connection().peer_certificates().unwrap().leaf(),
                cert.to_der()
            );
        }
        if let Some(expected) = pq {
            let info = tls.connection().handshake_info().unwrap();
            assert_eq!(
                info.peer_signature_scheme()
                    .map(straumr_tls::signature_registry::SignatureScheme::codepoint),
                (!server || mutual).then_some(expected)
            );
            assert_eq!(
                tls.connection().peer_certificates().is_some(),
                !server || mutual
            );
        }
        if private || retry {
            assert_eq!(tls.connection().hello_retry_request_used(), retry);
        }
        assert_eq!(tls.connection().negotiated_version(), Some(v));
        assert_eq!(
            tls.connection()
                .negotiated_cipher_suite()
                .map(straumr_tls::tls::SupportedCipherSuite::codepoint),
            Some(code)
        );
        assert_eq!(tls.connection().alpn_selected(), Some(&b"http/1.1"[..]));
        assert!(
            tls.connection()
                .negotiated_group()
                .unwrap()
                .name()
                .eq_ignore_ascii_case(group)
        );
        if server {
            peer.stdin.as_mut().unwrap().write_all(b"gnip\n").unwrap();
        }
        tls.write_all(b"ping\n").unwrap();
        let mut buf = [0; 5];
        tls.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"gnip\n");
        tls.close().unwrap();
        if server {
            assert_eq!(peer_line(&mut peer, ""), "ping\n");
        }
    }
}

const RSA: &[(KeyKind, &str)] = &[
    (KeyKind::Rsa, "rsa_pss_rsae_sha256"),
    (KeyKind::Rsa, "rsa_pss_rsae_sha384"),
    (KeyKind::Rsa, "rsa_pss_rsae_sha512"),
    (KeyKind::Pss(HashId::Sha256), "rsa_pss_pss_sha256"),
    (KeyKind::Pss(HashId::Sha384), "rsa_pss_pss_sha384"),
    (KeyKind::Pss(HashId::Sha512), "rsa_pss_pss_sha512"),
];
const EC: &[(KeyKind, &str)] = &[
    (KeyKind::Ec(Curve::P256), ""),
    (KeyKind::Ec(Curve::P384), ""),
];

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
                KeyKind::Rsa
            } else {
                KeyKind::Ec(Curve::P256)
            };
            scenario($id, $name, "secp384r1", kind, "", Case::Mutual);
            if v13 {
                scenario($id, $name, "secp384r1", kind, "", Case::Retry);
            }
        }
    };
}

fn rsa12() -> impl Iterator<Item = (KeyKind, &'static str)> {
    RSA.iter().copied().chain([
        (KeyKind::Rsa, "rsa_pkcs1_sha256"),
        (KeyKind::Rsa, "rsa_pkcs1_sha384"),
        (KeyKind::Rsa, "rsa_pkcs1_sha512"),
    ])
}

fn keys13() -> impl Iterator<Item = (KeyKind, &'static str)> {
    RSA.iter()
        .chain(EC)
        .copied()
        .chain([(KeyKind::Ec(Curve::P521), ""), (KeyKind::Rsa, "")])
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
    EC.iter().copied()
);
suite!(
    openssl_ec_aes256,
    0xc02c,
    "ECDHE-ECDSA-AES256-GCM-SHA384",
    EC.iter().copied()
);
suite!(
    openssl_ec_chacha,
    0xcca9,
    "ECDHE-ECDSA-CHACHA20-POLY1305",
    EC.iter().copied()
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
            "secp384r1",
            KeyKind::Rsa,
            scheme,
            Case::Mutual,
        );
    }
    for case in [Case::Legacy, Case::Strict, Case::StrictHybrid, Case::Hybrid] {
        scenario(
            0xc02f,
            "ECDHE-RSA-AES128-GCM-SHA256",
            "secp384r1",
            KeyKind::Rsa,
            "rsa_pkcs1_sha256",
            case,
        );
    }
}

/// An OpenSSL server staples a response for the leaf and one for the
/// intermediate, and each is judged against its own certificate.
#[test]
fn openssl_staples_for_the_whole_chain() {
    let Some(openssl) = straumr_test_support::test_peer(straumr_test_support::HostTool::OpenSsl)
    else {
        return;
    };
    use straumr_base::entropy::OsRng;
    use straumr_crypto::ec::{CurveId, EcdsaPrivateKey};
    use straumr_crypto::keys::AnyPublicKey;
    use straumr_pki::RootCertStore;
    use straumr_pki::x509::{
        CertSigner, Certificate, DistinguishedName, Extension, GeneralName, OcspCertStatus, Time,
        extension,
    };
    use straumr_tls::tls::Error;
    let key = || EcdsaPrivateKey::try_generate(CurveId::P256, &mut OsRng).unwrap();
    let (root_key, middle_key, leaf_key) = (key(), key(), key());
    let [root_signer, middle_signer, leaf_signer] =
        [&root_key, &middle_key, &leaf_key].map(CertSigner::Ecdsa);
    let root_name = DistinguishedName::common_name("stapling root");
    let middle_name = DistinguishedName::common_name("stapling middle");
    let leaf_name = DistinguishedName::common_name("localhost");
    let validity = straumr_test_tls::validity();
    let until = validity.not_after();
    let root = Issuer::self_signed(
        root_signer,
        Profile::new(
            &root_name,
            &root_signer.public_key(),
            &validity,
            1,
            straumr_pki::x509::DeclaredRole::Ca { path_len: None },
        ),
    )
    .unwrap();
    let issue = |signer: &CertSigner<'_>,
                 issuer: &Certificate,
                 name: &DistinguishedName,
                 public: &AnyPublicKey,
                 serial,
                 extensions: &[Extension]| {
        Issuer::from_certificate(issuer, *signer)
            .unwrap()
            .issue(Profile::from_extensions(
                name, public, &validity, serial, extensions,
            ))
            .unwrap()
    };
    let middle = issue(
        &root_signer,
        &root,
        &middle_name,
        &middle_signer.public_key(),
        2,
        &[extension::basic_constraints(
            straumr_pki::x509::DeclaredRole::Ca { path_len: None },
        )],
    );
    let leaf = issue(
        &middle_signer,
        &middle,
        &leaf_name,
        &leaf_signer.public_key(),
        3,
        &[
            extension::basic_constraints(straumr_pki::x509::DeclaredRole::EndEntity),
            extension::subject_alt_name(&[GeneralName::dns("localhost").unwrap()]).unwrap(),
        ],
    );
    let response = |cert: &Certificate, issuer: &Certificate, signer: &CertSigner<'_>, revoked| {
        let from = Time::utc_checked(2025, 1, 1, 0, 0, 0).expect("valid fixture date");
        let until = Some(until);
        let status = if revoked {
            OcspCertStatus::Revoked {
                revocation_time: from,
                reason: None,
            }
        } else {
            OcspCertStatus::Good
        };
        let signed = Issuer::from_certificate(issuer, *signer)
            .unwrap()
            .ocsp(cert, status, from, until)
            .unwrap()
            .sign()
            .unwrap();
        signed.to_der().to_vec()
    };
    let scratch = straumr_test_support::Scratch::new("stapling-peer");
    let dir = scratch.path();
    fs::write(dir.join("cert.pem"), leaf.to_pem()).unwrap();
    fs::write(dir.join("chain.pem"), middle.to_pem()).unwrap();
    fs::write(dir.join("key.pem"), leaf_key.to_pkcs8_pem()).unwrap();
    let mut roots = RootCertStore::new();
    roots.add_der(root.to_der()).unwrap();

    for (leaf_revoked, middle_revoked) in [(false, false), (false, true), (true, false)] {
        let staples = [
            response(&leaf, &middle, &middle_signer, leaf_revoked),
            response(&middle, &root, &root_signer, middle_revoked),
        ];
        for (name, staple) in ["leaf.ocsp", "middle.ocsp"].iter().zip(&staples) {
            fs::write(dir.join(name), staple).unwrap();
        }
        let mut cmd = openssl.command();
        cmd.current_dir(dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .args(["s_server", "-accept", "127.0.0.1:0", "-rev", "-tls1_3"])
            .args(["-cert", "cert.pem", "-key", "key.pem"])
            .args(["-cert_chain", "chain.pem", "-status_all"])
            .args(["-status_file", "leaf.ocsp", "-status_file", "middle.ocsp"]);
        let mut peer = Running::spawn(&mut cmd).unwrap();
        let socket = bound(TcpStream::connect(accept_addr(&mut peer)).unwrap());
        let config = ClientConfig::builder(
            ClientPolicy::public().versions(&[TLSv1_3]),
            Trust::roots(roots.clone()).unwrap(),
        )
        .server_name("localhost")
        .build()
        .unwrap();
        let handshake = TlsStream::new(socket, Connection::client(&config).unwrap());
        if leaf_revoked || middle_revoked {
            let error = handshake.expect_err("a revoked certificate");
            let cause = error.get_ref().and_then(|e| e.downcast_ref::<Error>());
            let refusal = cause.and_then(Error::certificate);
            let refusal = refusal.unwrap_or_else(|| panic!("{error:?}"));
            assert_eq!(refusal.reason(), &straumr_pki::CertificateReason::Revoked);
            let at = Some(usize::from(middle_revoked));
            assert_eq!(
                (
                    refusal.position().map(|i| i.0),
                    refusal.ocsp_position().map(|i| i.0)
                ),
                (at, at)
            );
        } else {
            let tls = handshake.unwrap();
            for (index, staple) in staples.iter().enumerate() {
                assert_eq!(
                    tls.connection()
                        .peer_ocsp_response(straumr_pki::OcspIndex(index)),
                    Some(&staple[..])
                );
            }
        }
    }
}

/// Waits for the whole first record on `socket` without taking it, and returns
/// the extension types of the ClientHello in it.
fn offered_extensions(socket: &Socket) -> Vec<u16> {
    let mut wire = vec![0; 16 * 1024];
    let mut len = 0;
    eventually("the whole first record", || {
        let n = socket.peek(&mut wire).unwrap();
        len = 5 + usize::from(u16::from_be_bytes([wire[3], wire[4]]));
        n >= 5 && n >= len
    });
    let record = &wire[..len];
    // Record and handshake headers, version, random.
    let mut at = 5 + 4 + 2 + 32;
    at += 1 + usize::from(record[at]);
    at += 2 + usize::from(u16::from_be_bytes([record[at], record[at + 1]]));
    at += 1 + usize::from(record[at]);
    at += 2;
    let mut types = Vec::new();
    while at < record.len() {
        types.push(u16::from_be_bytes([record[at], record[at + 1]]));
        at += 4 + usize::from(u16::from_be_bytes([record[at + 2], record[at + 3]]));
    }
    types
}

/// Waits until a protected record has begun to arrive on `socket` behind the
/// ClientHello, without taking anything.
fn wait_for_early_data(socket: &Socket) {
    const APPLICATION_DATA: u8 = 23;
    let mut wire = vec![0; 16 * 1024];
    eventually("early data", || {
        let n = socket.peek(&mut wire).unwrap();
        let mut rest = &wire[..n];
        while let [kind, _, _, hi, lo, body @ ..] = rest {
            if *kind == APPLICATION_DATA {
                return true;
            }
            let len = usize::from(u16::from_be_bytes([*hi, *lo]));
            rest = body.get(len..).unwrap_or(&[]);
        }
        false
    });
}

/// An OpenSSL client that offers an external PSK, and one that resumes a
/// session of another server and sends early data with it, both get a full
/// handshake under the certificate, with and without a HelloRetryRequest. The
/// early data is dropped, and what follows it arrives.
#[test]
fn openssl_clients_with_a_psk_get_a_full_handshake() {
    let Some(openssl) = straumr_test_support::test_peer(straumr_test_support::HostTool::OpenSsl)
    else {
        return;
    };
    use straumr_tls::tls::NamedGroup;
    const PRE_SHARED_KEY: u16 = 41;
    const EARLY_DATA: u16 = 42;
    let (key, cert, pem, _) = straumr_test_tls::identity(KeyKind::Ec(Curve::P384));
    let scratch = straumr_test_support::Scratch::new("psk-peer");
    let dir = scratch.path();
    fs::write(dir.join("cert.pem"), cert.to_pem()).unwrap();
    fs::write(dir.join("key.pem"), pem).unwrap();
    // What the session allows, and well below what is skipped.
    fs::write(dir.join("early.txt"), vec![b'e'; 12_000]).unwrap();

    let client = |addr: std::net::SocketAddr, groups: &str, more: &[&str]| {
        let mut cmd = openssl.command();
        cmd.current_dir(dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .args(["s_client", "-connect", &addr.to_string()])
            .args(["-tls1_3", "-groups", groups, "-quiet"])
            .args(["-servername", "localhost", "-verify_hostname", "localhost"])
            .args(["-CAfile", "cert.pem", "-verify_return_error"])
            .args(more);
        Running::spawn(&mut cmd).unwrap()
    };
    // A session of an OpenSSL server that allows early data.
    {
        let mut cmd = openssl.command();
        cmd.current_dir(dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .args(["s_server", "-accept", "127.0.0.1:0", "-rev", "-tls1_3"])
            .args(["-cert", "cert.pem", "-key", "key.pem"])
            .args(["-max_early_data", "16384"]);
        let mut issuer = Running::spawn(&mut cmd).unwrap();
        let addr = accept_addr(&mut issuer);
        let mut peer = client(addr, "X25519:secp384r1", &["-sess_out", "session.pem"]);
        peer.stdin.as_mut().unwrap().write_all(b"gnip\n").unwrap();
        assert_eq!(peer_line(&mut peer, ""), "ping\n");
    }
    assert!(dir.join("session.pem").exists(), "no session was issued");

    let psk: &[&str] = &["-psk", "0123456789abcdef0123456789abcdef"];
    let early: &[&str] = &["-sess_in", "session.pem", "-early_data", "early.txt"];
    for (offer, sends_early) in [(psk, false), (early, true)] {
        for retry in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let groups = if retry {
                "X25519:secp384r1"
            } else {
                "secp384r1"
            };
            let mut peer = client(listener.local_addr().unwrap(), groups, offer);
            peer.stdin.as_mut().unwrap().write_all(b"gnip\n").unwrap();
            let socket = Socket::accept(&listener, patience());
            let offered = offered_extensions(&socket);
            assert_eq!(offered.last(), Some(&PRE_SHARED_KEY));
            assert_eq!(offered.contains(&EARLY_DATA), sends_early);
            if sends_early {
                wait_for_early_data(&socket);
            }

            let policy = ServerPolicy::public()
                .tls13_only()
                .key_exchange_groups(&[NamedGroup::Secp384r1]);
            let identity = Identity::new(vec![cert.to_der().to_vec()], key.clone()).unwrap();
            let builder = ServerConfig::builder(policy, identity);
            let conn = Connection::server(&builder.build().unwrap());
            let mut tls = TlsStream::new(socket, conn).unwrap();
            assert_eq!(tls.connection().hello_retry_request_used(), retry);
            let mut buf = [0; 5];
            tls.read_exact(&mut buf).unwrap();
            assert_eq!(&buf, b"gnip\n", "early {sends_early}, retry {retry}");
            tls.write_all(b"ping\n").unwrap();
            assert_eq!(peer_line(&mut peer, ""), "ping\n");
            tls.close().unwrap();
        }
    }
}

/// An OpenSSL client that refuses our certificate says why, and the server hears it. In
/// middlebox compatibility mode, its default, it has the keys by then and still sends that
/// alert in plaintext.
#[test]
fn openssl_clients_that_refuse_the_certificate_are_understood() {
    let Some(openssl) = straumr_test_support::test_peer(straumr_test_support::HostTool::OpenSsl)
    else {
        return;
    };
    use straumr_tls::tls::{AlertDescription, Error};
    let (key, cert, _, _) = straumr_test_tls::identity(KeyKind::Ec(Curve::P384));
    let (_, other, _, _) = straumr_test_tls::identity(KeyKind::Ec(Curve::P256));
    let scratch = straumr_test_support::Scratch::new("refusing-peer");
    let dir = scratch.path();
    fs::write(dir.join("trusted.pem"), other.to_pem()).unwrap();
    for flags in [
        &["-tls1_2"][..],
        &["-tls1_3"],
        &["-tls1_3", "-no_middlebox"],
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut cmd = openssl.command();
        cmd.current_dir(dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .args(["s_client", "-connect"])
            .arg(listener.local_addr().unwrap().to_string())
            .args(["-CAfile", "trusted.pem", "-verify_return_error"])
            .args(flags);
        let _client = Running::spawn(&mut cmd).unwrap();
        let socket = Socket::accept(&listener, patience());
        let identity = Identity::new(vec![cert.to_der().to_vec()], key.clone()).unwrap();
        let config = ServerConfig::builder(ServerPolicy::public(), identity);
        let error = TlsStream::new(socket, Connection::server(&config.build().unwrap()))
            .expect_err("an untrusted certificate");
        assert_eq!(
            Error::of(&error),
            Some(&Error::AlertReceived(AlertDescription::UnknownCa)),
            "{flags:?}"
        );
    }
}

/// Ed25519 is offered in neither direction, so an OpenSSL server that has no
/// other certificate finds nothing to sign with, and an OpenSSL client has no
/// certificate to send.
#[test]
fn openssl_ed25519_identities_find_no_scheme() {
    let Some(openssl) = straumr_test_support::test_peer(straumr_test_support::HostTool::OpenSsl)
    else {
        return;
    };
    use straumr_tls::tls::{AlertDescription, ClientAuth, Error};
    let (key, cert, _, roots) = straumr_test_tls::identity(KeyKind::Ec(Curve::P384));
    let scratch = straumr_test_support::Scratch::new("ed25519-peer");
    let dir = scratch.path();
    fs::write(dir.join("trusted.pem"), cert.to_pem()).unwrap();
    let made = openssl
        .command()
        .current_dir(dir)
        .args(["req", "-x509", "-nodes", "-newkey", "ed25519"])
        .args(["-subj", "/CN=localhost", "-keyout", "key.pem"])
        .args(["-out", "cert.pem"])
        .output()
        .unwrap();
    assert!(made.status.success(), "{made:?}");
    for (version, flag) in [(TLSv1_2, "-tls1_2"), (TLSv1_3, "-tls1_3")] {
        let peer = |args: &[&str]| {
            let mut cmd = openssl.command();
            cmd.current_dir(dir)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .args(args)
                .args([flag, "-cert", "cert.pem", "-key", "key.pem"]);
            Running::spawn(&mut cmd).unwrap()
        };
        let cause = |error: straumr_tls::StreamError| {
            let cause = error.get_ref().and_then(|e| e.downcast_ref::<Error>());
            cause.unwrap_or_else(|| panic!("{error:?}")).clone()
        };

        let mut server = peer(&["s_server", "-accept", "127.0.0.1:0", "-rev"]);
        let socket = bound(TcpStream::connect(accept_addr(&mut server)).unwrap());
        let client = ClientConfig::builder(
            ClientPolicy::public().versions(&[version]),
            Trust::roots(roots.clone()).unwrap(),
        )
        .server_name("localhost");
        let client = Connection::client(&client.build().unwrap()).unwrap();
        assert_eq!(
            cause(TlsStream::new(socket, client).expect_err("no common scheme")).peer_alert(),
            Some(AlertDescription::HandshakeFailure)
        );

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let _client = peer(&["s_client", "-connect", &address, "-CAfile", "trusted.pem"]);
        let socket = Socket::accept(&listener, patience());
        let identity = Identity::new(vec![cert.to_der().to_vec()], key.clone()).unwrap();
        let server = ServerConfig::builder(ServerPolicy::public().versions(&[version]), identity)
            .client_auth(
                ClientAuth::new(roots.clone(), straumr_tls::tls::ClientAuthMode::Required).unwrap(),
            );
        let server = Connection::server(&server.build().unwrap());
        assert_eq!(
            cause(TlsStream::new(socket, server).expect_err("no certificate")),
            Error::CertificateRequired
        );
    }
}

use straumr_pki::issue::{Issuer, Profile};
