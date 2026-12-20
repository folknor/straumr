#![cfg(all(feature = "client", feature = "server"))]
mod support;
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};
use straumr_tls::{
    TlsStream,
    tls::{Config, Connection, ProtocolVersion::*},
};

struct Peer(Child);
impl Drop for Peer {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn bound(s: TcpStream) -> TcpStream {
    s.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(4))).unwrap();
    s
}

fn exchange(code: u16, suite: &str, group: &str, kind: &str, scheme: &str) {
    eprintln!("{suite} {group} {scheme}");
    let (key, cert, pem, roots) = support::identity(kind);
    let dir = std::path::PathBuf::from(
        std::env::var_os("STRAUMR_TEST_ROOT").unwrap_or_else(|| env!("CARGO_MANIFEST_DIR").into()),
    )
    .join(format!(
        "../../target/peer-{}-{code}-{kind}-{scheme}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("cert.pem"), cert.to_pem()).unwrap();
    fs::write(dir.join("key.pem"), pem).unwrap();
    let v13 = code >> 8 == 0x13;
    let v = if v13 { TLSv1_3 } else { TLSv1_2 };
    let cfg = || {
        Config::builder()
            .os_rng()
            .versions(v, v)
            .cipher_suites(&[code])
            .alpn(vec![b"http/1.1".to_vec()])
    };
    for server in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let mut cmd = Command::new("openssl");
        cmd.current_dir(&dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped());
        if server {
            cmd.args([
                "s_client",
                "-connect",
                &addr.to_string(),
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
                &addr.to_string(),
                "-cert",
                "cert.pem",
                "-key",
                "key.pem",
                "-rev",
                "-quiet",
            ]);
        }
        cmd.args(if v13 {
            ["-tls1_3", "-ciphersuites"]
        } else {
            ["-tls1_2", "-cipher"]
        })
        .arg(suite)
        .args(["-groups", group, "-alpn", "http/1.1"]);
        if !scheme.is_empty() {
            cmd.args(["-sigalgs", scheme]);
        }
        let mut listen = Some(listener);
        if !server {
            listen.take();
        }
        let mut peer = Peer(cmd.spawn().unwrap());
        let start = Instant::now();
        let socket = loop {
            if let Ok(s) = match &listen {
                Some(l) => l.accept().map(|x| x.0),
                None => TcpStream::connect(addr),
            } {
                break bound(s);
            }
            assert!(
                peer.0.try_wait().unwrap().is_none() && start.elapsed() < Duration::from_secs(4)
            );
            std::thread::sleep(Duration::from_millis(10));
        };
        let conn = if server {
            Connection::server(
                &cfg()
                    .identity(vec![cert.to_der().to_vec()], key.clone())
                    .build(),
            )
        } else {
            Connection::client(&cfg().roots(roots.clone()).server_name("localhost").build())
        }
        .unwrap();
        let handshake = TlsStream::new(socket, conn);
        // Modern verification policy excludes PKCS#1 SHA-512. A server
        // restricted to it must fail to find a shared signature scheme.
        // The reverse direction tests signing for a peer requesting it.
        if !server && scheme == "rsa_pkcs1_sha512" {
            use straumr_tls::tls::{AlertDescription, Error};
            let err = handshake.err().expect("client offered a prohibited scheme");
            assert!(matches!(
                err.get_ref().and_then(|e| e.downcast_ref::<Error>()),
                Some(Error::AlertReceived(AlertDescription::HandshakeFailure))
            ));
            continue;
        }
        let mut tls = handshake.unwrap();
        assert_eq!(tls.connection().negotiated_version(), Some(v));
        assert_eq!(tls.connection().negotiated_cipher_suite(), Some(code));
        assert_eq!(tls.connection().alpn_selected(), Some(&b"http/1.1"[..]));
        assert!(
            tls.connection()
                .negotiated_group()
                .unwrap()
                .name()
                .eq_ignore_ascii_case(group)
        );
        if server {
            peer.0.stdin.as_mut().unwrap().write_all(b"gnip\n").unwrap();
        }
        tls.write_all(b"ping\n").unwrap();
        let mut buf = [0; 5];
        tls.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"gnip\n");
        tls.close().unwrap();
        if server {
            let mut line = String::new();
            BufReader::new(peer.0.stdout.take().unwrap())
                .read_line(&mut line)
                .unwrap();
            assert_eq!(line, "ping\n");
        }
    }
    fs::remove_dir_all(dir).unwrap();
}
#[test]
fn openssl_tls12() {
    for (id, name, g, k, s) in [
        (
            0xc02f,
            "ECDHE-RSA-AES128-GCM-SHA256",
            "X25519",
            "rsa",
            "rsa_pkcs1_sha256",
        ),
        (
            0xc030,
            "ECDHE-RSA-AES256-GCM-SHA384",
            "secp256r1",
            "rsa",
            "rsa_pkcs1_sha384",
        ),
        (
            0xcca8,
            "ECDHE-RSA-CHACHA20-POLY1305",
            "secp384r1",
            "rsa",
            "rsa_pss_rsae_sha256",
        ),
        (
            0xc02b,
            "ECDHE-ECDSA-AES128-GCM-SHA256",
            "secp256r1",
            "p256",
            "",
        ),
        (
            0xc02c,
            "ECDHE-ECDSA-AES256-GCM-SHA384",
            "secp384r1",
            "p384",
            "",
        ),
        (
            0xcca9,
            "ECDHE-ECDSA-CHACHA20-POLY1305",
            "secp256r1",
            "ed",
            "",
        ),
    ] {
        exchange(id, name, g, k, s)
    }
}
#[test]
fn openssl_tls13() {
    for (id, name, g, k) in [
        (0x1301, "TLS_AES_128_GCM_SHA256", "X25519MLKEM768", "rsa"),
        (0x1302, "TLS_AES_256_GCM_SHA384", "secp384r1", "p384"),
        (0x1303, "TLS_CHACHA20_POLY1305_SHA256", "secp256r1", "p256"),
        (0x1301, "TLS_AES_128_GCM_SHA256", "X25519", "p521"),
        (0x1302, "TLS_AES_256_GCM_SHA384", "X25519", "ed"),
    ] {
        exchange(id, name, g, k, "")
    }
}

#[test]
fn openssl_rsa_signatures() {
    for (kind, scheme) in [
        ("rsa", "rsa_pss_rsae_sha256"),
        ("rsa", "rsa_pss_rsae_sha384"),
        ("rsa", "rsa_pss_rsae_sha512"),
        ("pss256", "rsa_pss_pss_sha256"),
        ("pss384", "rsa_pss_pss_sha384"),
        ("pss512", "rsa_pss_pss_sha512"),
    ] {
        exchange(0x1301, "TLS_AES_128_GCM_SHA256", "X25519", kind, scheme);
        if scheme != "rsa_pss_rsae_sha256" {
            exchange(
                0xc02f,
                "ECDHE-RSA-AES128-GCM-SHA256",
                "X25519",
                kind,
                scheme,
            );
        }
    }
    exchange(
        0xc02f,
        "ECDHE-RSA-AES128-GCM-SHA256",
        "X25519",
        "rsa",
        "rsa_pkcs1_sha512",
    );
}
