use super::*;
use std::process::Command;
use straumr_test_base::program::{Action, install};
use straumr_test_wait::child::exchange;

#[test]
fn identities_from_pem() {
    use straumr_test_tls::KeyKind;
    for kind in [KeyKind::Ec(straumr_crypto::ec::CurveId::P256), KeyKind::Rsa] {
        let (key, cert, pkcs8, _) = straumr_test_tls::identity(kind);
        let cert = cert.to_pem();
        let traditional = match key {
            SigningKey::Ecdsa(key) => key.to_sec1_pem(),
            SigningKey::Rsa(key) => key.to_pkcs1_pem(),
            _ => unreachable!(),
        };
        for key in [&*pkcs8, &*traditional] {
            let id = Identity::from_pem(&cert, key).unwrap();
            let server = start(
                Kind::CallbackServer,
                Acceptor::new(id.clone()).unwrap(),
                BEYOND,
                8,
            );
            ask(&mut connect(server.addr, trust(&id)).unwrap());
            server.finish();
            let other = identity().certificate_pem();
            let chain = Identity::from_pem(&format!("{cert}{other}"), key).unwrap();
            assert_eq!(
                chain.certificate_pem().matches("BEGIN CERTIFICATE").count(),
                2
            );
            for invalid in [&*other, "", &cert[..cert.len() / 2]] {
                assert!(Identity::from_pem(invalid, key).is_err());
            }
        }
        assert!(Identity::from_pem(&cert, &cert).is_err());
    }
}

fn peer(
    actions: &[Action<'_>],
    limit: Duration,
) -> io::Result<straumr_test_wait::child::PeerOutput> {
    let scratch = straumr_test_base::Scratch::new("server-peer");
    let path = scratch
        .path()
        .join(format!("peer{}", std::env::consts::EXE_SUFFIX));
    let child = install(path, actions);
    exchange(&mut Command::new(child), &[], 1024 * 1024, limit)
}

#[test]
fn stalled_peer_is_stopped_and_reaped() {
    let result = peer(&[Action::Block], Duration::from_millis(50));
    assert!(matches!(result, Err(error) if error.kind() == ErrorKind::TimedOut));
}

#[test]
fn failed_pem_command_keeps_both_pipes_private() {
    let out = peer(
        &[
            Action::Out(b"SENTINEL"),
            Action::Err(b"SENTINEL"),
            Action::Exit(7),
        ],
        patience(),
    )
    .unwrap();
    let error = out.success().unwrap_err();
    assert!(error.contains("stdout 8 bytes") && error.contains("stderr 8 bytes"));
    assert!(!error.contains("SENTINEL"));
}

#[cfg(all(unix, not(target_vendor = "apple")))]
#[test]
fn ca_under_a_non_utf8_directory() {
    use std::{ffi::OsStr, os::unix::ffi::OsStrExt};
    let scratch = straumr_test_base::Scratch::new("server-ca");
    let root = scratch.path().join(OsStr::from_bytes(b"ca-\xff"));
    std::fs::create_dir(&root).unwrap();
    let id = identity();
    let ca = root.join("localhost.pem");
    std::fs::write(&ca, id.certificate_pem()).unwrap();
    let mut roots = RootCertStore::new();
    roots
        .add_pem(&std::fs::read_to_string(ca).unwrap())
        .unwrap();
    let config = ClientConfig::builder(ClientPolicy::public(), Trust::roots(roots).unwrap())
        .server_name("localhost");
    let server = start(Kind::CallbackServer, Acceptor::new(id).unwrap(), BEYOND, 8);
    ask(&mut connect(server.addr, config).unwrap());
    server.finish();
}
