use super::*;

/// A signer in this process is never waited for, so every listener takes one. TLS 1.2 has
/// no way to ask it.
#[test]
fn a_local_signer_serves_every_listener() {
    use straumr_pki::x509::Certificate;
    use straumr_tls::tls::LocalSigner;
    let validity = straumr_test_tls::validity();
    let (leaf, key) = Certificate::loopback_server(
        &validity,
        &[straumr_pki::ReferenceName::parse("localhost").unwrap()],
    )
    .unwrap();
    let id = Identity::from_pem(&leaf.to_pem(), &key.to_pkcs8_pem()).unwrap();
    let signer = LocalSigner::new(SigningKey::Ecdsa(key)).unwrap();
    let own = straumr_tls::tls::Identity::with_signer(
        vec![leaf.to_der().to_vec()],
        std::sync::Arc::new(signer),
    )
    .unwrap();
    let config = ServerConfig::builder(ServerPolicy::public(), own)
        .build()
        .unwrap();
    for &kind in Kind::ALL {
        let server = start(kind, Acceptor::with_config(&config).unwrap(), BEYOND, 8);
        let out = ask(&mut connect(server.addr, trust(&id)).unwrap());
        assert!(out.ends_with(&format!("{TLSv1_3:?}")), "{kind:?}: {out}");
        assert!(connect(server.addr, support::trusting(only(TLSv1_2), &id)).is_err());
        server.finish();
    }
}

#[derive(Debug)]
enum DeviceEvent {
    Asked,
    Finished,
    #[cfg(unix)]
    Writer(thread::JoinHandle<io::Result<()>>),
}

/// A key in a device, which signs after a while or never.
struct Device {
    key: straumr_tls::tls::LocalSigner,
    signs: bool,
    /// It has something to wait on. Otherwise it is asked now and then.
    #[cfg_attr(not(unix), expect(dead_code))]
    descriptor: bool,
    /// Told when it is asked, and when nobody wants the signature any more.
    said: mpsc::Sender<DeviceEvent>,
}
struct Signing {
    signature: Option<Box<dyn straumr_tls::tls::SignOp>>,
    at: Option<Instant>,
    #[cfg(unix)]
    ends: Option<(straumr_tls::tls::Readiness, std::os::unix::net::UnixStream)>,
    said: mpsc::Sender<DeviceEvent>,
}
/// A descriptor and the device's end of it.
#[cfg(unix)]
fn ready_after(
    said: &mpsc::Sender<DeviceEvent>,
    wait: Option<Duration>,
) -> (straumr_tls::tls::Readiness, std::os::unix::net::UnixStream) {
    let (near, far) = std::os::unix::net::UnixStream::pair().unwrap();
    if let Some(wait) = wait {
        let mut device = far.try_clone().unwrap();
        let writer = thread::spawn(move || {
            // real-time: the device takes so long.
            thread::sleep(wait);
            device.write_all(b"x")
        });
        said.send(DeviceEvent::Writer(writer)).unwrap();
    }
    (straumr_tls::tls::Readiness::new(near.into()), far)
}
impl straumr_tls::tls::HandshakeSigner for Device {
    fn schemes(&self) -> Vec<straumr_tls::signature_registry::SignatureScheme> {
        self.key.schemes()
    }
    fn start_sign(
        &self,
        scheme: straumr_tls::signature_registry::SignatureScheme,
        message: &[u8],
        entropy: &dyn straumr_base::entropy::EntropySource,
    ) -> Result<Box<dyn straumr_tls::tls::SignOp>, straumr_tls::tls::SignerFailure> {
        let signature = Some(self.key.start_sign(scheme, message, entropy)?);
        let wait = Duration::from_millis(120);
        #[cfg(unix)]
        let ends = self
            .descriptor
            .then(|| ready_after(&self.said, self.signs.then_some(wait)));
        let _heard = self.said.send(DeviceEvent::Asked);
        Ok(Box::new(Signing {
            signature,
            at: self.signs.then(|| Instant::now() + wait),
            #[cfg(unix)]
            ends,
            said: self.said.clone(),
        }))
    }
}
impl straumr_tls::tls::SignOp for Signing {
    fn resume(
        &mut self,
    ) -> Result<straumr_tls::tls::SignProgress, straumr_tls::tls::SignerFailure> {
        match self.at {
            Some(at) if at <= Instant::now() => self.signature.as_mut().unwrap().resume(),
            _ => Ok(straumr_tls::tls::SignProgress::Pending),
        }
    }
    #[cfg(unix)]
    fn readiness(&self) -> Option<straumr_tls::tls::Readiness> {
        self.ends.as_ref().map(|(near, _)| near.clone())
    }
}
impl Drop for Signing {
    fn drop(&mut self) {
        let _heard = self.said.send(DeviceEvent::Finished);
    }
}

/// An acceptor whose key is in a device, and what its clients have to trust.
fn with_device(signs: bool, descriptor: bool) -> (Acceptor, Identity, mpsc::Receiver<DeviceEvent>) {
    let (own, id, heard) = device(signs, descriptor);
    let config = ServerConfig::builder(ServerPolicy::public(), own);
    let acceptor = Acceptor::with_config(&config.build().unwrap()).unwrap();
    (acceptor, id, heard)
}

/// An identity whose key is in a device, and what its clients have to trust.
fn device(
    signs: bool,
    descriptor: bool,
) -> (
    straumr_tls::tls::Identity,
    Identity,
    mpsc::Receiver<DeviceEvent>,
) {
    use straumr_pki::x509::Certificate;
    let validity = straumr_test_tls::validity();
    let (leaf, key) = Certificate::loopback_server(
        &validity,
        &[straumr_pki::ReferenceName::parse("localhost").unwrap()],
    )
    .unwrap();
    let id = Identity::from_pem(&leaf.to_pem(), &key.to_pkcs8_pem()).unwrap();
    let (said, heard) = mpsc::channel();
    let device = Device {
        key: straumr_tls::tls::LocalSigner::new(SigningKey::Ecdsa(key)).unwrap(),
        signs,
        descriptor,
        said,
    };
    let chain = vec![leaf.to_der().to_vec()];
    let own = straumr_tls::tls::Identity::with_signer(chain, std::sync::Arc::new(device));
    (own.unwrap(), id, heard)
}

#[test]
fn a_device_signs_on_every_listener() {
    for &kind in Kind::ALL {
        for descriptor in [false, true] {
            let (acceptor, id, heard) = with_device(true, descriptor);
            let server = start(kind, acceptor, BEYOND, 8);
            ask(&mut connect(server.addr, trust(&id)).unwrap());
            #[cfg(unix)]
            if descriptor {
                let DeviceEvent::Writer(writer) = heard.recv_timeout(patience()).unwrap() else {
                    panic!("missing device writer");
                };
                straumr_test_wait::joined("device writer", patience(), writer).unwrap();
            }
            signed_once(&heard);
            server.finish();
        }
    }
}

/// Nobody touches the device. It is left alone, and the place is free, as soon as the client
/// leaves, the time is up or the server stops.
#[test]
fn a_device_that_does_not_sign_holds_no_listener() {
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Over {
        Fin,
        Alert,
        Time,
        Stop,
    }
    for &kind in Kind::ALL {
        for descriptor in [false, true] {
            for over in [Over::Fin, Over::Alert, Over::Time, Over::Stop] {
                let (acceptor, id, heard) = with_device(false, descriptor);
                let budget = match over {
                    Over::Time => Duration::from_millis(300),
                    _ => BEYOND,
                };
                let clock = HandClock::new();
                let server = if over == Over::Time {
                    timed(Some(&clock), kind, acceptor, budget, 1).0
                } else {
                    start(kind, acceptor, budget, 1)
                };
                let mut peer = tcp(server.addr);
                let mut client = Connection::client(&trust(&id).build().unwrap()).unwrap();
                peer.write_all(&client.pop()).unwrap();
                assert!(matches!(
                    heard.recv_timeout(patience()),
                    Ok(DeviceEvent::Asked)
                ));
                let since = Instant::now();
                let mut server = Some(server);
                match over {
                    Over::Fin => peer.shutdown(std::net::Shutdown::Write).unwrap(),
                    Over::Alert => peer.write_all(&[21, 3, 3, 0, 2, 2, 40]).unwrap(),
                    Over::Time => clock.advance(budget),
                    Over::Stop => server.as_ref().unwrap().stop(),
                }
                let what = format!("{kind:?} {descriptor} {over:?}");
                let left = heard.recv_timeout(patience());
                assert!(
                    matches!(left, Ok(DeviceEvent::Finished)),
                    "{what}: {left:?}"
                );
                assert!(since.elapsed() < PROMPT, "{what}");
                if over != Over::Stop {
                    // The only place is another client's now.
                    let mut next = tcp(server.as_ref().unwrap().addr);
                    let mut client = Connection::client(&trust(&id).build().unwrap()).unwrap();
                    next.write_all(&client.pop()).unwrap();
                    assert!(
                        matches!(heard.recv_timeout(patience()), Ok(DeviceEvent::Asked)),
                        "{what}"
                    );
                    drop(next);
                }
                server.take().unwrap().finish();
            }
        }
    }
}

#[test]
fn swap_affects_only_later_handshakes() {
    for &kind in Kind::ALL {
        let (old, new) = (identity(), identity());
        let acceptor = Acceptor::new(old.clone()).unwrap();
        let server = start(kind, acceptor.clone(), BEYOND, 8);
        let mut open = connect(server.addr, trust(&old)).unwrap();
        ask(&mut open);
        acceptor.set_identity(new.clone()).unwrap();
        ask(&mut open);
        assert!(connect(server.addr, trust(&old)).is_err());
        ask(&mut connect(server.addr, trust(&new)).unwrap());
        server.finish();
    }
}

fn signed_once(heard: &mpsc::Receiver<DeviceEvent>) {
    assert!(matches!(
        heard.recv_timeout(patience()),
        Ok(DeviceEvent::Asked)
    ));
    assert!(matches!(
        heard.recv_timeout(patience()),
        Ok(DeviceEvent::Finished)
    ));
}

/// From a key in memory to one in a device, and to another device.
#[test]
fn a_device_takes_over_while_the_server_runs() {
    for &kind in Kind::ALL {
        let mut old = identity();
        let acceptor = Acceptor::new(old.clone()).unwrap();
        let server = start(kind, acceptor.clone(), BEYOND, 8);
        for _ in 0..2 {
            let mut open = connect(server.addr, trust(&old)).unwrap();
            ask(&mut open);
            let (own, new, heard) = device(true, false);
            acceptor.set_identity(own).unwrap();
            ask(&mut open);
            assert!(connect(server.addr, trust(&old)).is_err());
            signed_once(&heard);
            ask(&mut connect(server.addr, trust(&new)).unwrap());
            signed_once(&heard);
            old = new;
        }
        server.finish();
    }
}

/// The key stays where it is, and so does the certificate.
#[test]
fn a_staple_is_renewed_under_the_same_device() {
    use straumr_base::entropy::OsRng;
    use straumr_crypto::ec::{CurveId, EcdsaPrivateKey};
    use straumr_pki::x509::{CertSigner, Time};
    // Nobody here checks who has signed the response.
    let key = EcdsaPrivateKey::try_generate(CurveId::P384, &mut OsRng).unwrap();
    for &kind in Kind::ALL {
        let (acceptor, id, heard) = with_device(true, false);
        let server = start(kind, acceptor.clone(), BEYOND, 8);
        let stapled = || {
            let trust = Trust::dangerously_accept_invalid_certificates();
            let client = ClientConfig::builder(ClientPolicy::public(), trust);
            let mut stream = connect(server.addr, client.server_name("localhost")).unwrap();
            ask(&mut stream);
            signed_once(&heard);
            let shown = stream.connection();
            assert_eq!(
                shown
                    .peer_certificates()
                    .map(straumr_pki::CertChain::as_slice),
                Some(id.chain().as_slice())
            );
            shown
                .peer_ocsp_response(straumr_pki::OcspIndex(0))
                .map(<[u8]>::to_vec)
        };
        assert_eq!(stapled(), None);
        for year in [2025, 2026] {
            let now = acceptor.snapshot();
            let own = now.config().identity().clone();
            let from = Time::utc_checked(year, 1, 1, 0, 0, 0).expect("valid fixture date");
            let signer = CertSigner::Ecdsa(&key);
            let ca = Issuer::self_signed(
                signer,
                Profile::new(
                    &straumr_pki::x509::DistinguishedName::common_name("status"),
                    &signer.public_key(),
                    &straumr_test_tls::validity(),
                    1,
                    straumr_pki::x509::DeclaredRole::Ca { path_len: None },
                ),
            )
            .unwrap();
            let response = Issuer::from_certificate(&ca, signer)
                .unwrap()
                .ocsp(&ca, straumr_pki::x509::OcspCertStatus::Good, from, None)
                .unwrap()
                .sign()
                .unwrap();
            let response = response.to_der().to_vec();
            let own = own.stapled_ocsp_response(response.clone()).unwrap();
            let next = now.config().to_builder().identity(own).build().unwrap();
            acceptor.replace(&now, &next).unwrap();
            assert_eq!(stapled(), Some(response), "{kind:?}");
        }
        server.finish();
    }
}

/// Whoever is in stays in, and the server is who it was.
#[test]
fn new_crls_count_for_clients_that_come_later() {
    use straumr_base::entropy::OsRng;
    use straumr_crypto::{
        ec::{CurveId, EcdsaPrivateKey},
        keys::AnyPublicKey,
    };
    use straumr_pki::{
        CrlStore,
        x509::{CertSigner, DistinguishedName},
    };
    let validity = straumr_test_tls::validity();
    let (from, until) = (validity.not_before(), validity.not_after());
    let key = || EcdsaPrivateKey::try_generate(CurveId::P256, &mut OsRng).unwrap();
    let (ca_key, client_key) = (key(), key());
    let ca_signer = CertSigner::Ecdsa(&ca_key);
    let ca_name = DistinguishedName::common_name("client CA");
    let ca = Issuer::self_signed(
        ca_signer,
        Profile::new(
            &ca_name,
            &ca_signer.public_key(),
            &validity,
            1,
            straumr_pki::x509::DeclaredRole::Ca { path_len: None },
        ),
    );
    let ca = ca.unwrap();
    let authority = Issuer::from_certificate(&ca, ca_signer).unwrap();
    let leaf = authority.issue(
        Profile::new(
            &DistinguishedName::common_name("client"),
            &AnyPublicKey::Ecdsa(client_key.public_key()),
            &validity,
            2,
            straumr_pki::x509::DeclaredRole::EndEntity,
        )
        .with_names(&straumr_pki::x509::GeneralName::hosts(["client"]).unwrap())
        .unwrap(),
    );
    let own = straumr_tls::tls::Identity::new(
        vec![leaf.unwrap().to_der().to_vec()],
        SigningKey::Ecdsa(client_key),
    )
    .unwrap();
    let mut roots = RootCertStore::new();
    roots.add_der(ca.to_der()).unwrap();
    let crls = |revoked: &[u64]| {
        let mut crl = authority.crl(1.into(), from, until).unwrap();
        for &serial in revoked {
            crl.revoke(serial.into(), from, None);
        }
        let mut store = CrlStore::new();
        store.add(crl.sign().unwrap()).unwrap();
        store
    };
    for &kind in Kind::ALL {
        let id = identity();
        let config = ServerConfig::builder(ServerPolicy::public(), id.clone())
            .client_auth(
                ClientAuth::new(roots.clone(), straumr_tls::tls::ClientAuthMode::Required)
                    .unwrap()
                    .crls(crls(&[])),
            )
            .build()
            .unwrap();
        let acceptor = Acceptor::with_config(&config).unwrap();
        let server = start(kind, acceptor.clone(), BEYOND, 8);
        // A TLS 1.2 client learns of the refusal in the handshake.
        let client = || support::trusting(only(TLSv1_2), &id).identity(own.clone());
        let mut open = connect(server.addr, client()).unwrap();
        assert!(ask(&mut open).contains("certs=1"));

        let now = acceptor.snapshot();
        let auth = now.config().client_auth().unwrap().clone().crls(crls(&[2]));
        let next = now.config().to_builder().client_auth(auth);
        let next = next.build().unwrap();
        acceptor.replace(&now, &next).unwrap();
        assert!(ask(&mut open).contains("certs=1"));
        let error = connect(server.addr, client()).err().unwrap();
        assert_eq!(
            straumr_tls::tls::Error::of(&error).and_then(straumr_tls::tls::Error::peer_alert),
            Some(straumr_tls::tls::AlertDescription::CertificateRevoked),
            "{kind:?}: {error:?}"
        );
        server.finish();
    }
}

use straumr_pki::issue::{Issuer, Profile};
