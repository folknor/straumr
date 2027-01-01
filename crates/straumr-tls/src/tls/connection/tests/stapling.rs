//! OCSP responses a TLS 1.3 server staples on its issuers as well as on its
//! leaf (RFC 8446 section 4.4.2.1): which of them are judged, and how.

use super::options::*;
use super::peer::Peer;
use super::pose::Pose;
use crate::tls::refusal::expect::*;
use crate::tls::{
    CertificatePolicy, ClientTargetBuilder, Connection, DistrustList, Error, ExtensionRule,
    ExtensionType, HandshakeMessage, ProtocolFault, ProtocolVersion, RootCertStore, RootTrust,
    SigningKey,
};
use crate::x509::{
    CertSigner, Certificate, DistinguishedName, Extension, GeneralName, OcspError, Time, extension,
};
use alloc::{sync::Arc, vec, vec::Vec};
use straumr_crypto::ec::EcdsaPrivateKey;
use straumr_crypto::hash::Sha256;
use straumr_pki::issue::fixtures::ResponseData;

const V13: ProtocolVersion = ProtocolVersion::TLSv1_3;

/// Of a sound signature that somebody else made.
const WRONG_KEY: crate::x509::Error =
    crate::x509::Error::Ec(straumr_crypto::ec::VerificationFailed);

/// A certificate, its key and its name.
struct Ca {
    cert: Certificate,
    key: EcdsaPrivateKey,
    name: DistinguishedName,
}

impl Ca {
    fn root(name: &str) -> Self {
        let key = p256_key(name.as_bytes());
        let dn = DistinguishedName::common_name(name);
        let cert = Certificate::fixture_self_hosts(
            &CertSigner::Ecdsa(&key),
            &dn,
            &validity(),
            1,
            crate::x509::DeclaredRole::Ca { path_len: None },
            &[],
        )
        .unwrap();
        Self {
            cert,
            key,
            name: dn,
        }
    }
    /// A CA below this one. The same name gives the same key.
    fn ca(&self, name: &str, serial: u64) -> Self {
        self.ca_with(name, serial, &[])
    }
    fn ca_with(&self, name: &str, serial: u64, extra: &[Extension]) -> Self {
        let mut extensions = vec![extension::basic_constraints(
            crate::x509::DeclaredRole::Ca { path_len: None },
        )];
        extensions.extend_from_slice(extra);
        let key = p256_key(name.as_bytes());
        let dn = DistinguishedName::common_name(name);
        let cert = Certificate::fixture(
            &CertSigner::Ecdsa(&self.key),
            &self.name,
            Ok(straumr_pki::issue::Profile::from_extensions(
                &dn,
                &CertSigner::Ecdsa(&key).public_key(),
                &validity(),
                serial,
                &extensions,
            )),
        )
        .unwrap();
        Self {
            cert,
            key,
            name: dn,
        }
    }
    fn leaf(&self, serial: u64) -> (Certificate, SigningKey) {
        let key = p256_key(b"stapling leaf");
        let cert = Certificate::fixture(
            &CertSigner::Ecdsa(&self.key),
            &self.name,
            straumr_pki::issue::Profile::new(
                &DistinguishedName::common_name(HOST),
                &CertSigner::Ecdsa(&key).public_key(),
                &validity(),
                serial,
                crate::x509::DeclaredRole::EndEntity,
            )
            .fixture_names(&[HOST]),
        )
        .unwrap();
        (cert, SigningKey::Ecdsa(key))
    }
    fn der(&self) -> Vec<u8> {
        self.cert.to_der().to_vec()
    }
    fn says(&self, cert: &Certificate, status: Says) -> Option<Vec<u8>> {
        let from = Time::utc(2030, 1, 1, 0, 0, 0);
        let until = Some(Time::utc(2033, 1, 1, 0, 0, 0));
        let builder = match status {
            Says::Good => ResponseData::good(cert, &self.cert, from, until),
            Says::Stale => {
                let until = Some(Time::utc(2030, 2, 1, 0, 0, 0));
                ResponseData::good(cert, &self.cert, from, until)
            }
            Says::Revoked => ResponseData::revoked(cert, &self.cert, from, until, from, None),
            Says::Unknown => {
                let unknown = crate::x509::OcspCertStatus::Unknown;
                ResponseData::with_status(cert, &self.cert, from, until, unknown)
            }
        };
        let signed = builder.unwrap().sign(&CertSigner::Ecdsa(&self.key));
        Some(signed.unwrap().to_der().to_vec())
    }
}

#[derive(Clone, Copy)]
enum Says {
    Good,
    Stale,
    Revoked,
    Unknown,
}

/// A server of TLS 1.3 that sends its chain with a response on each entry that has one. Ours
/// have none but for the leaf, and refuse a certificate that is none.
struct Posed {
    chain: Vec<(Vec<u8>, Option<Vec<u8>>)>,
    key: SigningKey,
}

fn server(chain: Vec<Vec<u8>>, key: &SigningKey, mut staples: Vec<Option<Vec<u8>>>) -> Posed {
    assert!(staples.len() <= chain.len());
    staples.resize(chain.len(), None);
    Posed {
        chain: chain.into_iter().zip(staples).collect(),
        key: key.clone(),
    }
}

/// What `client` makes of it, and what it has afterwards.
fn shown_to(client: ClientTargetBuilder, server: &Posed) -> (Result<(), Error>, Connection) {
    let SigningKey::Ecdsa(key) = &server.key else {
        panic!("the server has an ECDSA key")
    };
    let leaf = self_signed(&CertSigner::Ecdsa(key), &validity());
    let honest = server_builder(V13, V13, vec![leaf], server.key.clone());
    let pose = Pose {
        chain: server.chain.clone(),
        scheme: 0x0403,
        sign: &|message| key.sign::<Sha256>(message).unwrap().to_der(),
    };
    let mut client = Connection::client(&client.build().unwrap()).unwrap();
    let result = pose.to_client(&mut client, Peer::server(honest));
    (result, client)
}

fn client(roots: &RootCertStore) -> ClientTargetBuilder {
    verifying_client(V13, V13, roots.clone())
}

/// The refusal over the response sent with `entry`.
fn unreliable(
    check: OcspCheckError,
    position: crate::tls::ChainIndex,
    entry: crate::tls::OcspIndex,
) -> Error {
    stapled(
        Reason::OcspResponse(OcspRefusal::Check(check)),
        position,
        entry,
    )
}

/// The verdict on a server of the built-in verification, which has to be that
/// of a verifier with a policy of its own too.
fn verdict(roots: &RootCertStore, server: &Posed) -> Result<(), Error> {
    let (built_in, _) = shown_to(client(roots), server);
    assert_eq!(judged(roots, server), built_in);
    built_in
}

/// The verdict of a verifier with a policy of its own, on a client that verifies
/// nothing itself. Such a client always asks for responses, so this one judges all
/// that the server has.
fn judged(roots: &RootCertStore, server: &Posed) -> Result<(), Error> {
    let delegate = Delegate::new(CertificatePolicy::new(roots.clone()));
    let unchecked = unverifying_client(V13, V13)
        .dated(now())
        .certificate_verifier(Arc::<Delegate>::clone(&delegate));
    let (result, _) = shown_to(unchecked, server);
    assert_eq!(delegate.verdict(), Some(result.clone()));
    result
}

/// A response on an intermediate of the path is held to what one on the leaf
/// is held to.
#[test]
fn a_staple_on_an_issuer_is_judged_like_one_on_the_leaf() {
    let root = Ca::root("staple root");
    let middle = root.ca("staple middle", 2);
    let (leaf, key) = middle.leaf(3);
    let roots = roots_of(&root.der());
    let chain = vec![leaf.to_der().to_vec(), middle.der()];
    let good = middle.says(&leaf, Says::Good);
    let invalid = |check| {
        Err(unreliable(
            check,
            crate::tls::ChainIndex(1),
            crate::tls::OcspIndex(1),
        ))
    };
    let unreadable = |error: OcspError| {
        Err(stapled(
            Reason::OcspResponse(OcspRefusal::Response(error)),
            crate::tls::ChainIndex(1),
            crate::tls::OcspIndex(1),
        ))
    };
    for (what, staple, expected) in [
        ("none", None, Ok(())),
        ("good", root.says(&middle.cert, Says::Good), Ok(())),
        (
            "revoked",
            root.says(&middle.cert, Says::Revoked),
            Err(stapled(
                Reason::Revoked,
                crate::tls::ChainIndex(1),
                crate::tls::OcspIndex(1),
            )),
        ),
        (
            "stale",
            root.says(&middle.cert, Says::Stale),
            invalid(OcspCheckError::Stale),
        ),
        (
            "garbage",
            Some(vec![0x30, 0]),
            unreadable(straumr_crypto::der::Error::Truncated.into()),
        ),
        (
            "no DER at all",
            Some(vec![0]),
            unreadable(
                straumr_crypto::der::Error::At {
                    position: 0,
                    expected: Some(straumr_crypto::der::tag::SEQUENCE),
                    fault: straumr_crypto::der::Fault::ReservedTag,
                }
                .into(),
            ),
        ),
        (
            "no status",
            Some(vec![0x30, 3, 0x0a, 1, 3]),
            unreadable(OcspError::Unsuccessful(
                crate::x509::OcspErrorStatus::TryLater,
            )),
        ),
        (
            "unknown",
            root.says(&middle.cert, Says::Unknown),
            Err(stapled(
                Reason::OcspResponse(OcspRefusal::StatusUnknown),
                crate::tls::ChainIndex(1),
                crate::tls::OcspIndex(1),
            )),
        ),
        (
            "of the leaf",
            good.clone(),
            invalid(OcspCheckError::ResponderId),
        ),
        (
            "by itself",
            middle.says(&middle.cert, Says::Good),
            invalid(OcspCheckError::ResponderId),
        ),
    ] {
        let server = server(chain.clone(), &key, vec![good.clone(), staple]);
        assert_eq!(verdict(&roots, &server), expected, "{what}");
    }
}

/// A response that rules out one path leaves the others, whichever comes first:
/// two CAs certified the key of the intermediate, and one took that back.
#[test]
fn a_refused_staple_leaves_another_path() {
    let (one, two) = (Ca::root("staple one"), Ca::root("staple two"));
    let (first, second) = (one.ca("staple cross", 2), two.ca("staple cross", 3));
    let (leaf, key) = first.leaf(4);
    let mut roots = roots_of(&one.der());
    roots.add_der(two.der()).unwrap();
    // Under both roots the reason, and which of the two it is about if that does
    // not depend on their order. Under the first root alone it is the first.
    let stale = Reason::OcspResponse(OcspRefusal::Check(OcspCheckError::Stale));
    let revoked = Reason::Revoked;
    for (of_first, of_second, both, only_one) in [
        (Says::Revoked, Says::Good, None, Some(&revoked)),
        (Says::Stale, Says::Good, None, Some(&stale)),
        (Says::Good, Says::Revoked, None, None),
        (
            Says::Stale,
            Says::Revoked,
            Some((&revoked, Some(1))),
            Some(&stale),
        ),
        (
            Says::Revoked,
            Says::Revoked,
            Some((&revoked, None)),
            Some(&revoked),
        ),
    ] {
        let a = (first.der(), one.says(&first.cert, of_first));
        let b = (second.der(), two.says(&second.cert, of_second));
        for (order, [x, y]) in [[&a, &b], [&b, &a]].into_iter().enumerate() {
            let chain = vec![leaf.to_der().to_vec(), x.0.clone(), y.0.clone()];
            let server = server(chain, &key, vec![None, x.1.clone(), y.1.clone()]);
            let sent_as = |which: usize| 1 + (order + which) % 2;
            let expect = |refusal: Option<(&Reason, usize)>| match refusal {
                None => Ok(()),
                Some((reason, at)) => Err(stapled(
                    reason.clone(),
                    crate::tls::ChainIndex(at),
                    crate::tls::OcspIndex(at),
                )),
            };
            // The search takes them as they came, so of two equals the first.
            let both = both.map(|(reason, which)| (reason, which.map_or(1, sent_as)));
            assert_eq!(verdict(&roots, &server), expect(both));
            // Whoever trusts one CA has one path.
            let only_one = only_one.map(|reason| (reason, sent_as(0)));
            assert_eq!(verdict(&roots_of(&one.der()), &server), expect(only_one));
        }
    }

    // What an unusable response stops is reported before what stopped a path
    // that was worse off, in either order.
    let elsewhere = extension::name_constraints(crate::x509::ConstraintSet {
        permitted: &crate::x509::Subtree::fixture_bases(&[GeneralName::Dns(
            "elsewhere.test".into(),
        )]),
        excluded: &[],
    })
    .unwrap();
    let barred = two.ca_with("staple cross", 5, &[elsewhere]);
    let a = (first.der(), one.says(&first.cert, Says::Stale));
    let b = (barred.der(), None);
    for (at, [x, y]) in [(1, [&a, &b]), (2, [&b, &a])] {
        let chain = vec![leaf.to_der().to_vec(), x.0.clone(), y.0.clone()];
        let server = server(chain, &key, vec![None, x.1.clone(), y.1.clone()]);
        assert_eq!(
            verdict(&roots, &server),
            Err(unreliable(
                OcspCheckError::Stale,
                crate::tls::ChainIndex(at),
                crate::tls::OcspIndex(at)
            ))
        );
    }
}

/// The refusal belongs to the certificate the response is about, wherever on
/// the path that is. Certificates below it are not tainted and work under
/// another issuer, and nothing more is tried below the refused one: there are
/// more paths through it than a search may complete.
#[test]
fn a_refusal_high_up_costs_only_what_is_below_it() {
    let root = Ca::root("staple high root");
    let refused = root.ca("staple high", 2);
    let fine = root.ca("staple high", 3);
    for alternatives in [1, 40] {
        let lower: Vec<_> = (0..alternatives)
            .map(|n| refused.ca("staple low", 10 + n))
            .collect();
        let (leaf, key) = lower[0].leaf(4);
        let mut chain = vec![leaf.to_der().to_vec(), refused.der()];
        let mut staples = vec![None, root.says(&refused.cert, Says::Revoked)];
        chain.extend(lower.iter().map(Ca::der));
        let roots = roots_of(&root.der());
        let alone = server(chain.clone(), &key, staples.clone());
        // Found out above the last CA, and known again at every later one.
        assert_eq!(
            verdict(&roots, &alone),
            Err(stapled(
                Reason::Revoked,
                crate::tls::ChainIndex(1),
                crate::tls::OcspIndex(1)
            ))
        );
        staples.resize(chain.len(), None);
        chain.push(fine.der());
        staples.push(root.says(&fine.cert, Says::Good));
        assert_eq!(verdict(&roots, &server(chain, &key, staples)), Ok(()));
    }
}

/// Only the path is judged, and there a certificate has every response that
/// came with it: one sent twice those of both entries, for the gravest fault.
#[test]
fn staples_belong_to_certificates_of_the_path() {
    let root = Ca::root("staple place root");
    let stranger = Ca::root("staple place stranger");
    let middle = root.ca("staple place middle", 2);
    let (leaf, key) = middle.leaf(3);
    let roots = roots_of(&root.der());
    let leaf = leaf.to_der().to_vec();
    let garbage = || Some(vec![0x30, 0]);
    for off_path in [root.der(), stranger.der(), vec![0x30, 0]] {
        let chain = vec![leaf.clone(), middle.der(), off_path];
        let server = server(chain, &key, vec![None, None, garbage()]);
        assert_eq!(verdict(&roots, &server), Ok(()));
    }
    // The path ends where trust begins.
    let chain = vec![leaf.clone(), middle.der()];
    let revoked = root.says(&middle.cert, Says::Revoked);
    let ending = server(chain, &key, vec![None, revoked.clone()]);
    assert_eq!(verdict(&roots_of(&middle.der()), &ending), Ok(()));

    let chain = vec![leaf, middle.der(), middle.der()];
    let good = root.says(&middle.cert, Says::Good);
    let stale = root.says(&middle.cert, Says::Stale);
    // Right in all but the key that signed it.
    let forged = {
        let signer = CertSigner::Ecdsa(&stranger.key);
        let response = ResponseData::good(&middle.cert, &root.cert, now(), None).unwrap();
        Some(response.sign(&signer).unwrap().to_der().to_vec())
    };
    let invalid = |check| Reason::OcspResponse(OcspRefusal::Check(check));
    for (one, other, expected) in [
        (&good, &good, Ok(())),
        (&None, &good, Ok(())),
        (&None, &revoked, Err(Reason::Revoked)),
        (&good, &revoked, Err(Reason::Revoked)),
        (&stale, &revoked, Err(Reason::Revoked)),
        (&good, &stale, Err(invalid(OcspCheckError::Stale))),
        (
            &good,
            &forged,
            Err(invalid(OcspCheckError::InvalidSignature(WRONG_KEY))),
        ),
    ] {
        for (entry, [x, y]) in [(2, [one, other]), (1, [other, one])] {
            let server = server(chain.clone(), &key, vec![None, x.clone(), y.clone()]);
            // One certificate, where it came first, and the response at fault.
            let expected = expected.clone().map_err(|reason| {
                stapled(
                    reason,
                    crate::tls::ChainIndex(1),
                    crate::tls::OcspIndex(entry),
                )
            });
            assert_eq!(verdict(&roots, &server), expected);
        }
    }
}

/// A leaf trusted as itself has no issuer that could sign a response, so a client
/// whose trust is only of that kind does not ask for one. Nor does it for a
/// certificate that is its own issuer: who has its key could vouch for it for ever. The roots
/// that count are those of the last exchange, with what was distrusted before it.
#[test]
fn a_client_with_nothing_but_pins_asks_for_no_responses() {
    let ca = Ca::root("staple pins ca");
    let (leaf, key) = ca.leaf(3);
    let der = leaf.to_der().to_vec();
    let own_key = p256_key(b"staple pins own");
    let own = self_signed(&CertSigner::Ecdsa(&own_key), &validity());
    let pins = roots_of(&der);
    let mut both = pins.clone();
    both.add_der(ca.der()).unwrap();
    // A CA that is distrusted signs nothing that counts.
    let mut by_cert = DistrustList::new();
    by_cert.add_cert_sha256(crate::CertSha256::of_der(&ca.der()));
    let mut by_key = DistrustList::new();
    by_key.add_spki_sha256(ca.cert.spki_der().fingerprint());
    let staple = ca.says(&leaf, Says::Good).unwrap();
    for v in [ProtocolVersion::TLSv1_2, V13] {
        let none = DistrustList::new;
        for (name, chain, key, roots, list, asks) in [
            ("pin", &der, key.clone(), pins.clone(), none(), false),
            (
                "no such CA",
                &der,
                key.clone(),
                both.clone(),
                by_cert.clone(),
                false,
            ),
            (
                "no such key",
                &der,
                key.clone(),
                both.clone(),
                by_key.clone(),
                false,
            ),
            (
                "self-signed",
                &own,
                SigningKey::Ecdsa(own_key.clone()),
                roots_of(&own),
                none(),
                false,
            ),
            ("ca", &der, key.clone(), roots_of(&ca.der()), none(), true),
            ("both", &der, key.clone(), both.clone(), none(), true),
        ] {
            // The client of both versions hands its hello on to the TLS 1.2 engine.
            for highest in [V13, v] {
                let server = server_builder(v, v, vec![chain.clone()], key.clone())
                    .staple(|own| own.stapled_ocsp_response(staple.clone()))
                    .build()
                    .unwrap();
                let before = crate::tls::trust::a_strangers_root();
                let trust = RootTrust::new(before).unwrap().distrust(list.clone());
                let trust = trust.with_roots(roots.clone()).unwrap();
                let client =
                    verifying_client(ProtocolVersion::TLSv1_2, highest, roots.clone()).trust(trust);
                let (result, end) = connect(client, &server);
                assert_eq!(result, Ok(()), "{name} {v:?}");
                let got = asks.then_some(&staple[..]);
                assert_eq!(
                    end.peer_ocsp_response(crate::tls::OcspIndex(0)),
                    got,
                    "{name} {v:?}"
                );
            }
        }
    }
    // A server that sends one all the same.
    let refusal = |message| {
        let status = ExtensionType::STATUS_REQUEST;
        Error::from(ProtocolFault::Extension(
            message,
            status,
            ExtensionRule::Unasked,
        ))
    };
    let unasked = server(vec![der.clone()], &key, vec![Some(staple.clone())]);
    assert_eq!(
        shown_to(client(&pins), &unasked).0,
        Err(refusal(HandshakeMessage::Certificate))
    );
    // The TLS 1.2 one answers the hello of somebody who did ask.
    let v12 = ProtocolVersion::TLSv1_2;
    let hello = |roots: &RootCertStore| {
        let config = verifying_client(v12, v12, roots.clone()).build().unwrap();
        let mut client = Connection::client(&config).unwrap();
        let hello = client.pop();
        (client, hello)
    };
    let (_, asking) = hello(&both);
    let (mut quiet, _) = hello(&pins);
    let config = server_builder(v12, v12, vec![der], key)
        .staple(|own| own.stapled_ocsp_response(staple))
        .build()
        .unwrap();
    let mut server = Connection::server(&config);
    server.feed(&asking).unwrap();
    let answer = quiet.feed(&server.pop());
    assert_eq!(answer, Err(refusal(HandshakeMessage::ServerHello)));
}

/// One that was asked for still has to satisfy (RFC 6066 section 8), so it takes a
/// path through the CA. What the CA says there is not lost to the pin.
#[test]
fn a_staple_on_a_pinned_leaf_needs_its_ca() {
    let ca = Ca::root("staple pin ca");
    let (leaf, key) = ca.leaf(3);
    let der = leaf.to_der().to_vec();
    let pin = roots_of(&der);
    let mut both = pin.clone();
    both.add_der(ca.der()).unwrap();
    let mut unrelated = pin.clone();
    unrelated.add_der(Ca::root("unrelated root").der()).unwrap();
    let SigningKey::Ecdsa(own) = &key else {
        panic!("the leaf has an ECDSA key")
    };
    let by_itself = ResponseData::good(&leaf, &leaf, now(), None)
        .unwrap()
        .sign(&CertSigner::Ecdsa(own))
        .unwrap()
        .to_der()
        .to_vec();
    let nobody = || {
        let reason = Reason::OcspResponse(OcspRefusal::NoIssuer);
        Err(stapled(
            reason,
            crate::tls::ChainIndex(0),
            crate::tls::OcspIndex(0),
        ))
    };
    // The same server sends its response only when asked. Adding the
    // unrelated root changes the request before the leaf is known.
    for version in [ProtocolVersion::TLSv1_2, V13] {
        let staple = ca.says(&leaf, Says::Good).unwrap();
        let server = server_builder(version, version, vec![der.clone()], key.clone())
            .staple(|own| own.stapled_ocsp_response(staple))
            .build()
            .unwrap();
        for (roots, expected) in [(&pin, Ok(())), (&unrelated, nobody())] {
            let client = verifying_client(version, version, roots.clone());
            assert_eq!(connect(client, &server).0, expected, "{version:?}");
        }
    }
    let unusable = |error| {
        let reason = Reason::OcspResponse(OcspRefusal::Response(error));
        Err(stapled(
            reason,
            crate::tls::ChainIndex(0),
            crate::tls::OcspIndex(0),
        ))
    };
    for (staple, pinned, through_ca) in [
        (None, Ok(()), Ok(())),
        (ca.says(&leaf, Says::Good), nobody(), Ok(())),
        (
            ca.says(&leaf, Says::Revoked),
            nobody(),
            Err(stapled(
                Reason::Revoked,
                crate::tls::ChainIndex(0),
                crate::tls::OcspIndex(0),
            )),
        ),
        // Both paths fail over it. The one through the CA is tried first.
        (
            Some(by_itself),
            nobody(),
            Err(unreliable(
                OcspCheckError::ResponderId,
                crate::tls::ChainIndex(0),
                crate::tls::OcspIndex(0),
            )),
        ),
        // Nor is it the pin's affair that there is nothing to judge.
        (
            Some(vec![0x30, 0]),
            nobody(),
            unusable(straumr_crypto::der::Error::Truncated.into()),
        ),
        (
            Some(vec![0x30, 3, 0x0a, 1, 3]),
            nobody(),
            unusable(OcspError::Unsuccessful(
                crate::x509::OcspErrorStatus::TryLater,
            )),
        ),
    ] {
        let server = server(vec![der.clone()], &key, vec![staple]);
        assert_eq!(judged(&pin, &server), pinned);
        // An unrelated issuer causes the built-in client to ask too,
        // but gives it no way to authenticate this leaf's response.
        assert_eq!(verdict(&unrelated, &server), pinned);
        assert_eq!(verdict(&both, &server), through_ca);
    }

    // The pin is tried before a path through an intermediate, and failing it
    // is not the end.
    let root = Ca::root("staple pin root");
    let middle = root.ca("staple pin middle", 2);
    let (leaf, key) = middle.leaf(3);
    let der = leaf.to_der().to_vec();
    let pin = roots_of(&der);
    let mut both = pin.clone();
    both.add_der(root.der()).unwrap();
    for (says, through_ca) in [
        (Says::Good, Ok(())),
        (
            Says::Revoked,
            Err(stapled(
                Reason::Revoked,
                crate::tls::ChainIndex(0),
                crate::tls::OcspIndex(0),
            )),
        ),
        // Two faults of one rank, of which the first stays.
        (Says::Stale, nobody()),
    ] {
        let staples = vec![middle.says(&leaf, says)];
        let server = server(vec![der.clone(), middle.der()], &key, staples);
        assert_eq!(judged(&pin, &server), nobody());
        assert_eq!(verdict(&both, &server), through_ca);
    }
}

/// A responder certificate of `ca`.
fn responder(ca: &Ca, name: &str, key: &EcdsaPrivateKey, serial: u64) -> Certificate {
    Certificate::fixture(
        &CertSigner::Ecdsa(&ca.key),
        &ca.name,
        Ok(straumr_pki::issue::Profile::from_extensions(
            &DistinguishedName::common_name(name),
            &CertSigner::Ecdsa(key).public_key(),
            &validity(),
            serial,
            &[
                extension::basic_constraints(crate::x509::DeclaredRole::EndEntity),
                extension::extended_key_usage(&[crate::x509::oid::ID_KP_OCSP_SIGNING]).unwrap(),
            ],
        )),
    )
    .unwrap()
}

/// Whoever is told that a signature does not verify hears what the verification found, such as
/// that it is no DER: of a certificate, of a response and of the responder's certificate.
#[test]
fn a_signature_that_does_not_verify_says_why() {
    use crate::x509::Error as X509;
    use straumr_crypto::der::{Reader, encode_bit_string, encode_sequence};
    type Sign<'a> = &'a dyn Fn(&[u8]) -> Vec<u8>;
    let ca = Ca::root("staple cause ca");
    let stranger = p256_key(b"staple cause stranger");
    let (leaf, key) = ca.leaf(3);
    let responder_key = p256_key(b"staple cause responder");
    let delegate = responder(&ca, "responder", &responder_key, 10);
    let roots = roots_of(&ca.der());
    // The certificate with another signature on it.
    let signed_again = |cert: &Certificate, sign: Sign<'_>| {
        let mut fields = Reader::only_sequence(cert.to_der()).unwrap();
        let tbs = fields.read_element().unwrap().encoded();
        let algorithm = fields.read_element().unwrap().encoded();
        let signature = encode_bit_string(&sign(tbs));
        encode_sequence(&[tbs, algorithm, &signature].concat())
    };
    let good = || ResponseData::good(&leaf, &ca.cert, now(), None).unwrap();
    let null = |_: &[u8]| vec![5, 0];
    let forged = |tbs: &[u8]| CertSigner::Ecdsa(&stranger).sign(tbs).unwrap();
    let ways: [Sign<'_>; 2] = [&null, &forged];
    for (sign, malformed) in ways.into_iter().zip([true, false]) {
        // What a caller hears of the certificate alone is what path validation has to say.
        let odd_leaf = signed_again(&leaf, sign);
        let direct = Certificate::from_der(odd_leaf.clone()).unwrap();
        let direct = direct.verify_signature_with(&CertSigner::Ecdsa(&ca.key).public_key());
        let cause = direct.unwrap_err();
        assert_eq!(cause == WRONG_KEY, !malformed);
        assert_eq!(
            matches!(
                cause,
                X509::EcSignature(straumr_crypto::ec::SignatureError::Der(_))
            ),
            malformed
        );

        let odd_response = good()
            .prepare(CertSigner::Ecdsa(&ca.key).algorithm())
            .unwrap();
        let signature = sign(odd_response.tbs());
        let odd_response = odd_response.finish(&signature).unwrap();
        let odd_delegate = good()
            .delegated_responder_cert(signed_again(&delegate, sign))
            .sign(&CertSigner::Ecdsa(&responder_key))
            .unwrap();
        assert_eq!(
            odd_response
                .check_for_cert(&leaf, &ca.cert, &now())
                .map(crate::tls::VerifiedStaple::into_status),
            Err(OcspCheckError::InvalidSignature(cause.clone()))
        );
        assert_eq!(
            odd_delegate
                .check_for_cert(&leaf, &ca.cert, &now())
                .map(crate::tls::VerifiedStaple::into_status),
            Err(OcspCheckError::ResponderSignature(cause.clone()))
        );
        let staple = |response: crate::x509::OcspResponse| Some(response.to_der().to_vec());
        let sound = leaf.to_der().to_vec();
        for (chain, staple, expected) in [
            (
                odd_leaf,
                None,
                refused(Reason::InvalidSignature(Some(cause.clone()))),
            ),
            (
                sound.clone(),
                staple(odd_response),
                unreliable(
                    OcspCheckError::InvalidSignature(cause.clone()),
                    crate::tls::ChainIndex(0),
                    crate::tls::OcspIndex(0),
                ),
            ),
            (
                sound,
                staple(odd_delegate),
                unreliable(
                    OcspCheckError::ResponderSignature(cause.clone()),
                    crate::tls::ChainIndex(0),
                    crate::tls::OcspIndex(0),
                ),
            ),
        ] {
            let server = server(vec![chain], &key, vec![staple]);
            let error = verdict(&roots, &server).unwrap_err();
            assert_eq!(error, expected);
            // The cause is at the end of what is printed, whichever of the two it is.
            let said = alloc::format!("{}", crate::WithCauses(&error));
            let cause = alloc::format!("{}", crate::WithCauses(&cause));
            assert!(said.ends_with(&cause), "{said}");
        }
    }
}

/// The response names its signer (RFC 6960 section 4.2.2.3), by its name or by its
/// key. It is looked for wherever it stands, and where several answer to the name,
/// as a renewed responder and its predecessor do, one that holds is enough.
#[test]
fn a_response_is_judged_by_whoever_it_names() {
    let ca = Ca::root("staple named ca");
    let (leaf, key) = ca.leaf(3);
    let (old_key, new_key) = (p256_key(b"responder old"), p256_key(b"responder new"));
    let old = responder(&ca, "responder", &old_key, 10);
    let new = responder(&ca, "responder", &new_key, 11);
    // The same key again. Lists revoke the one below.
    let again = responder(&ca, "responder", &new_key, 12);
    let other = responder(&ca, "somebody", &old_key, 13);
    let der = |cert: &Certificate| cert.to_der().to_vec();
    let mut crls = crate::tls::CrlStore::new();
    let mut list = straumr_pki::issue::fixtures::CrlFixture::new(
        &ca.name,
        1.into(),
        now(),
        Time::utc(2099, 1, 1, 0, 0, 0),
    )
    .unwrap();
    list.revoke(
        crate::x509::SerialNumber::from_magnitude(&[11]),
        now(),
        None,
    );
    crls.add(list.sign(&CertSigner::Ecdsa(&ca.key)).unwrap())
        .unwrap();
    let roots = roots_of(&ca.der());
    let refused = |check| {
        Err(unreliable(
            check,
            crate::tls::ChainIndex(0),
            crate::tls::OcspIndex(0),
        ))
    };
    let revoked = || {
        let reason = OcspRefusal::Responder(Reason::Revoked.into());
        Err(stapled(
            Reason::OcspResponse(reason),
            crate::tls::ChainIndex(0),
            crate::tls::OcspIndex(0),
        ))
    };
    let good = || ResponseData::good(&leaf, &ca.cert, now(), None).unwrap();
    for (what, builder, signer, unlisted, listed) in [
        (
            "by key",
            good().delegated_responder_cert(der(&new)),
            &new_key,
            Ok(()),
            revoked(),
        ),
        (
            "by name, the predecessor first",
            good()
                .delegated_responder_cert(der(&new))
                .responder_id_by_name()
                .embed(der(&old))
                .embed(der(&other))
                .embed(vec![0x30, 0]),
            &new_key,
            Ok(()),
            revoked(),
        ),
        (
            "one of two is revoked",
            good()
                .delegated_responder_cert(der(&again))
                .embed(der(&new)),
            &new_key,
            Ok(()),
            Ok(()),
        ),
        (
            "signed by somebody else",
            good().delegated_responder_cert(der(&new)),
            &old_key,
            refused(OcspCheckError::InvalidSignature(WRONG_KEY)),
            refused(OcspCheckError::InvalidSignature(WRONG_KEY)),
        ),
        (
            "embedded and not named",
            good().embed(der(&new)),
            &new_key,
            refused(OcspCheckError::InvalidSignature(WRONG_KEY)),
            refused(OcspCheckError::InvalidSignature(WRONG_KEY)),
        ),
    ] {
        let response = builder.sign(&CertSigner::Ecdsa(signer)).unwrap();
        assert_eq!(
            response
                .check_for_cert(&leaf, &ca.cert, &now())
                .map(crate::tls::VerifiedStaple::into_status)
                .is_ok(),
            unlisted.is_ok(),
            "{what}"
        );
        let staple = Some(response.to_der().to_vec());
        let server = server(vec![der(&leaf)], &key, vec![staple]);
        assert_eq!(verdict(&roots, &server), unlisted, "{what}");
        let with_lists = client(&roots).crls(crls.clone());
        assert_eq!(shown_to(with_lists, &server).0, listed, "{what}");
    }

    // Named by neither, whoever signed it.
    let stranger = Ca::root("staple named stranger");
    let named = ResponseData::good(&leaf, &stranger.cert, now(), None).unwrap();
    for builder in [named.clone(), named.responder_id_by_name()] {
        let response = builder.sign(&CertSigner::Ecdsa(&ca.key)).unwrap();
        let staple = Some(response.to_der().to_vec());
        let server = server(vec![der(&leaf)], &key, vec![staple]);
        assert_eq!(
            verdict(&roots, &server),
            refused(OcspCheckError::ResponderId)
        );
    }
}

/// A response without nextUpdate counts for a day, the last second included. That
/// goes for a revocation too, which can be lifted, and refuses for its age.
#[test]
fn a_response_without_an_end_counts_for_a_day() {
    let ca = Ca::root("staple endless ca");
    let (leaf, key) = ca.leaf(3);
    let roots = roots_of(&ca.der());
    let from = Time::utc(2030, 6, 1, 0, 0, 0);
    let aged = || {
        Err(unreliable(
            OcspCheckError::MaxAgeExceeded,
            crate::tls::ChainIndex(0),
            crate::tls::OcspIndex(0),
        ))
    };
    let day = Time::utc(2030, 6, 2, 0, 0, 0);
    let later = Time::utc(2030, 6, 2, 0, 0, 1);
    let good = ResponseData::good(&leaf, &ca.cert, from, None);
    let revoked = ResponseData::revoked(&leaf, &ca.cert, from, None, from, None);
    for (response, fresh) in [
        (good, Ok(())),
        (
            revoked,
            Err(stapled(
                Reason::Revoked,
                crate::tls::ChainIndex(0),
                crate::tls::OcspIndex(0),
            )),
        ),
    ] {
        let signed = response.unwrap().sign(&CertSigner::Ecdsa(&ca.key)).unwrap();
        let staples = vec![Some(signed.to_der().to_vec())];
        let server = server(vec![leaf.to_der().to_vec()], &key, staples);
        for (time, expected) in [(&from, &fresh), (&day, &fresh), (&later, &aged())] {
            let client = client(&roots).dated(*time);
            assert_eq!(shown_to(client, &server).0, *expected, "{time:?}");
        }
    }
}

/// The client keeps every response, judged or not, by its position in the
/// chain. A response on a certificate above the anchor decides nothing.
#[test]
fn staples_on_issuers_are_kept_and_judged_below_the_anchor() {
    let root = Ca::root("staple issuer root");
    let middle = root.ca("staple issuer middle", 2);
    let (leaf, key) = middle.leaf(3);
    let chain = vec![leaf.to_der().to_vec(), middle.der()];
    let (whole, short) = (roots_of(&root.der()), roots_of(&middle.der()));
    for (says, accepted) in [(Says::Good, true), (Says::Revoked, false)] {
        let staple = root.says(&middle.cert, says);
        let server = server(chain.clone(), &key, vec![None, staple.clone()]);
        let (result, end) = shown_to(client(&short), &server);
        assert_eq!(result, Ok(()));
        assert_eq!(end.peer_ocsp_response(crate::tls::OcspIndex(0)), None);
        assert_eq!(
            end.peer_ocsp_response(crate::tls::OcspIndex(1)),
            staple.as_deref()
        );
        assert_eq!(end.peer_ocsp_response(crate::tls::OcspIndex(2)), None);
        assert_eq!(shown_to(client(&whole), &server).0.is_ok(), accepted);
    }
}

/// The certificate of `ca` with its key written as a compressed point, signed
/// again by `issuer`.
fn compressed(issuer: &Ca, ca: &Ca) -> Certificate {
    use straumr_crypto::der::{Reader, encode_bit_string, encode_sequence};
    let mut outer = Reader::new(ca.cert.to_der());
    let mut outer = outer.read_sequence().unwrap();
    let mut fields = outer.read_sequence().unwrap();
    let algorithm = outer.read_element().unwrap().encoded();
    let spki = ca.cert.spki_der().as_bytes();
    let mut parts = Reader::new(spki);
    let key_type = parts
        .read_sequence()
        .unwrap()
        .read_element()
        .unwrap()
        .encoded();
    let point = ca.key.public_key().to_sec1();
    let mut short = vec![2 | (point[64] & 1)];
    short.extend_from_slice(&point[1..33]);
    let spelled = encode_sequence(&[key_type, &encode_bit_string(&short)].concat());
    let mut tbs = Vec::new();
    while !fields.is_empty() {
        let field = fields.read_element().unwrap().encoded();
        tbs.extend_from_slice(if field == spki { &spelled } else { field });
    }
    let tbs = encode_sequence(&tbs);
    let signature = CertSigner::Ecdsa(&issuer.key).sign(&tbs).unwrap();
    let der = encode_sequence(&[&tbs, algorithm, &encode_bit_string(&signature)].concat());
    Certificate::from_der(der.clone()).unwrap()
}

/// Two certificates for one key can spell it differently. Either verifies the
/// leaf, but a response names its issuer by the hash of one spelling, so it is
/// for the path through that one. What was learnt about its signature on the
/// way to the other holds there too, and is not paid for again.
#[test]
fn a_staple_finds_the_issuer_whose_key_is_spelled_its_way() {
    let root = Ca::root("staple spelling root");
    let plain = root.ca("staple spelling", 2);
    let short = Ca {
        cert: compressed(&root, &plain),
        key: plain.key.clone(),
        name: plain.name.clone(),
    };
    assert_ne!(plain.cert.spki_der(), short.cert.spki_der());
    let (leaf, key) = plain.leaf(3);
    let der = leaf.to_der().to_vec();
    let roots = roots_of(&root.der());
    for (by, other) in [(&plain, &short), (&short, &plain)] {
        let staple = by.says(&leaf, Says::Good);
        for (issuers, expected) in [
            (vec![by], Ok(())),
            (
                vec![other],
                Err(unreliable(
                    OcspCheckError::ResponderId,
                    crate::tls::ChainIndex(0),
                    crate::tls::OcspIndex(0),
                )),
            ),
            (vec![by, other], Ok(())),
            (vec![other, by], Ok(())),
        ] {
            let mut chain = vec![der.clone()];
            chain.extend(issuers.iter().map(|ca| ca.der()));
            let server = server(chain, &key, vec![staple.clone()]);
            assert_eq!(verdict(&roots, &server), expected);
        }
    }

    // Three certificates and the response, and lists for all the rest. By name the
    // response is about both spellings, and its signature is checked once.
    // Identical lists count once, so each needs a number of its own.
    let clean = |number: u64| {
        let list = straumr_pki::issue::fixtures::CrlFixture::new(
            &root.name,
            number.into(),
            now(),
            Time::utc(2099, 1, 1, 0, 0, 0),
        )
        .unwrap();
        list.sign(&CertSigner::Ecdsa(&root.key)).unwrap()
    };
    let chain = vec![der, short.der(), plain.der()];
    let by_name = ResponseData::good(&leaf, &plain.cert, now(), None)
        .unwrap()
        .responder_id_by_name()
        .sign(&CertSigner::Ecdsa(&plain.key))
        .unwrap();
    let server = server(chain, &key, vec![Some(by_name.to_der().to_vec())]);
    let allowance = straumr_pki::MAX_SIGNATURE_CHECKS;
    for (lists, expected) in [
        (allowance - 4, Ok(())),
        (
            allowance - 3,
            Err(refused(Reason::Limit(PathLimit::Signatures))),
        ),
    ] {
        let mut crls = crate::tls::CrlStore::new();
        for number in 0..lists {
            crls.add(clean(u64::try_from(number).unwrap())).unwrap();
        }
        assert_eq!(shown_to(client(&roots).crls(crls), &server).0, expected);
    }
}
