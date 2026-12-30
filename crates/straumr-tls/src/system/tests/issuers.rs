use super::*;

/// The issuers of the path a platform chose are judged after its verdict, in each
/// of its chains below the anchor of that one.
#[test]
fn system_judges_the_issuers_of_the_path() {
    let sha = |cert: &[u8]| straumr_crypto::hash::sha256(cert);
    let (weak, strong) = (key(), crate::test_util::p384_key(b"system issuer"));
    let der = |c: Certificate| c.to_der().to_vec();
    let usage = Ku::KEY_CERT_SIGN | Ku::CRL_SIGN;
    let weak_root = der(root("weak", &weak, true, usage));
    let strong_root = der(root("strong", &strong, true, usage));
    // Only its key matters here.
    let leaf = der(root("leaf", &weak, false, Ku::DIGITAL_SIGNATURE));
    let sent = crate::tls::CertChain::new(vec![leaf.clone(), weak_root.clone()]).unwrap();
    let name = crate::tls::ReferenceName::parse("server.example").unwrap();
    let now = wall();
    let judge = |path: &[&[&Vec<u8>]], issuers: &IssuerPolicy| {
        let path: Vec<Vec<Vec<u8>>> = path
            .iter()
            .map(|chain| chain.iter().copied().cloned().collect())
            .collect();
        super::judge(
            &server(&peer(&sent, &name, false, &[], Some(&now))),
            &PlatformPath::Machine(path),
            &crate::tls::pki::ChainRules::new(
                crate::signature_registry::SignaturePolicy::modern(),
                Some(issuers.clone()),
            )
            .unwrap(),
        )
    };
    let refused = |position: Option<usize>| {
        let refusal = CertificateError::new(Reason::P256Issuer);
        Err(VerifierError::Refused(match position {
            Some(position) => refusal.at(crate::tls::ChainIndex(position)),
            None => refusal,
        }))
    };
    let strict = IssuerPolicy::refuse_p256();
    let private = |anchor: &[u8]| IssuerPolicy::only_private_p256([crate::CertSha256(sha(anchor))]);
    let unsent = der(root("unsent", &weak, true, usage));

    // The server's own certificate, trusted as itself or not, is no issuer.
    assert_eq!(judge(&[&[&leaf]], &strict), Ok(()));
    assert_eq!(judge(&[&[&leaf, &strong_root]], &strict), Ok(()));
    let denied = super::judge(
        &server(&peer(&sent, &name, false, &[], Some(&now))),
        &PlatformPath::Machine(vec![vec![leaf.clone(), strong_root.clone()]]),
        &crate::tls::pki::ChainRules::new(
            crate::signature_registry::SignaturePolicy::empty(),
            Some(strict.clone()),
        )
        .unwrap(),
    );
    assert!(denied.is_err());
    for path in [
        &[&leaf, &weak_root][..],
        &[&leaf, &weak_root, &strong_root],
        &[&leaf, &strong_root, &weak_root],
    ] {
        assert_eq!(judge(&[path], &IssuerPolicy::accept_p256()), Ok(()));
        assert_eq!(judge(&[path], &strict), refused(Some(1)));
        assert_eq!(judge(&[path], &private(&unsent)), refused(Some(1)));
        // The last one is the anchor, and only that can be named.
        let anchor = path.last().unwrap();
        assert_eq!(judge(&[path], &private(anchor)), Ok(()));
        assert_eq!(
            judge(&[path], &private(path[1])).is_ok(),
            path[1] == *anchor
        );
    }
    assert_eq!(judge(&[&[&leaf, &unsent]], &strict), refused(None));

    // A chain that vouches for the anchor of the first has no certificate of the
    // server, and an anchor of its own.
    let two: [&[&Vec<u8>]; 2] = [&[&leaf, &strong_root], &[&unsent, &strong_root]];
    assert_eq!(judge(&two, &strict), refused(None));
    let two: [&[&Vec<u8>]; 2] = [&[&leaf, &weak_root], &[&unsent]];
    assert_eq!(judge(&two, &private(&weak_root)), refused(None));
    assert_eq!(judge(&two, &private(&unsent)), refused(Some(1)));
    let both = IssuerPolicy::only_private_p256([
        crate::CertSha256(sha(&weak_root)),
        crate::CertSha256(sha(&unsent)),
    ]);
    assert_eq!(judge(&two, &both), Ok(()));
    // Not even if it goes on with that anchor: the exemption was for the first.
    let two: [&[&Vec<u8>]; 2] = [&[&leaf, &unsent], &[&unsent, &strong_root]];
    assert_eq!(judge(&two, &private(&unsent)), refused(None));
    let both = IssuerPolicy::only_private_p256([
        crate::CertSha256(sha(&strong_root)),
        crate::CertSha256(sha(&unsent)),
    ]);
    assert_eq!(judge(&two, &both), Ok(()));

    // What cannot be read could have any key, whatever the rule for P-256 says, also
    // where it stands alone.
    let junk = vec![0x30, 0];
    let any = IssuerPolicy::accept_p256();
    for issuers in [&strict, &any, &private(&strong_root)] {
        let within: [&[&Vec<u8>]; 1] = [&[&leaf, &junk, &strong_root]];
        let alone: [&[&Vec<u8>]; 2] = [&[&leaf, &strong_root], &[&junk]];
        for path in [&within[..], &alone] {
            assert_eq!(judge(path, issuers), Err(Reason::DisallowedKey.into()));
        }
    }
    // No path at all is a fault of the platform, not of the server.
    // Nor is that of another server one.
    for path in [
        &[][..],
        &[&[][..]],
        &[&[&leaf][..], &[]],
        &[&[&weak_root, &strong_root]],
    ] {
        let said = judge(path, &any);
        assert!(
            matches!(said, Err(VerifierError::Unavailable(_))),
            "{said:?}"
        );
    }
}

#[test]
fn system_counts_all_simple_chains_together() {
    use crate::tls::PathLimit;
    use crate::tls::pki::limits::VERIFY_LIMITS;

    let pki = Pki::new();
    let leaf = pki
        .leaf(&current(), oid::ID_KP_SERVER_AUTH)
        .to_der()
        .to_vec();
    let sent = crate::tls::CertChain::new(vec![leaf.clone()]).unwrap();
    let name = crate::tls::ReferenceName::parse("server.example").unwrap();
    let now = wall();
    let judge = |second| {
        let path = PlatformPath::Machine(vec![vec![leaf.clone()], second]);
        super::judge(
            &server(&peer(&sent, &name, false, &[], Some(&now))),
            &path,
            &crate::tls::pki::ChainRules::new(
                crate::signature_registry::SignaturePolicy::modern(),
                Some(IssuerPolicy::accept_p256()),
            )
            .unwrap(),
        )
    };
    // At the boundary the issuer check still runs. One more entry or byte
    // anywhere in the path must stop it before it tries to read the keys.
    let unreadable = refused_at(Reason::DisallowedKey, None);
    let mut entries = vec![vec![0]; VERIFY_LIMITS.certificates - 1];
    assert_eq!(judge(entries.clone()), unreadable);
    entries.push(vec![0]);
    assert_eq!(
        judge(entries),
        refused_at(Reason::Limit(PathLimit::CertificateCount), None)
    );

    let mut bytes = vec![0; VERIFY_LIMITS.chain_bytes - leaf.len()];
    let chunks = |bytes: &[u8]| {
        bytes
            .chunks(VERIFY_LIMITS.certificate_bytes)
            .map(<[u8]>::to_vec)
            .collect()
    };
    assert_eq!(judge(chunks(&bytes)), unreadable);
    bytes.push(0);
    assert_eq!(
        judge(chunks(&bytes)),
        refused_at(Reason::Limit(PathLimit::ChainBytes), None)
    );
}

/// A revocation says more than the key of an issuer, wherever on the path it is.
#[test]
fn system_reports_a_revocation_before_an_issuer() {
    let pki = Pki::new();
    let leaf = pki.leaf(&current(), oid::ID_KP_SERVER_AUTH);
    let der = |c: &Certificate| c.to_der().to_vec();
    let now = wall();
    let sent = crate::tls::CertChain::new(pki.chain(&leaf)).unwrap();
    let ocsp = [
        None,
        Some(response(&now, &pki.middle, &pki.root, &pki.ca, false)),
    ];
    let name = crate::tls::ReferenceName::parse("server.example").unwrap();
    let path = PlatformPath::Machine(vec![
        vec![der(&leaf), der(&pki.middle)],
        vec![der(&pki.middle), der(&pki.root)],
    ]);
    let strict = IssuerPolicy::refuse_p256();
    let said = super::judge(
        &server(&peer(&sent, &name, false, &ocsp, Some(&now))),
        &path,
        &crate::tls::pki::ChainRules::new(
            crate::signature_registry::SignaturePolicy::modern(),
            Some(strict.clone()),
        )
        .unwrap(),
    );
    let Err(VerifierError::Refused(refusal)) = said else {
        panic!("{said:?}");
    };
    assert_eq!(refusal.reason(), &Reason::Revoked);
}

/// The rule reaches the verdict of whatever `SystemTrust` is here: the platform's
/// on Windows and macOS, the built-in one elsewhere.
#[test]
fn system_applies_the_issuer_policy() {
    let pki = Pki::new();
    let chain = pki.chain(&pki.leaf(&current(), oid::ID_KP_SERVER_AUTH));
    let ask = |issuers: &IssuerPolicy, extras: &[&Certificate]| {
        ask_under(&chain, "server.example", false, extras, issuers)
    };
    let refusal = ask(&IssuerPolicy::refuse_p256(), &[&pki.root]).unwrap_err();
    let refusal = refusal.unwrap();
    assert_eq!(refusal.reason(), &Reason::P256Issuer);
    assert_eq!(refusal.position(), Some(crate::tls::ChainIndex(1)));
    let private =
        IssuerPolicy::only_private_p256([crate::CertSha256(pki.root.sha256_thumbprint())]);
    assert_eq!(ask(&private, &[&pki.root]), Ok(()));
    // Named, and still not trusted.
    let unknown = ask(&private, &[]).unwrap_err().unwrap();
    assert_eq!(unknown.alert(), Alert::UnknownCa);
}
