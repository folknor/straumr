use super::*;

/// Both builders and readers accept exactly the cap. An intermediate
/// with one extra mapping fails during parsing, before policy evaluation.
#[test]
fn policy_extension_entry_caps() {
    use crate::x509::{Error, ParseLimit};
    use straumr_crypto::der::{Reader, encode_sequence};

    // Exercise the reader independently of the builders' entry caps.
    fn join(mut first: Extension, rest: &Extension) -> Extension {
        assert_eq!(first.oid, rest.oid);
        let a = Reader::only_sequence(&first.value).unwrap();
        let b = Reader::only_sequence(&rest.value).unwrap();
        first.value = encode_sequence(&[a.remaining(), b.remaining()].concat());
        first
    }

    const TOO_MANY_MAPPINGS: Error = Error::LimitExceeded(ParseLimit::PolicyMappings);
    let cap = ParseLimit::PolicyMappings.max();
    assert_eq!(cap, ParseLimit::CertificatePolicies.max());
    // Enough distinct policies to form one more pair than the cap.
    let policies = policy_set((cap.isqrt() + 1) as u128);
    let refs: Vec<&PolicyOid> = policies.iter().collect();
    let pairs: Vec<_> = refs
        .iter()
        .flat_map(|a| {
            refs.iter().map(move |b| extension::Mapping {
                issuer: a,
                subject: b,
            })
        })
        .take(cap + 1)
        .collect();
    assert_eq!(pairs.len(), cap + 1);
    let (allowed, extra) = pairs.split_at(cap);
    let int_exts = [
        extension::certificate_policies(&refs).unwrap(),
        join(
            extension::policy_mappings(allowed).unwrap(),
            &extension::policy_mappings(extra).unwrap(),
        ),
    ];
    let leaf_exts = [extension::certificate_policies(&refs).unwrap()];
    let chain = build_deep_chain(3, &int_exts, &leaf_exts);
    assert_eq!(
        why(verify(&roots(&[]), &chain)),
        Fault::at(
            Reason::RejectedIssuerCandidate(Reason::Malformed(Some(TOO_MANY_MAPPINGS)).into()),
            crate::ChainIndex(1)
        )
    );

    // Boundary of the parse caps, on a self-signed cert.
    let key = rsa_test_key_a();
    let name = DistinguishedName::common_name("Cap Test");
    let signer = CertSigner::Rsa(&key);
    let build = |exts: &[Extension]| {
        let cert = Certificate::fixture_with_extensions(
            &signer,
            &name,
            &name,
            &signer.public_key(),
            &validity(),
            1,
            exts,
        );
        // Issuance refuses what a strict reader does.
        let issued = Certificate::fixture_self(&signer, &name, &validity(), 1, exts);
        let read = Certificate::from_der((cert.to_der()).to_vec());
        assert_eq!(issued.err(), read.err());
        cert
    };
    let many = policy_set((cap + 1) as u128);
    let many_refs: Vec<&PolicyOid> = many.iter().collect();
    let ok = build(&[extension::certificate_policies(&many_refs[..cap]).unwrap()]);
    assert_eq!(ok.certificate_policies().unwrap().unwrap().len(), cap);
    assert_eq!(
        extension::certificate_policies(&many_refs),
        Err(Error::LimitExceeded(ParseLimit::CertificatePolicies))
    );
    let over = build(&[join(
        extension::certificate_policies(&many_refs[..cap]).unwrap(),
        &extension::certificate_policies(&many_refs[cap..]).unwrap(),
    )]);
    assert_eq!(
        over.certificate_policies().err(),
        Some(Error::LimitExceeded(ParseLimit::CertificatePolicies))
    );

    let map_pairs: Vec<_> = many_refs
        .iter()
        .map(|p| extension::Mapping {
            issuer: p,
            subject: many_refs[0],
        })
        .collect();
    let ok = build(&[extension::policy_mappings(&map_pairs[..cap]).unwrap()]);
    assert_eq!(ok.policy_mappings().unwrap().unwrap().len(), cap);
    assert_eq!(
        extension::policy_mappings(&map_pairs),
        Err(TOO_MANY_MAPPINGS)
    );
    let over = build(&[join(
        extension::policy_mappings(&map_pairs[..cap]).unwrap(),
        &extension::policy_mappings(&map_pairs[cap..]).unwrap(),
    )]);
    assert_eq!(over.policy_mappings().err(), Some(TOO_MANY_MAPPINGS));

    let duplicate = Error::Malformed(crate::x509::Fault::DuplicatePolicy);
    let repeated = vec![many_refs[0]; cap + 1];
    assert_eq!(
        extension::certificate_policies(&repeated),
        Err(duplicate.clone())
    );
    let both = build(&[join(
        extension::certificate_policies(&repeated[..1]).unwrap(),
        &extension::certificate_policies(&many_refs[..cap]).unwrap(),
    )]);
    assert_eq!(both.certificate_policies().err(), Some(duplicate));

    let forbidden = Error::Malformed(crate::x509::Fault::MappedFromAnyPolicy);
    let mut invalid = map_pairs.clone();
    invalid[0].issuer = &ANY;
    assert_eq!(extension::policy_mappings(&invalid), Err(forbidden.clone()));
    let mut first = extension::policy_mappings(&map_pairs[..1]).unwrap();
    first.value = vec![0x30, 12, 0x30, 10, 6, 4, 0x55, 0x1d, 0x20, 0, 6, 2, 42, 3];
    let both = build(&[join(
        first,
        &extension::policy_mappings(&map_pairs[..cap]).unwrap(),
    )]);
    assert_eq!(both.policy_mappings().err(), Some(forbidden));
}
