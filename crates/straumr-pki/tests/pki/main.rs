use straumr_pki::issue::{Issuer, Profile};
use straumr_pki::{
    CertificatePolicy, ReferenceName,
    x509::{
        CertSigner, Certificate, DistinguishedName as Name, KeyUsageBits as Ku,
        extension::extended_key_usage, oid,
    },
};
use straumr_test_pki::{Graph, now, rng, validity};

#[cfg(any(feature = "native-roots", feature = "system-trust"))]
mod installed;
mod signing;

#[test]
fn pki_chain_policy() {
    let graph = Graph::fixture();
    for row in graph.differential_rows() {
        row.check(&graph);
    }
}

#[test]
fn pki_alternate_paths_and_mutations() {
    let g = Graph::fixture();
    let policy = CertificatePolicy::new(g.roots());
    let good = g
        .intermediate(true, Some(Ku::KEY_CERT_SIGN), vec![])
        .to_der()
        .to_vec();
    let wrong = g
        .intermediate(
            true,
            Some(Ku::KEY_CERT_SIGN),
            vec![extended_key_usage(&[oid::ID_KP_CLIENT_AUTH]).unwrap()],
        )
        .to_der()
        .to_vec();
    let host = &ReferenceName::parse("api.svc.example").unwrap();
    let leaf = g.leaf.to_der().to_vec();
    let loop_ca = Issuer::self_signed(
        CertSigner::Ecdsa(&g.issuer),
        Profile::new(
            &Name::common_name("Issuer"),
            &CertSigner::Ecdsa(&g.issuer).public_key(),
            &validity(),
            5,
            straumr_pki::x509::DeclaredRole::Ca { path_len: None },
        ),
    )
    .unwrap()
    .to_der()
    .to_vec();
    for mut tail in [vec![wrong.clone(), loop_ca.clone()], vec![loop_ca, wrong]] {
        tail.insert(0, leaf.clone());
        assert!(policy.verify_server_chain(&tail, host, &now()).is_err());
        tail.push(good.clone());
        tail.push(vec![0x30, 0]);
        policy.verify_server_chain(&tail, host, &now()).unwrap();
    }
    let mut chain = [leaf.clone(), good];
    // One random bit in a signed certificate. Any accepted mutation would
    // need the original signature to authenticate the changed encoding.
    let mut random = [0u8; 1024];
    straumr_test_base::random::Stream::seeded(0x504b_4921).fill(&mut random);
    for (case, bytes) in random.as_chunks::<4>().0.iter().enumerate() {
        let n = u32::from_le_bytes(*bytes) as usize;
        let index = n % leaf.len();
        let bit = (n >> 20) % 8;
        chain[0][index] ^= 1 << bit;
        assert!(
            policy.verify_server_chain(&chain, host, &now()).is_err(),
            "case {case}, byte {index}, bit {bit}"
        );
        chain[0][index] = leaf[index];
        assert!(Certificate::from_der(leaf[..index].to_vec()).is_err());
        drop(Certificate::from_der(random[..n % random.len()].to_vec()));
    }
}
