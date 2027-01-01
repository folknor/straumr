use super::*;

/// Both derivations of the master secret against RFC 5246 section 5 written out: with the
/// extension it is bound to the transcript as far as here (RFC 7627 section 4), and without to
/// nothing but the randoms.
#[test]
fn the_master_secret_is_bound_to_what_was_negotiated() {
    use straumr_crypto::hash::{Hmac, HmacKey, Sha256, sha256};
    let prf = |seed: &[u8]| {
        let mac = |data: &[u8]| {
            Hmac::<Sha256>::mac(HmacKey::new(&[7; 32]), data)
                .into_secret()
                .to_vec()
        };
        let first = mac(seed);
        let second = mac(&first[..]);
        let both = [
            &mac(&[&first[..], seed].concat())[..],
            &mac(&[&second[..], seed].concat())[..],
        ];
        both.concat()[..48].to_vec()
    };
    let suite = crate::tls::SupportedCipherSuite::EcdheEcdsaAes128GcmSha256.params();
    let suite = suite.tls12().unwrap();
    let mut transcript = Transcript::new().with_alg(suite.hash);
    transcript.update(b"as far as the ClientKeyExchange");
    let session = sha256(b"as far as the ClientKeyExchange");
    for (extended, seed) in [
        (true, [&b"extended master secret"[..], &session].concat()),
        (false, [&b"master secret"[..], &[1; 32], &[2; 32]].concat()),
    ] {
        let hello = Hello12 {
            suite,
            client_random: ClientRandom([1; 32]),
            server_random: ServerRandom([2; 32]),
            extended,
        };
        let (keys, _) = Keys12::derive(hello, Premaster::fixture(&[7; 32]), &transcript, None);
        assert_eq!(keys.master.bytes()[..], prf(&seed), "{extended}");
    }
}
