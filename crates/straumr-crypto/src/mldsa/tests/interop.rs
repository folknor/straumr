use super::*;
#[test]
fn openssl() {
    let Some(openssl) = straumr_test_support::test_peer(straumr_test_support::HostTool::OpenSsl)
    else {
        return;
    };
    let dir = Scratch::new("mldsa");
    let run = |max, args: &[&str]| openssl.checked(dir.path(), args, max);
    let msg = b"Straumr ML-DSA interop";
    let write = |file: &str, data: &[u8]| fs::write(dir.path().join(file), data).unwrap();
    write("msg", msg);
    for (set, name) in SETS
        .iter()
        .copied()
        .zip(["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"])
    {
        let generated = run(8192, &["genpkey", "-algorithm", name, "-outform", "DER"]);
        let imported = crate::keys::PrivateKeyReadOptions::new()
            .read_der_as::<MlDsaPrivateKey>(&generated)
            .unwrap();
        assert_eq!(imported.parameter_set(), set);
        for key in [
            MlDsaPrivateKey::try_generate(set, &mut drbg(b"mldsa", b"generate")).unwrap(),
            imported,
        ] {
            let pk = key.public_key();
            write("sk", &key.to_pkcs8_der());
            write("pk", &pk.to_spki_der());
            assert_eq!(
                run(
                    pk.to_spki_der().len(),
                    &[
                        "pkey", "-in", "sk", "-inform", "DER", "-pubout", "-outform", "DER"
                    ]
                ),
                pk.to_spki_der()
            );
            let args = [
                "pkeyutl", "-sign", "-rawin", "-inkey", "sk", "-keyform", "DER", "-in", "msg",
            ];
            let theirs = run(set.signature_len(), &args);
            pk.verify(msg, &MlDsaSignature::from_bytes(set, &theirs).unwrap())
                .unwrap();
            let ours = key.try_sign(&mut drbg(b"mldsa", b"sign"), msg).unwrap();
            write("sig", ours.as_bytes());
            run(
                128,
                &[
                    "pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", "pk", "-keyform", "DER",
                    "-in", "msg", "-sigfile", "sig",
                ],
            );
            for (opt, rnd) in [
                ("deterministic:1", [0; 32]),
                (
                    "hextest-entropy:0101010101010101010101010101010101010101010101010101010101010101",
                    [1; 32],
                ),
            ] {
                let sig = run(
                    set.signature_len(),
                    &[&args[..], &["-pkeyopt", opt]].concat(),
                );
                let mut rng = OneDraw(Some(rnd));
                assert_eq!(key.try_sign(&mut rng, msg).unwrap().into_bytes(), sig);
                assert!(rng.0.is_none());
            }
        }
    }
}
