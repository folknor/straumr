//! The key of an ML-DSA root keeps its expanded matrix from the first signature that it
//! verifies, for every later path and for every copy of the store. Counted by a per-thread
//! counting allocator, since nothing else shows it.
//!
//! ML-DSA-65, where the matrix alone takes 16 KiB or more, and only a verification that
//! expands it in parts takes 8 KiB at once.

use straumr_base::entropy::OsRng;
use straumr_crypto::keys::AnyPublicKey;
use straumr_crypto::mldsa::{MlDsaPrivateKey, ParameterSet, VerifyError};
use straumr_crypto::signature::{self, Signature, SignatureAlgorithm};
use straumr_pki::issue::{Issuer, Profile};
use straumr_pki::signature_registry::{AlgorithmId, SignaturePolicy};
use straumr_pki::x509::{CertSigner, Certificate, DeclaredRole, DistinguishedName, Time, Validity};
use straumr_pki::{Admission, CertificatePolicy, CertificateReason, RootCertStore};
use straumr_test_support::{Counting, FIXTURE, Measured, UnixValidity, measure};

#[global_allocator]
static GLOBAL: Counting = Counting;

const MATRIX: i128 = 30 * 1024;

fn validity() -> Validity {
    let [from, until] = [FIXTURE.from(), FIXTURE.until()].map(Time::from_unix);
    Validity::new(from, until).unwrap()
}

fn root(key: &MlDsaPrivateKey) -> Certificate {
    let signer = CertSigner::MlDsa(key);
    let role = DeclaredRole::Ca { path_len: None };
    let name = DistinguishedName::common_name("root");
    let (public, valid) = (signer.public_key(), validity());
    let profile = Profile::new(&name, &public, &valid, 1, role);
    Issuer::self_signed(signer, profile).unwrap()
}

/// Whether the path is good, and what the check allocated. What it returned is gone again.
fn check(policy: &CertificatePolicy, leaf: &[u8]) -> (bool, Measured) {
    let (chain, now) = ([leaf.to_vec()], Time::from_unix(UnixValidity::CHECK_AT));
    measure(|| match policy.verify_server_path(&chain, &now) {
        Ok(_) => true,
        Err(refusal) => {
            let reason = refusal.reason();
            assert!(
                matches!(reason, CertificateReason::InvalidSignature(_)),
                "{reason:?}"
            );
            false
        }
    })
}

/// What is refused by its form costs no matrix, also where one would be kept.
#[test]
fn a_signature_of_the_wrong_form_expands_no_matrix() {
    let set = ParameterSet::MlDsa65;
    let key = MlDsaPrivateKey::from_seed(set, &[1; 32]);
    let public = AnyPublicKey::MlDsa(key.public_key().clone()).for_reuse();
    let pair = SignatureAlgorithm::MlDsa(set).with_key(&public).unwrap();
    let good = key.try_sign(&mut OsRng, b"message").unwrap().into_bytes();
    // Zeros in the response, between the commitment and the hints, are out of its range.
    let mut range = good.clone();
    range[48..][..5 * 640].fill(0);
    // The hints end with how many there are up to each row, 55 at most.
    let mut hints = good.clone();
    *hints.last_mut().unwrap() = 56;
    let verify = |bytes| measure(|| pair.verify(b"message", Signature(bytes)));
    for (bytes, error) in [
        (&good[1..], VerifyError::MalformedSignature),
        (&hints[..], VerifyError::MalformedSignature),
        (&range[..], VerifyError::Verification),
    ] {
        let (result, measured) = verify(bytes);
        assert_eq!(result, Err(signature::VerifyError::MlDsa(error)));
        assert_eq!(measured.at_least(16 * 1024), 0, "{measured:?}");
    }
    let (result, measured) = verify(&good);
    assert_eq!(result, Ok(()));
    assert_eq!(measured.at_least(16 * 1024), 1, "{measured:?}");
}

#[test]
fn an_mldsa_root_keeps_its_matrix_from_the_first_good_path() {
    let key = MlDsaPrivateKey::from_seed(ParameterSet::MlDsa65, &[1; 32]);
    let other = MlDsaPrivateKey::from_seed(ParameterSet::MlDsa65, &[2; 32]);
    let (root, other) = (root(&key), root(&other));
    let (_, subject) = Certificate::loopback_server(&validity(), &[]).unwrap();
    let issuer = Issuer::from_certificate(&root, CertSigner::MlDsa(&key)).unwrap();
    let leaf = |serial| {
        let name = DistinguishedName::common_name("leaf");
        let public = CertSigner::Ecdsa(&subject).public_key();
        let (valid, role) = (validity(), DeclaredRole::EndEntity);
        let profile = Profile::new(&name, &public, &valid, serial, role);
        issuer.issue(profile).unwrap().to_der().to_vec()
    };
    let (first, second) = (leaf(2), leaf(3));
    // The signature is at the end and begins with the commitment, which is compared last.
    let mut wrong = first.clone();
    let start = wrong.len() - ParameterSet::MlDsa65.signature_len();
    wrong[start] ^= 1;

    let mut store = RootCertStore::new();
    let (admission, added) = measure(|| store.add_der(root.to_der()).unwrap());
    assert_eq!(admission, Admission::Inserted);
    assert_eq!(added.at_least(16 * 1024), 0, "{added:?}");
    // Two stores that no longer share their anchors, before either has verified anything.
    let mut grown = store.clone();
    grown.add_der(other.to_der()).unwrap();
    let policy = |store| {
        CertificatePolicy::new(store)
            .with_signature_policy(SignaturePolicy::private().permit(AlgorithmId::MlDsa65))
            .unwrap()
    };
    let (store, grown) = (policy(store), policy(grown));

    let (good, cold) = check(&store, &wrong);
    assert!(!good);
    assert_eq!(cold.at_least(16 * 1024), 1, "{cold:?}");
    assert!(cold.net_bytes < MATRIX, "{cold:?}");

    let (good, cold) = check(&store, &first);
    assert!(good);
    assert_eq!(cold.at_least(16 * 1024), 1, "{cold:?}");
    assert!(cold.net_bytes >= MATRIX, "{cold:?}");

    for (policy, leaf) in [(&grown, &first), (&store, &second), (&grown, &second)] {
        let (good, warm) = check(policy, leaf);
        assert!(good);
        assert_eq!(warm.at_least(8 * 1024), 0, "{warm:?}");
    }

    // The last store that has the root takes the matrix with it.
    let ((), one) = measure(|| drop(store));
    assert!(-one.net_bytes < MATRIX, "{one:?}");
    let ((), last) = measure(|| drop(grown));
    assert!(-last.net_bytes >= MATRIX, "{last:?}");
}
