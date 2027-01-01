//! The same bytes at the boundary of each certificate view.
use super::*;
use crate::x509::CertSigner;

#[test]
fn critical_values_survive_assembly_and_inspection() {
    let key = straumr_test_crypto::p384_key(b"views");
    let signer = CertSigner::Ecdsa(&key);
    let public = signer.public_key();
    let dates = validity();
    let issuer = DistinguishedName::common_name("issuer");
    let subject = DistinguishedName::common_name("one").with_organizational_unit("two");
    for (id, value, readable) in [
        (straumr_crypto::oid!(1, 2, 3, 4), alloc::vec![5, 0], true),
        // A registeredID within a SAN is readable but needs a relying party
        // that understands the form when the extension is critical.
        (
            oid::SUBJECT_ALT_NAME,
            alloc::vec![0x30, 5, 0x88, 3, 0x2b, 6, 1],
            true,
        ),
        (oid::BASIC_CONSTRAINTS, alloc::vec![5, 0], false),
    ] {
        let extensions = [Extension {
            oid: id.into(),
            critical: true,
            value,
        }];
        let local = Certificate::fixture(
            &signer,
            &issuer,
            Ok(crate::issue::Profile::from_extensions(
                &subject,
                &public,
                &dates,
                7,
                &extensions,
            )),
        );
        let prepared = Certificate::fixture_tbs(
            signer.algorithm(),
            &issuer,
            Ok(crate::issue::Profile::from_extensions(
                &subject,
                &public,
                &dates,
                7,
                &extensions,
            )),
        );
        let assembled = if readable {
            let prepared = prepared.unwrap();
            let signature = signer.sign(prepared.tbs()).unwrap();
            let assembled = prepared.finish(&signature).unwrap();
            assert_eq!(assembled, local.unwrap());
            crate::x509::CertificateInspection::from_der(assembled.to_der().to_vec()).unwrap()
        } else {
            let error = local.unwrap_err();
            assert_eq!(prepared.err(), Some(error.clone()));
            // Keep testing inspection of malformed input independently of issuance.
            let cert = Certificate::fixture_with_extensions(
                &signer,
                &issuer,
                &subject,
                &public,
                &dates,
                7,
                &extensions,
            );
            assert_eq!(
                Certificate::from_der((cert.to_der()).to_vec()).unwrap_err(),
                error
            );
            cert
        };
        let der = assembled.to_der();
        #[cfg(feature = "system-trust")]
        {
            let parts = crate::system::partial::Parts::of(der).unwrap();
            assert!(parts.algorithm().is_some());
            assert!(parts.serial().is_some());
        }
        assert_eq!(assembled.subject().unwrap(), subject.to_name().unwrap());
        assert_eq!(assembled.extensions().unwrap(), extensions);
        assembled.check_well_formed().unwrap();
        let strict = Certificate::decode_checked(der);
        assert_eq!(strict.is_ok(), readable);
        assert_eq!(Certificate::from_der((der).to_vec()).is_ok(), readable);
        if readable {
            let parsed = strict.unwrap();
            assert_eq!(parsed.fields.critical.len(), 1);
            assert_eq!(parsed.fields.critical[0].kind.oid(), id);
            assert_eq!(parsed.fields.common_names, ["one"]);
            // OU and CN have the same encoded width. This only changes the
            // attribute type. Signature verification must see the edit.
            let mut changed = der.to_vec();
            let at = changed
                .windows(5)
                .position(|b| b == [6, 3, 0x55, 4, 11])
                .unwrap();
            changed[at + 4] = 3;
            let parsed = Certificate::decode_checked(&changed).unwrap();
            let mut names = parsed.fields.common_names.clone();
            names.sort();
            assert_eq!(names, ["one", "two"]);
            assert!(parsed.fields.verify_signature_with(&public).is_err());
        }
    }
}
