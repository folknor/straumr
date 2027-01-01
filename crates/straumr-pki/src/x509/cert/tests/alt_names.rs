use super::*;

/// The SAN accessors for the rfc822Name / URI / directoryName forms and
/// the presence bitmask.
#[test]
fn subject_alt_name_accessors_by_form() {
    use straumr_crypto::der::{encode_sequence, encode_tlv, tag};
    let dn = DistinguishedName::common_name("alias").with_organization("Corp");
    let cert = forge_cert_with_version_and_exts(
        2,
        &[extension::subject_alt_name(&[
            GeneralName::Dns("host.example".into()),
            GeneralName::Email("a@example.com".into()),
            GeneralName::Uri("https://example.com/".into()),
            GeneralName::DirectoryName(dn.to_name().unwrap()),
            GeneralName::Ip([10, 0, 0, 1].into()),
        ])
        .unwrap()],
    );
    assert_eq!(
        cert.subject_alt_names().unwrap(),
        vec![String::from("host.example")]
    );
    assert_eq!(
        cert.subject_alt_emails().unwrap(),
        vec![String::from("a@example.com")]
    );
    assert_eq!(
        cert.subject_alt_uris().unwrap(),
        vec![String::from("https://example.com/")]
    );
    assert_eq!(
        cert.subject_alt_directory_names().unwrap(),
        vec![dn.to_name().unwrap()]
    );
    assert_eq!(
        cert.subject_alt_name_forms().unwrap(),
        [Form::Email, Form::Dns, Form::Directory, Form::Uri, Form::Ip]
            .into_iter()
            .collect()
    );
    let san = Certificate::decode_checked(cert.to_der())
        .unwrap()
        .fields
        .san;
    assert_eq!(san.len(), 5);
    assert_eq!(san.forms, cert.subject_alt_name_forms().unwrap());
    assert_eq!(
        san.dns.iter().map(|n| n.encoded()).collect::<Vec<_>>(),
        cert.subject_alt_names().unwrap()
    );
    assert_eq!(san.ips, cert.subject_alt_ips().unwrap());
    assert_eq!(san.emails, cert.subject_alt_emails().unwrap());
    assert_eq!(san.uris, cert.subject_alt_uris().unwrap());
    let directory = cert.subject_alt_directory_names().unwrap();
    assert!(
        san.directory
            .iter()
            .map(Name::encoded)
            .eq(directory.iter().map(Name::encoded))
    );
    // No SAN at all: empty everything, zero mask.
    let bare = forge_cert_with_version_and_exts(
        2,
        &[extension::basic_constraints(
            crate::x509::DeclaredRole::EndEntity,
        )],
    );
    assert!(bare.subject_alt_emails().unwrap().is_empty());
    assert!(bare.subject_alt_uris().unwrap().is_empty());
    assert!(bare.subject_alt_directory_names().unwrap().is_empty());
    assert_eq!(
        bare.subject_alt_name_forms().unwrap(),
        GeneralNameForms::default()
    );
    // Malformed entries of each form make the accessor fail.
    let raw_san = |entries: &[alloc::vec::Vec<u8>]| Extension {
        oid: oid::SUBJECT_ALT_NAME.into(),
        critical: false,
        value: encode_sequence(&entries.concat()),
    };
    let cert = forge_cert_with_version_and_exts(
        2,
        &[raw_san(&[encode_tlv(
            straumr_crypto::der::tag::Tag::fixed::<0xA4>(),
            &encode_sequence(&[]),
        )])],
    );
    let directory = cert.subject_alt_directory_names();
    assert_eq!(
        directory,
        Err(Error::Malformed(Fault::Name(
            NameField::AltName,
            NameRule::Empty
        )))
    );
    let cert = forge_cert_with_version_and_exts(
        2,
        &[raw_san(&[encode_tlv(
            straumr_crypto::der::tag::Tag::fixed::<0x81>(),
            b"",
        )])],
    );
    assert!(matches!(
        cert.subject_alt_emails(),
        Err(Error::Malformed(Fault::AltNameBlank(TextName::Email)))
    ));
    assert!(matches!(
        Certificate::decode_checked(cert.to_der()),
        Err(Error::Malformed(Fault::AltNameBlank(TextName::Email)))
    ));
    let cert = forge_cert_with_version_and_exts(
        2,
        &[raw_san(&[encode_tlv(
            straumr_crypto::der::tag::Tag::fixed::<0x86>(),
            b"a\x00",
        )])],
    );
    assert!(matches!(
        cert.subject_alt_uris(),
        Err(Error::Malformed(Fault::AltNameText(TextName::Uri)))
    ));
    let cert = forge_cert_with_version_and_exts(
        2,
        &[raw_san(&[encode_tlv(
            straumr_crypto::der::tag::Tag::fixed::<0xA4>(),
            &encode_tlv(tag::Tag::SET, &[]),
        )])],
    );
    assert!(cert.subject_alt_directory_names().is_err());
    // ...while the other accessors on the same certificate are unaffected
    // by an entry of a different form.
    let cert = forge_cert_with_version_and_exts(
        2,
        &[raw_san(&[encode_tlv(
            straumr_crypto::der::tag::Tag::fixed::<0x81>(),
            b"",
        )])],
    );
    assert!(cert.subject_alt_names().unwrap().is_empty());
    assert_eq!(
        cert.subject_alt_name_forms().unwrap(),
        [Form::Email].into_iter().collect()
    );
}
