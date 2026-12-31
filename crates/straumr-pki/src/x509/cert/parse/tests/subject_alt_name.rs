use super::*;

/// Builds a synthetic `SubjectAltName` extension body (the bytes that
/// would sit inside the OCTET STRING wrapper of the v3 extension)
/// containing a single dNSName entry with the supplied raw bytes.
fn san_with_dns(value: &[u8]) -> alloc::vec::Vec<u8> {
    // GeneralName CHOICE [2] IMPLICIT IA5String  →  context tag 0x82.
    let mut entry = alloc::vec![0x82u8];
    // single-byte length (every test value is short).
    assert!(value.len() < 128, "test helper assumes short value");
    entry.push(u8::try_from(value.len()).unwrap());
    entry.extend_from_slice(value);
    // Wrap in SEQUENCE.
    let mut seq = alloc::vec![0x30u8, u8::try_from(entry.len()).unwrap()];
    seq.extend_from_slice(&entry);
    seq
}

#[test]
fn san_dns_parser_rejects_embedded_nul() {
    let der = san_with_dns(b"victim.example\x00attacker.example");
    assert!(parse_general_names(&der).is_err());
}

#[test]
fn san_dns_parser_rejects_control_characters() {
    for bad in [
        b"victim.example\nattacker.example".as_slice(),
        b"victim.example\rinjection".as_slice(),
        b"victim.example\x01ctrl".as_slice(),
        b"victim.example\x7fdel".as_slice(),
    ] {
        let der = san_with_dns(bad);
        assert!(parse_general_names(&der).is_err(), "should reject {bad:?}");
    }
}

#[test]
fn san_dns_parser_rejects_empty_entry() {
    let der = san_with_dns(b"");
    assert!(parse_general_names(&der).is_err());
}

#[test]
fn san_dns_parser_rejects_ipv4_literal() {
    for bad in [
        b"10.0.0.1".as_slice(),
        b"127.0.0.1".as_slice(),
        b"255.255.255.255".as_slice(),
        b"0.0.0.0".as_slice(),
    ] {
        let der = san_with_dns(bad);
        assert!(parse_general_names(&der).is_err(), "should reject {bad:?}");
    }
}

/// Regression: every IPv4 spelling `inet_aton` accepts (short forms, a
/// bare 32-bit number, hex, octal) is IP-shaped, not only the strict
/// dotted quad - such a dNSName reached an IP while dodging iPAddress
/// name constraints. Empty labels are refused too (`victim.com..`
/// escaped an excluded `victim.com`).
#[test]
fn san_dns_parser_rejects_inet_aton_forms_and_empty_labels() {
    for bad in [
        b"10.1".as_slice(),
        b"127.1".as_slice(),
        b"2130706433".as_slice(),
        b"0x7f.1".as_slice(),
        b"0x7f000001".as_slice(),
        b"0X7F000001".as_slice(),
        b"017700000001".as_slice(),
        b"10.0.0.1.".as_slice(),
        b"1.2.3.4.5".as_slice(),
        b"victim.com..".as_slice(),
        b"a..victim.com".as_slice(),
        b".victim.com".as_slice(),
    ] {
        let der = san_with_dns(bad);
        assert!(parse_general_names(&der).is_err(), "should reject {bad:?}");
    }
    assert!(!crate::ident::looks_like_ip_literal("1password.com"));
    assert!(!crate::ident::looks_like_ip_literal("123.example"));
    assert!(!crate::ident::looks_like_ip_literal("example.com."));
    assert!(!crate::ident::looks_like_ip_literal("0xg"));
    assert!(!crate::ident::has_empty_dns_label("example.com."));
    assert!(crate::ident::has_empty_dns_label("example.com.."));
    assert!(crate::ident::has_empty_dns_label(""));
}

#[test]
fn san_dns_parser_rejects_ipv6_literal() {
    for bad in [
        b"::1".as_slice(),
        b"2001:db8::1".as_slice(),
        b"::ffff:10.0.0.1".as_slice(),
        b"fe80::1".as_slice(),
    ] {
        let der = san_with_dns(bad);
        assert!(parse_general_names(&der).is_err(), "should reject {bad:?}");
    }
}

#[test]
fn san_dns_parser_accepts_normal_names() {
    for ok in [
        b"example.com".as_slice(),
        b"www.example.com".as_slice(),
        b"*.example.com".as_slice(),
        b"xn--bcher-kva.example.de".as_slice(), // IDN A-label
        // Numeric-looking labels are fine as long as they're not a full
        // IPv4 dotted-quad (e.g. AS-number-style labels).
        b"v6.example.com".as_slice(),
        b"10.example".as_slice(), // last label not numeric → not IP
        b"1password.com".as_slice(),
        b"123.example".as_slice(),
        b"0x7f.example".as_slice(),
        b"a.b.c.d.example.com.".as_slice(), // single trailing dot is fine
    ] {
        let name = GeneralName::Dns(core::str::from_utf8(ok).unwrap().into());
        assert_eq!(parse_general_names(&san_with_dns(ok)), Ok(vec![name]));
    }
}

/// Builds a synthetic `SubjectAltName` body containing a single
/// iPAddress (tag 0x87) entry of the supplied length.
fn san_with_ip(bytes: &[u8]) -> alloc::vec::Vec<u8> {
    let mut entry = alloc::vec![0x87u8, u8::try_from(bytes.len()).unwrap()];
    entry.extend_from_slice(bytes);
    let mut seq = alloc::vec![0x30u8, u8::try_from(entry.len()).unwrap()];
    seq.extend_from_slice(&entry);
    seq
}

#[test]
fn san_ip_parser_accepts_v4_and_v6() {
    let v4_der = san_with_ip(&[10, 0, 0, 1]);
    let v4 = GeneralName::Ip([10, 0, 0, 1].into());
    assert_eq!(parse_general_names(&v4_der), Ok(vec![v4]));

    let mut v6 = [0u8; 16];
    v6[..2].copy_from_slice(&[0x20, 0x01]); // 2001:db8::1
    v6[2..4].copy_from_slice(&[0x0d, 0xb8]);
    v6[15] = 1;
    let v6_der = san_with_ip(&v6);
    assert_eq!(
        parse_general_names(&v6_der),
        Ok(vec![GeneralName::Ip(v6.into())])
    );
}

#[test]
fn san_ip_parser_rejects_ipv4_mapped_ipv6() {
    // ::ffff:10.0.0.1 - first 10 bytes zero, bytes 10-11 = 0xff 0xff,
    // bytes 12..16 = the IPv4. The host stack treats this as the
    // IPv4 address, but the SAN matcher compares 16 bytes - refuse.
    let mut bytes = [0u8; 16];
    bytes[10] = 0xff;
    bytes[11] = 0xff;
    bytes[12] = 10;
    bytes[13] = 0;
    bytes[14] = 0;
    bytes[15] = 1;
    assert!(parse_general_names(&san_with_ip(&bytes)).is_err());
}

#[test]
fn san_ip_parser_rejects_wrong_length() {
    // 5 bytes is neither IPv4 nor IPv6.
    assert!(parse_general_names(&san_with_ip(&[10, 0, 0, 1, 99])).is_err());
}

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
    let cert =
        forge_cert_with_version_and_exts(2, &[raw_san(&[encode_tlv(0xA4, &encode_sequence(&[]))])]);
    let directory = cert.subject_alt_directory_names();
    assert_eq!(
        directory,
        Err(Error::Malformed(Fault::Name(
            NameField::AltName,
            NameRule::Empty
        )))
    );
    let cert = forge_cert_with_version_and_exts(2, &[raw_san(&[encode_tlv(0x81, b"")])]);
    assert!(matches!(
        cert.subject_alt_emails(),
        Err(Error::Malformed(Fault::AltNameBlank(TextName::Email)))
    ));
    assert!(matches!(
        Certificate::decode_checked(cert.to_der()),
        Err(Error::Malformed(Fault::AltNameBlank(TextName::Email)))
    ));
    let cert = forge_cert_with_version_and_exts(2, &[raw_san(&[encode_tlv(0x86, b"a\x00")])]);
    assert!(matches!(
        cert.subject_alt_uris(),
        Err(Error::Malformed(Fault::AltNameText(TextName::Uri)))
    ));
    let cert = forge_cert_with_version_and_exts(
        2,
        &[raw_san(&[encode_tlv(0xA4, &encode_tlv(tag::SET, &[]))])],
    );
    assert!(cert.subject_alt_directory_names().is_err());
    // ...while the other accessors on the same certificate are unaffected
    // by an entry of a different form.
    let cert = forge_cert_with_version_and_exts(2, &[raw_san(&[encode_tlv(0x81, b"")])]);
    assert!(cert.subject_alt_names().unwrap().is_empty());
    assert_eq!(
        cert.subject_alt_name_forms().unwrap(),
        [Form::Email].into_iter().collect()
    );
}
