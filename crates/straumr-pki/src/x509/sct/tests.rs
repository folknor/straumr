use super::*;
use crate::test_dates::validity;
use crate::x509::extension;
use crate::x509::fault::{ExtensionsField, ExtensionsRule};
use crate::x509::{CertSigner, Certificate, DistinguishedName, Extension, GeneralName};
use alloc::vec;
use straumr_base::time::UnixSecond;
use straumr_crypto::ec::EcdsaPrivateKey;
use straumr_test_crypto::rsa_test_key_a;

/// A test CT log: an ECDSA P-256 key we control plus the matching [`CtLog`]
/// (SPKI + LogID).
struct TestLog {
    sk: EcdsaPrivateKey,
    log: CtLog,
}

fn make_test_log(seed: &[u8]) -> TestLog {
    let mut rng = straumr_test_crypto::drbg(b"ct-log", seed);
    let sk = EcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
    let spki = AnyPublicKey::Ecdsa(sk.public_key()).to_spki_der();
    let log = CtLog::from_spki_der(&spki).unwrap();
    TestLog { sk, log }
}

/// Signs `signed_data` with the log key, producing an SCT carrying a real
/// ECDSA-P256-SHA256 signature naming this log.
fn sign_sct(log: &TestLog, timestamp: u64, signed_data: &[u8]) -> Sct {
    let sig = log.sk.sign::<Sha256>(signed_data).unwrap();
    Sct {
        signature: sig.to_der(),
        ..unsigned(log, timestamp)
    }
}

fn unsigned(log: &TestLog, timestamp: u64) -> Sct {
    Sct {
        log_id: *log.log.log_id(),
        timestamp: CtTimestamp(timestamp),
        extensions: Vec::new(),
        scheme: [4, 3],
        signature: Vec::new(),
    }
}

/// When the logs of these tests sign, in seconds and in milliseconds.
const SIGNED: UnixSecond = UnixSecond::new(1_700_000_000);
const SIGNED_MS: u64 = SIGNED.get().unsigned_abs() * 1000;
const LATER: UnixSecond = SIGNED.checked_add(1).unwrap();
const EARLIER: UnixSecond = SIGNED.checked_sub(1).unwrap();

/// The entries that this crate knows.
fn v1(entries: &[ListedSct]) -> Vec<&Sct> {
    let mut known = Vec::new();
    for entry in entries {
        match entry {
            ListedSct::V1(sct) => known.push(sct),
            ListedSct::Unsupported { version, .. } => panic!("version {version}"),
        }
    }
    known
}

/// What becomes of a single SCT over the whole certificate.
fn standalone(sct: &Sct, leaf: &[u8], logs: &[CtLog], now: &Time) -> SctVerification {
    let checked = verify_standalone_scts(
        &SctList::try_from(vec![ListedSct::V1(sct.clone())]).unwrap(),
        leaf,
        logs,
        now,
    );
    let valid = checked.results == [SctVerification::Valid];
    assert_eq!(checked.logs, if valid { vec![sct.log_id] } else { vec![] });
    checked.results[0].clone()
}

/// Issues an RSA-signed issuer (CA) + a leaf (no SCT extension), returning
/// `(issuer, leaf)`.
fn issue_issuer_and_leaf() -> (Certificate, Certificate) {
    let ca_key = rsa_test_key_a();
    let ca_b = ca_key.clone();
    let ca_name = DistinguishedName::common_name("CT Issuer");
    let leaf_name = DistinguishedName::common_name("ct.example");
    let issuer = Certificate::fixture_self_hosts(
        &crate::x509::CertSigner::Rsa(&ca_key),
        &ca_name,
        &validity(),
        1,
        crate::x509::DeclaredRole::Ca { path_len: None },
        &[],
    )
    .unwrap();
    let leaf = Certificate::fixture(
        &CertSigner::Rsa(&ca_b),
        &ca_name,
        Ok(crate::issue::Profile::from_extensions(
            &leaf_name,
            &AnyPublicKey::Rsa(ca_b.public_key().clone()),
            &validity(),
            2,
            &[
                extension::basic_constraints(crate::x509::DeclaredRole::EndEntity),
                extension::subject_alt_name(&[GeneralName::Dns("ct.example".into())]).unwrap(),
            ],
        )),
    )
    .unwrap();
    (issuer, leaf)
}

#[test]
fn sct_list_round_trip() {
    let log = make_test_log(b"rt");
    let sct = sign_sct(&log, 1_700_000_000_000, b"data");
    let list = encode_v1(core::slice::from_ref(&sct)).unwrap();
    let parsed = parse_sct_list(&list).unwrap();
    assert_eq!(serialize_sct_list(&parsed).unwrap(), list);
    let parsed = v1(&parsed);
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].log_id, sct.log_id);
    assert_eq!(parsed[0].timestamp, sct.timestamp);
    assert_eq!(parsed[0].signature, sct.signature);
    // And through the DER OCTET STRING extension wrapper.
    let ext = extension::sct_list(&parse_sct_list(&list).unwrap()).unwrap();
    let via_ext = sct_list_from_extension(&ext.value).unwrap();
    let via_ext = v1(&via_ext);
    assert_eq!(via_ext.len(), 1);
    assert_eq!(via_ext[0].timestamp, sct.timestamp);
}

#[test]
fn sct_list_count_limit() {
    let log = make_test_log(b"many");
    let sct = sign_sct(&log, 1_700_000_000_000, b"data");
    let full = vec![sct.clone(); MAX_SCTS];
    let mut encoded = encode_v1(&full).unwrap();
    assert_eq!(parse_sct_list(&encoded).unwrap().len(), MAX_SCTS);
    assert_eq!(
        encode_v1(&vec![sct.clone(); MAX_SCTS + 1]),
        Err(Error::LimitExceeded(ParseLimit::Scts))
    );
    // Append a framed entry independently of the encoder's count limit.
    let extra = encode_v1(&[sct]).unwrap();
    encoded.extend_from_slice(&extra[2..]);
    let len = u16::try_from(encoded.len() - 2).unwrap();
    encoded[..2].copy_from_slice(&len.to_be_bytes());
    let too_many = Error::LimitExceeded(ParseLimit::Scts);
    assert_eq!(parse_sct_list(&encoded).unwrap_err(), too_many);
    // One that is passed over takes its place too.
    let unknown = [[0, 1, 9]; MAX_SCTS + 1].concat();
    let of = |n: usize| list_of(&unknown[..3 * n]);
    let full = parse_sct_list(&of(MAX_SCTS)).unwrap();
    assert_eq!(full.len(), MAX_SCTS);
    let combined = full.iter().chain(&full).cloned().collect::<Vec<_>>();
    assert_eq!(SctList::try_from(combined).unwrap_err(), too_many);
    assert_eq!(parse_sct_list(&of(MAX_SCTS + 1)).unwrap_err(), too_many);
    assert_eq!(encode_v1(&[]), Err(Error::Malformed(Fault::EmptySctList)));
    assert_eq!(
        parse_sct_list(&[0, 0]).unwrap_err(),
        Error::Malformed(Fault::EmptySctList)
    );
}

/// The framing of a list around `entries` with theirs.
fn list_of(entries: &[u8]) -> Vec<u8> {
    [
        &wire_len(entries.len(), Fault::SctListLength).unwrap()[..],
        entries,
    ]
    .concat()
}

/// Each entry stands by itself, so a newer one takes nothing from those beside it
/// (RFC 6962 section 3.3). One that is broken does.
#[test]
fn an_entry_of_an_unknown_version_is_passed_over() {
    let log = make_test_log(b"versions");
    let leaf = b"certificate";
    let signed = unsigned(&log, 1).signed_data_for_x509(leaf).unwrap();
    let known = encode_v1(&[sign_sct(&log, 1, &signed)]).unwrap();
    let known = &known[2..];
    // Its version alone, or something behind it that only looks like version 1.
    let mut later = known.to_vec();
    later[2] = 1;
    let list = list_of(&[&[0, 1, 0xff][..], known, &later].concat());
    let parsed = parse_sct_list(&list).unwrap();
    assert_eq!(serialize_sct_list(&parsed).unwrap(), list);
    assert!(matches!(
        parsed[..],
        [
            ListedSct::Unsupported { version: first, .. },
            ListedSct::V1(_),
            ListedSct::Unsupported { version: last, .. },
        ] if first.get()==0xff && last.get()==1
    ));
    let now = Time::from_unix(UnixSecond::new(1));
    let checked = verify_standalone_scts(&parsed, leaf, core::slice::from_ref(&log.log), &now);
    let unsupported = SctVerification::UnsupportedVersion;
    let results = [unsupported.clone(), SctVerification::Valid, unsupported];
    assert_eq!(checked.results, results);
    assert_eq!(checked.logs, [*log.log.log_id()]);

    let mut cut_off = known[..known.len() - 1].to_vec();
    cut_off[..2].copy_from_slice(&wire_len(known.len() - 3, Fault::SctEntryLength).unwrap());
    for (broken, field) in [
        (&[0, 0][..], SctField::Version),
        (&cut_off, SctField::Signature),
        (&[0, 2, 9], SctField::Entry),
    ] {
        let fault = Fault::SctShort(field);
        let list = list_of(&[known, broken].concat());
        assert_eq!(parse_sct_list(&list).unwrap_err(), Error::Malformed(fault));
    }
}

/// A list that ends too early says in which part, and one that goes on says after what.
/// That there are too many entries is found before the next of them is looked at.
#[test]
fn a_list_that_is_cut_off_says_where() {
    let refused = |list: &[u8]| parse_sct_list(list).unwrap_err();
    let short = |field| Error::Malformed(Fault::SctShort(field));
    for list in [&[][..], &[0], &[0, 3, 0, 1]] {
        assert_eq!(refused(list), short(SctField::List), "{list:?}");
    }
    let after = Error::Malformed(Fault::SctListTrailing);
    assert_eq!(refused(&[0, 3, 0, 1, 9, 0]), after);

    let framed = |entry: &[u8]| {
        let length = wire_len(entry.len(), Fault::SctEntryLength).unwrap();
        [&length[..], entry].concat()
    };
    let parts = [
        (SctField::Version, vec![0]),
        (SctField::LogId, vec![7; 32]),
        (SctField::Timestamp, vec![0; 8]),
        (SctField::Extensions, vec![0, 1, 5]),
        (SctField::HashAlgorithm, vec![4]),
        (SctField::SignatureAlgorithm, vec![3]),
        (SctField::Signature, vec![0, 1, 9]),
    ];
    let mut entry = Vec::new();
    for (field, part) in parts {
        for octet in part {
            assert_eq!(refused(&list_of(&framed(&entry))), short(field));
            entry.push(octet);
        }
    }
    assert_eq!(parse_sct_list(&list_of(&framed(&entry))).unwrap().len(), 1);
    entry.push(0);
    let after = Error::Malformed(Fault::SctTrailing);
    assert_eq!(refused(&list_of(&framed(&entry))), after);

    let full = [[0, 1, 9]; MAX_SCTS].concat();
    for (broken, field) in [
        (&[0][..], SctField::Entry),
        (&[0, 2, 0], SctField::Entry),
        (&[0, 0], SctField::Version),
    ] {
        let last = list_of(&[&full[3..], broken].concat());
        assert_eq!(refused(&last), short(field));
        let one_more = list_of(&[&full[..], broken].concat());
        assert_eq!(refused(&one_more), Error::LimitExceeded(ParseLimit::Scts));
    }
}

/// What cannot be the key of a log is refused where the list of logs is loaded, and
/// a certificate is not blamed for it later.
#[test]
fn a_log_has_a_key_that_can_be_used() {
    use straumr_crypto::der::{
        algorithm_identifier, encode_bit_string, encode_integer, encode_sequence,
    };
    use straumr_crypto::keys::PssRestriction;
    let p256 = make_test_log(b"key").sk.public_key();
    let plain = AnyPublicKey::Ecdsa(p256.clone()).to_spki_der();
    let log = CtLog::from_spki_der(&plain).unwrap();
    assert_eq!(*log.log_id().as_bytes(), Sha256::digest(&plain));
    let rsa = rsa_test_key_a().public_key().clone();
    CtLog::from_spki_der(&AnyPublicKey::Rsa(rsa.clone()).to_spki_der()).unwrap();

    let refused = |spki: &[u8]| CtLog::from_spki_der(spki).unwrap_err();
    // It would be the same log under a second id, and count twice.
    assert_eq!(refused(&p256.compressed_spki_der()), CtLogError::Unfit);
    let p384 = straumr_test_crypto::p384_key(b"log").public_key();
    assert_eq!(
        refused(&AnyPublicKey::Ecdsa(p384).to_spki_der()),
        CtLogError::Unfit
    );
    let pss = AnyPublicKey::RsaPss(rsa, PssRestriction::Unrestricted);
    assert_eq!(refused(&pss.to_spki_der()), CtLogError::Unfit);

    let weak = encode_sequence(&[encode_integer(&[0xff; 128]), encode_integer(&[3])].concat());
    let rsa = algorithm_identifier(
        straumr_crypto::algorithm_oid::RSA_ENCRYPTION,
        straumr_crypto::der::Parameters::Null,
    );
    let weak = encode_sequence(&[rsa, encode_bit_string(&weak)].concat());
    let read = AnyPublicKey::from_spki_der_with_rsa_sizes(&weak, ModulusSizes::SUPPORTED);
    assert!(matches!(read, Ok(AnyPublicKey::Rsa(_))));
    assert!(matches!(
        refused(&weak),
        CtLogError::Key(PublicKeyError::Rsa(_))
    ));
    assert!(matches!(
        refused(b""),
        CtLogError::Key(PublicKeyError::Der(_))
    ));
    let trailing = [&plain[..], &[0]].concat();
    assert!(matches!(refused(&trailing), CtLogError::Key(_)));
}

/// The time of the check has whole seconds. Whatever is after the beginning of
/// that second may be to come.
#[test]
fn a_timestamp_is_compared_in_milliseconds() {
    let log = make_test_log(b"time");
    let leaf = b"certificate";
    let at = |timestamp, now: Time| {
        let signed = unsigned(&log, timestamp).signed_data_for_x509(leaf);
        let sct = sign_sct(&log, timestamp, &signed.unwrap());
        standalone(&sct, leaf, core::slice::from_ref(&log.log), &now)
    };
    let (valid, future) = (SctVerification::Valid, SctVerification::FutureTimestamp);
    let now = || Time::from_unix(SIGNED);
    assert_eq!(at(SIGNED_MS - 1, now()), valid);
    assert_eq!(at(SIGNED_MS, now()), valid);
    assert_eq!(at(SIGNED_MS + 1, now()), future);
    assert_eq!(at(SIGNED_MS + 999, now()), future);
    assert_eq!(at(SIGNED_MS + 999, Time::from_unix(LATER)), valid);
    assert_eq!(at(0, Time::from_unix(UnixSecond::new(0))), valid);
    assert_eq!(at(0, Time::utc(1969, 12, 31, 23, 59, 59)), future);
    assert_eq!(at(u64::MAX, now()), future);
    assert_eq!(at(u64::MAX, Time::from_unix(UnixSecond::MAX)), valid);
}

#[test]
fn sct_wire_lengths_include_the_framing() {
    let log = make_test_log(b"framing");
    let mut sct = sign_sct(&log, 1, b"data");
    let max = usize::from(u16::MAX);
    let fixed = sct.to_bytes().unwrap().len();
    sct.extensions.resize(max - 2 - fixed, 42);
    let list = encode_v1(core::slice::from_ref(&sct)).unwrap();
    assert_eq!(list.len(), max + 2);
    assert_eq!(&list[..4], &[0xff, 0xff, 0xff, 0xfd]);
    let parsed = parse_sct_list(&list).unwrap();
    assert_eq!(serialize_sct_list(&parsed).unwrap(), list);
    assert_eq!(v1(&parsed)[0].extensions, sct.extensions);
    sct.extensions.push(42);
    assert_eq!(
        encode_v1(core::slice::from_ref(&sct)),
        Err(Error::Malformed(Fault::SctListLength))
    );
    sct.extensions.push(42);
    assert_eq!(sct.to_bytes().unwrap().len(), max);
    sct.signature.push(42);
    assert_eq!(sct.to_bytes(), Err(Error::Malformed(Fault::SctEntryLength)));
    sct.signature.resize(max + 1, 42);
    assert_eq!(
        sct.to_bytes(),
        Err(Error::Malformed(Fault::SctSignatureLength))
    );
}

#[test]
fn signed_entries_check_their_wire_lengths() {
    let log = make_test_log(b"lengths");
    let mut sct = sign_sct(&log, 1, b"data");
    assert_eq!(
        sct.signed_data_for_x509(&[]),
        Err(Error::Malformed(Fault::SctCertificateLength))
    );
    let entry = vec![0; 1 << 24];
    assert_eq!(
        sct.signed_data_for_precert(
            crate::x509::SpkiRef::from_der(&AnyPublicKey::Ecdsa(log.sk.public_key()).to_spki_der())
                .unwrap(),
            &PrecertTbs(entry.clone())
        ),
        Err(Error::Malformed(Fault::SctPrecertificateLength))
    );
    let signed = sct.signed_data_for_x509(&entry[..0x01_0203]).unwrap();
    assert_eq!(&signed[12..15], &[1, 2, 3]);
    sct.extensions.resize(1 << 16, 0);
    assert_eq!(
        sct.signed_data_for_x509(b"cert"),
        Err(Error::Malformed(Fault::SctExtensionsLength))
    );
    assert_eq!(
        standalone(
            &sct,
            b"cert",
            &[log.log],
            &Time::from_unix(UnixSecond::new(1))
        ),
        SctVerification::Malformed(Error::Malformed(Fault::SctExtensionsLength))
    );
}

/// An identifier that begins with that of the list is another one, and the log
/// signed what has it.
#[test]
fn only_the_extensions_of_the_protocol_are_taken_out() {
    use straumr_crypto::der::Oid;
    let below = Oid::from_body(&[oid::SCT_LIST.body(), &[0x84], &[0x80; 17], &[1]].concat())
        .unwrap()
        .into();
    let mut kept: Vec<Extension> = [below]
        .into_iter()
        .chain(oid::of_any_size())
        .map(|oid| Extension {
            oid,
            critical: false,
            value: vec![5, 0],
        })
        .collect();
    let issue = |extensions: &[Extension]| {
        Certificate::fixture_self(
            &CertSigner::Rsa(&rsa_test_key_a()),
            &DistinguishedName::common_name("x"),
            &validity(),
            1,
            extensions,
        )
        .unwrap()
    };
    let without = issue(&kept);
    kept.insert(2, versioned_extension());
    kept.insert(0, extension::ct_poison());
    let rebuilt = reconstruct_precert_tbs(&issue(&kept));
    assert_eq!(rebuilt.as_bytes(), without.tbs_der());

    // Without another extension there is no list at all, and none to begin with is no
    // reason to refuse.
    let bare = issue(&[]);
    let (list, poison) = (versioned_extension(), extension::ct_poison());
    for only in [&[][..], &[list], &[poison]] {
        let rebuilt = reconstruct_precert_tbs(&issue(only));
        assert_eq!(rebuilt.as_bytes(), bare.tbs_der(), "{only:?}");
    }
}

/// Nobody vouches for bytes that another reader would refuse to go by.
#[test]
fn a_certificate_that_is_refused_elsewhere_is_not_rebuilt() {
    let twice = [extension::ct_poison(), extension::ct_poison()];
    let good = Certificate::fixture_self(
        &CertSigner::Rsa(&rsa_test_key_a()),
        &DistinguishedName::common_name("x"),
        &validity(),
        1,
        &twice[..1],
    )
    .unwrap();
    let mut fields = Reader::only_sequence(good.tbs_der()).unwrap();
    let mut tbs = Vec::new();
    while fields.peek_tag() != Some(0xa3) {
        tbs.extend_from_slice(fields.read_element().unwrap().encoded());
    }
    tbs.extend(extension::encode_extensions_field(&twice));
    let mut outer = Reader::only_sequence(good.to_der()).unwrap();
    outer.read_element().unwrap().encoded();
    let tbs = straumr_crypto::der::encode_sequence(&tbs);
    let der = [&tbs[..], outer.remaining()].concat();
    let bad = Certificate::from_der(straumr_crypto::der::encode_sequence(&der));
    assert_eq!(
        bad.map(|c| reconstruct_precert_tbs(&c)),
        Err(Error::Malformed(Fault::Extensions(
            ExtensionsField::Certificate,
            ExtensionsRule::Duplicate
        )))
    );
}

#[test]
fn standalone_x509_sct_accepts_and_rejects() {
    let (_issuer, leaf) = issue_issuer_and_leaf();
    let leaf_der = leaf.to_der().to_vec();
    let log = make_test_log(b"x509");
    let ts = SIGNED_MS;
    let now = &Time::from_unix(LATER);

    // Build a valid x509-entry SCT over the full leaf cert.
    let proto = unsigned(&log, ts);
    let signed = proto.signed_data_for_x509(&leaf_der).unwrap();
    let sct = sign_sct(&log, ts, &signed);

    for (scheme, expected) in [
        ([5, 3], SctVerification::UnsupportedHash(5)),
        ([4, 99], SctVerification::UnsupportedSignature(99)),
    ] {
        let mut other = sct.clone();
        other.scheme = scheme;
        assert_eq!(
            standalone(&other, &leaf_der, core::slice::from_ref(&log.log), now),
            expected
        );
    }
    // Accepts against the right log.
    assert_eq!(
        standalone(&sct, &leaf_der, core::slice::from_ref(&log.log), now),
        SctVerification::Valid
    );
    // Unknown log → UnknownLog.
    let other = make_test_log(b"other");
    assert_eq!(
        standalone(&sct, &leaf_der, core::slice::from_ref(&other.log), now),
        SctVerification::UnknownLog
    );
    // Tampered timestamp → signature no longer matches (BadSignature),
    // because the timestamp is part of the signed structure.
    let mut tampered = sct.clone();
    tampered.timestamp = CtTimestamp(ts + 5);
    assert_eq!(
        standalone(&tampered, &leaf_der, core::slice::from_ref(&log.log), now),
        SctVerification::BadSignature(Error::Ec(straumr_crypto::ec::VerificationFailed))
    );
    // Tampered signature bytes → BadSignature.
    let mut badsig = sct.clone();
    let n = badsig.signature.len();
    badsig.signature[n - 1] ^= 0x01;
    assert_eq!(
        standalone(&badsig, &leaf_der, core::slice::from_ref(&log.log), now),
        SctVerification::BadSignature(Error::Ec(straumr_crypto::ec::VerificationFailed))
    );
    // Future timestamp (now before the SCT) → FutureTimestamp.
    assert_eq!(
        standalone(
            &sct,
            &leaf_der,
            core::slice::from_ref(&log.log),
            &Time::from_unix(EARLIER)
        ),
        SctVerification::FutureTimestamp
    );
}

/// `verify_embedded_scts` must report DISTINCT logs, not valid
/// list elements. Nothing de-duplicates the SCT list, so a CA colluding
/// with (or an attacker who compromised) one log could embed that log's
/// SCT twice and satisfy a caller's documented "≥ 2 distinct logs"
/// policy with a single log.
#[test]
fn duplicate_log_id_counts_once() {
    let (issuer, _leaf) = issue_issuer_and_leaf();
    let issuer_spki = issuer.spki_der();
    let ca_key = rsa_test_key_a();
    let ca_b = ca_key.clone();
    let ts = SIGNED_MS;
    let now = &Time::from_unix(LATER);

    // Build the precert TBS the log will sign: the SCT-bearing leaf's TBS
    // with the SCT extension stripped, which equals the SCT-free leaf's.
    let base_exts = [
        extension::basic_constraints(crate::x509::DeclaredRole::EndEntity),
        extension::subject_alt_name(&[GeneralName::Dns("ct.example".into())]).unwrap(),
    ];
    let bare = Certificate::fixture(
        &CertSigner::Rsa(&ca_b),
        &DistinguishedName::common_name("CT Issuer"),
        Ok(crate::issue::Profile::from_extensions(
            &DistinguishedName::common_name("ct.example"),
            &AnyPublicKey::Rsa(ca_b.public_key().clone()),
            &validity(),
            2,
            &base_exts,
        )),
    )
    .unwrap();
    let tbs = reconstruct_precert_tbs(&bare);

    let log_a = make_test_log(b"dup-a");
    let log_b = make_test_log(b"dup-b");
    let sign_for = |log: &TestLog, timestamp: u64| {
        let signed = unsigned(log, timestamp)
            .signed_data_for_precert(issuer_spki, &tbs)
            .unwrap();
        sign_sct(log, timestamp, &signed)
    };

    let embed = |scts: &[Sct]| {
        let list = encode_v1(scts).unwrap();
        let mut exts = vec![
            extension::basic_constraints(crate::x509::DeclaredRole::EndEntity),
            extension::subject_alt_name(&[GeneralName::Dns("ct.example".into())]).unwrap(),
        ];
        exts.push(extension::sct_list(&parse_sct_list(&list).unwrap()).unwrap());
        Certificate::fixture(
            &CertSigner::Rsa(&ca_b),
            &DistinguishedName::common_name("CT Issuer"),
            Ok(crate::issue::Profile::from_extensions(
                &DistinguishedName::common_name("ct.example"),
                &AnyPublicKey::Rsa(ca_b.public_key().clone()),
                &validity(),
                2,
                &exts,
            )),
        )
        .unwrap()
    };

    // Two SCTs from ONE log (distinct timestamps, so they are not even
    // byte-identical - de-duplication must key on `log_id`).
    let dup = embed(&[sign_for(&log_a, ts), sign_for(&log_a, ts + 1)]);
    let logs = vec![log_a.log.clone(), log_b.log.clone()];
    let checked = verify_embedded_scts(&dup, &issuer, &logs, now).unwrap();
    let (a, b) = (*log_a.log.log_id(), *log_b.log.log_id());
    // The first verifies; the second speaks for a log already counted
    // and is not verified again (it would verify, but cannot add a log).
    assert_eq!(
        checked.results,
        [SctVerification::Valid, SctVerification::DuplicateLog]
    );
    assert_eq!(checked.logs, [a]);
    // A bad-signature duplicate of a counted log is likewise skipped,
    // while a bad signature from a log not yet counted is reported.
    let mut bad_a = sign_for(&log_a, ts + 1);
    bad_a.signature[0] ^= 0x80;
    let mut bad_b = sign_for(&log_b, ts);
    bad_b.signature[0] ^= 0x80;
    let mixed = embed(&[sign_for(&log_a, ts), bad_a.clone(), bad_b]);
    let checked = verify_embedded_scts(&mixed, &issuer, &logs, now).unwrap();
    assert!(matches!(
        checked.results.as_slice(),
        [
            SctVerification::Valid,
            SctVerification::DuplicateLog,
            SctVerification::BadSignature(Error::EcSignature(
                straumr_crypto::ec::SignatureError::Der(
                    straumr_crypto::der::Error::UnexpectedTag {
                        expected: 0x30,
                        found: 0xb0
                    }
                )
            ))
        ]
    ));
    assert_eq!(checked.logs, [a]);
    // A log is not given up over a first SCT that is wrong.
    let later = embed(&[bad_a, sign_for(&log_a, ts)]);
    let checked = verify_embedded_scts(&later, &issuer, &logs, now).unwrap();
    assert!(matches!(
        checked.results.as_slice(),
        [
            SctVerification::BadSignature(Error::EcSignature(
                straumr_crypto::ec::SignatureError::Der(
                    straumr_crypto::der::Error::UnexpectedTag {
                        expected: 0x30,
                        found: 0xb0
                    }
                )
            )),
            SctVerification::Valid
        ]
    ));
    assert_eq!(checked.logs, [a]);

    // Two genuinely different logs do reach 2.
    let two = embed(&[sign_for(&log_a, ts), sign_for(&log_b, ts)]);
    let embedded = verify_embedded_scts(&two, &issuer, &logs, now).unwrap();
    assert_eq!(
        embedded.results,
        [SctVerification::Valid, SctVerification::Valid]
    );
    assert_eq!(embedded.logs, [a, b]);

    // With one beside the certificate it is a union, by the names of the logs.
    let whole = unsigned(&log_a, ts).signed_data_for_x509(two.to_der());
    let beside =
        SctList::try_from(vec![ListedSct::V1(sign_sct(&log_a, ts, &whole.unwrap()))]).unwrap();
    let beside = verify_standalone_scts(&beside, two.to_der(), &logs, now);
    assert_eq!(beside.logs, [a]);
    let union: alloc::collections::BTreeSet<_> = embedded.logs.iter().chain(&beside.logs).collect();
    assert_eq!(union.len(), 2);
}

#[test]
fn embedded_precert_sct_accepts_and_rejects() {
    let (issuer, leaf) = issue_issuer_and_leaf();
    let nothing =
        verify_embedded_scts(&leaf, &issuer, &[], &Time::from_unix(UnixSecond::new(0))).unwrap();
    assert!(nothing.results.is_empty() && nothing.logs.is_empty());
    let issuer_spki = issuer.spki_der();
    // The reconstructed precert TBS is the leaf's TBS with poison + SCT
    // removed. The leaf has neither yet, so reconstruction returns its TBS.
    let tbs = reconstruct_precert_tbs(&leaf);

    let log = make_test_log(b"embed");
    let ts = SIGNED_MS;
    let now = &Time::from_unix(LATER);

    // Sign over the precert entry.
    let proto = unsigned(&log, ts);
    let signed = proto.signed_data_for_precert(issuer_spki, &tbs).unwrap();
    let sct = sign_sct(&log, ts, &signed);

    // Re-issue the leaf WITH the embedded SCT extension. Reconstruction of
    // THIS cert removes the SCT extension, recovering the same `tbs`.
    let list = encode_v1(core::slice::from_ref(&sct)).unwrap();
    let ca_key = rsa_test_key_a();
    let ca_b = ca_key.clone();
    let leaf_with_sct = Certificate::fixture(
        &CertSigner::Rsa(&ca_b),
        &DistinguishedName::common_name("CT Issuer"),
        Ok(crate::issue::Profile::from_extensions(
            &DistinguishedName::common_name("ct.example"),
            &AnyPublicKey::Rsa(ca_b.public_key().clone()),
            &validity(),
            2,
            &[
                extension::basic_constraints(crate::x509::DeclaredRole::EndEntity),
                extension::subject_alt_name(&[GeneralName::Dns("ct.example".into())]).unwrap(),
                extension::sct_list(&parse_sct_list(&list).unwrap()).unwrap(),
            ],
        )),
    )
    .unwrap();

    // Sanity: reconstruction of the SCT-bearing cert equals the signed TBS.
    assert_eq!(reconstruct_precert_tbs(&leaf_with_sct), tbs);

    // Verify the embedded SCT.
    let check = |issuer: &Certificate, log: &TestLog, now: &Time| {
        let logs = core::slice::from_ref(&log.log);
        verify_embedded_scts(&leaf_with_sct, issuer, logs, now).unwrap()
    };
    let checked = check(&issuer, &log, now);
    assert_eq!(checked.results, [SctVerification::Valid]);
    assert_eq!(checked.logs, [*log.log.log_id()]);

    // Wrong issuer (different SPKI) → issuer_key_hash differs → BadSignature.
    let wrong_issuer = {
        let k = straumr_test_crypto::rsa_test_key_b();
        Certificate::fixture_self_hosts(
            &crate::x509::CertSigner::Rsa(&k),
            &DistinguishedName::common_name("Wrong"),
            &validity(),
            9,
            crate::x509::DeclaredRole::Ca { path_len: None },
            &[],
        )
        .unwrap()
    };
    for (checked, expected) in [
        (
            check(&wrong_issuer, &log, now),
            SctVerification::BadSignature(Error::Ec(straumr_crypto::ec::VerificationFailed)),
        ),
        (
            check(&issuer, &make_test_log(b"nope"), now),
            SctVerification::UnknownLog,
        ),
        (
            check(&issuer, &log, &Time::from_unix(EARLIER)),
            SctVerification::FutureTimestamp,
        ),
    ] {
        assert_eq!(checked.results, [expected]);
        assert!(checked.logs.is_empty());
    }
}

#[test]
fn precert_reconstruction_strips_poison_and_sct() {
    // A cert carrying poison + SCT-list, plus BC/SAN. Reconstruction must
    // drop exactly poison + SCT and keep BC + SAN, and the result must
    // re-parse as a valid TBS prefix.
    let ca_key = rsa_test_key_a();
    let ca_b = ca_key.clone();
    let with_both = Certificate::fixture(
        &CertSigner::Rsa(&ca_b),
        &DistinguishedName::common_name("CA"),
        Ok(crate::issue::Profile::from_extensions(
            &DistinguishedName::common_name("leaf"),
            &AnyPublicKey::Rsa(ca_b.public_key().clone()),
            &validity(),
            2,
            &[
                extension::basic_constraints(crate::x509::DeclaredRole::EndEntity),
                extension::ct_poison(),
                extension::subject_alt_name(&[GeneralName::Dns("leaf".into())]).unwrap(),
                versioned_extension(),
            ],
        )),
    )
    .unwrap();
    // Same cert WITHOUT poison/SCT - its TBS is the reconstruction target.
    let without = Certificate::fixture(
        &CertSigner::Rsa(&ca_b),
        &DistinguishedName::common_name("CA"),
        Ok(crate::issue::Profile::from_extensions(
            &DistinguishedName::common_name("leaf"),
            &AnyPublicKey::Rsa(ca_b.public_key().clone()),
            &validity(),
            2,
            &[
                extension::basic_constraints(crate::x509::DeclaredRole::EndEntity),
                extension::subject_alt_name(&[GeneralName::Dns("leaf".into())]).unwrap(),
            ],
        )),
    )
    .unwrap();
    let rebuilt = reconstruct_precert_tbs(&with_both);
    assert_eq!(rebuilt.as_bytes(), without.tbs_der());
}

fn encode_v1(scts: &[Sct]) -> Result<Vec<u8>, Error> {
    serialize_sct_list(&SctList::try_from(
        scts.iter().cloned().map(ListedSct::V1).collect::<Vec<_>>(),
    )?)
}
fn versioned_extension() -> crate::x509::Extension {
    let ext = extension::sct_list(&parse_sct_list(&[0, 3, 0, 1, 1]).unwrap()).unwrap();
    let mut empty = ext.clone();
    empty.value = straumr_crypto::der::encode_octet_string(&[0, 0]);
    assert_eq!(
        Certificate::fixture_self(
            &CertSigner::Rsa(&rsa_test_key_a()),
            &DistinguishedName::common_name("x"),
            &validity(),
            1,
            &[empty]
        ),
        Err(Error::Malformed(Fault::EmptySctList))
    );
    ext
}

#[test]
fn debug_omits_payloads() {
    let item = ListedSct::V1(Sct {
        log_id: LogId([219; 32]),
        timestamp: CtTimestamp(42),
        extensions: alloc::vec![219;4096],
        signature: alloc::vec![219;4096],
        scheme: [4, 3],
    });
    let text = alloc::format!("{item:?} {item:#?}");
    assert!(text.len() < 512 && !text.contains("219"));
}
