//! Real objects to start from, and the keys that signed them. All of it is made from fixed
//! numbers, and ECDSA here has no randomness of its own, so it is the same in every run.

use std::sync::LazyLock;

use straumr_crypto::{
    der::{
        OidBuf, encode_context, encode_oid, encode_sequence, encode_string, encode_tlv, pem_decode,
        tag,
    },
    ec::{CurveId, EcdsaPrivateKey},
    keys::{AnyPrivateKey, AnyPublicKey, PrivateKeyReadOptions},
    rsa::{ModulusSizes, RsaPrivateKey},
};
use straumr_pki::{
    issue::{Issuer, Profile, Response},
    x509::extension::{
        authority_key_identifier, basic_constraints, certificate_policies, crl_distribution_points,
        ct_poison, extended_key_usage, inhibit_any_policy, key_usage, name_constraints,
        policy_constraints, policy_mappings, sct_list, subject_alt_name, subject_key_identifier,
    },
    x509::sct::{parse_sct_list, reconstruct_precert_tbs},
    x509::{
        CertSigner, Certificate, CertificateRevocationList, CertificationRequest, CtLog,
        DistinguishedName, Extension, GeneralName, KeyUsageBits, ListedSct, OcspCertStatus,
        OcspHash, PolicyOid, RevocationReason, Sct, Subtree, Time, Validity, oid,
    },
};

/// Of every encrypted key.
pub const PASSWORD: &[u8] = b"swordfish";
/// In the OCSP response that has one.
pub const NONCE: &[u8] = &[7; 32];

macro_rules! crypto_data {
    ($name:literal) => {
        concat!("../../../crates/straumr-crypto/testdata/", $name)
    };
}

/// Explicit parameters of P-256.
pub const EXPLICIT_P256: &[u8] = include_bytes!(crypto_data!("ec-explicit/params-prime256v1.der"));
/// What `openssl pkcs8 -topk8` writes: CBC and 2048 iterations.
const OPENSSL_ENVELOPE: &str = include_str!(crypto_data!("p256_pkcs8_openssl_default.pem"));
/// What `openssl pkcs8` reads out of it.
const OPENSSL_PLAIN: &str = "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgPWfLPOd/TFwWJTCr
E5f4wo4KaaIPIAZWZMFAqEMjTfKhRANCAAQ2q5yE2IGZsOoMACF7A+349UNU4/bo
HCwXnzad7AT3M3i/cpHzz4hQ5SamPVsiQHh79RPMIhptanrHl+IqHnZW
-----END PRIVATE KEY-----
";
/// The first message of the example handshake in RFC 8448 section 3, in hexadecimal.
const CLIENT_HELLO: &str =
    include_str!("../../../crates/straumr-tls/testdata/rfc8448_client_hello.hex");
/// Signed by its own RSA key of 512 bits.
const SMALL_CERTIFICATE: &str =
    include_str!("../../../crates/straumr-pki/testdata/rsa512_selfsigned_cert.pem");

pub fn now() -> Time {
    Time::utc_checked(2030, 1, 1, 0, 0, 0).expect("valid fixture date")
}

pub fn validity() -> Validity {
    Validity::new(
        Time::utc_checked(2024, 1, 1, 0, 0, 0).expect("valid fixture date"),
        Time::utc_checked(2044, 1, 1, 0, 0, 0).expect("valid fixture date"),
    )
    .unwrap()
}

pub struct Keys {
    pub ca: EcdsaPrivateKey,
    /// Of the server certificate, and of the requests.
    pub leaf: EcdsaPrivateKey,
    pub log: EcdsaPrivateKey,
    pub responder: EcdsaPrivateKey,
    pub rsa512: RsaPrivateKey,
    pub rsa2048: RsaPrivateKey,
}

pub static KEYS: LazyLock<Keys> = LazyLock::new(|| {
    let [ca, leaf, log, responder] =
        [2, 3, 5, 7].map(|d| EcdsaPrivateKey::from_bytes(CurveId::P256, &[d]).unwrap());
    let AnyPrivateKey::Rsa(rsa512) = PrivateKeyReadOptions::new()
        .rsa_sizes(ModulusSizes::SUPPORTED)
        .read_pem(include_str!(crypto_data!("rsa512_selfsigned_key.pem")))
        .map(|loaded| loaded.key)
        .unwrap()
    else {
        panic!("an RSA key");
    };
    Keys {
        ca,
        leaf,
        log,
        responder,
        rsa512,
        rsa2048: straumr_crypto::keys::PrivateKeyReadOptions::new()
            .pem_format(straumr_crypto::keys::PrivateFormat::Pkcs1)
            .read_pem_as::<RsaPrivateKey>(include_str!(crypto_data!("rsa2048_test_a.pem")))
            .unwrap(),
    }
});

pub fn public(key: &EcdsaPrivateKey) -> AnyPublicKey {
    AnyPublicKey::Ecdsa(key.public_key())
}

/// The certificates. All but the last are signed by the first.
pub struct Certificates {
    pub ca: Certificate,
    /// It has every kind of name and an SCT by [`LOG`].
    pub leaf: Certificate,
    /// The same before the log signed for it.
    pub precertificate: Certificate,
    /// It has whatever limits the path below it.
    pub authority: Certificate,
    /// Known by its `subjectAltName` alone.
    pub nameless: Certificate,
    pub responder: Certificate,
    /// With [`unread_names`].
    pub unread: Certificate,
    pub small: Certificate,
}

pub static CERTIFICATES: LazyLock<Certificates> = LazyLock::new(|| {
    let name = DistinguishedName::common_name;
    let keys = &*KEYS;
    let signer = CertSigner::Ecdsa(&keys.ca);
    let ca = name("Fuzz CA").with_country("SE").with_organization("Fuzz");
    let identifier =
        |key| subject_key_identifier(&straumr_pki::x509::KeyIdentifier::of(&public(key)).unwrap());
    let ca_key = identifier(&keys.ca);
    let ca_identifier = straumr_pki::x509::KeyIdentifier::of(&public(&keys.ca)).unwrap();
    let dns = |name: &str| GeneralName::dns(name).unwrap();

    let signs = KeyUsageBits::KEY_CERT_SIGN | KeyUsageBits::CRL_SIGN;
    let ca_certificate = Issuer::self_signed(
        signer,
        Profile::from_extensions(
            &ca,
            &signer.public_key(),
            &validity(),
            1,
            &[
                basic_constraints(straumr_pki::x509::DeclaredRole::Ca { path_len: None }),
                // Permit direct OCSP signatures while keeping this CA unusable
                // as a TLS client in the handshake seeds.
                key_usage(signs | KeyUsageBits::NON_REPUDIATION).unwrap(),
                ca_key,
            ],
        ),
    )
    .unwrap();
    let authority = Issuer::from_certificate(&ca_certificate, signer).unwrap();
    let issue = |subject: &DistinguishedName, key, serial, extensions: &[Extension]| {
        authority
            .issue(Profile::from_extensions(
                subject,
                &public(key),
                &validity(),
                serial,
                extensions,
            ))
            .unwrap()
    };

    let names = subject_alt_name(&[
        dns("fuzz.example"),
        dns("*.fuzz.example"),
        GeneralName::Ip([192, 0, 2, 1].into()),
        GeneralName::Ip([0x20; 16].into()),
        GeneralName::email("a@fuzz.example").unwrap(),
        GeneralName::uri("https://fuzz.example/").unwrap(),
        GeneralName::DirectoryName(ca_certificate.subject()),
    ])
    .unwrap();
    let own = PolicyOid::from(OidBuf::from_arcs(&[2, 999, 1]).unwrap());
    let other = PolicyOid::from(OidBuf::from_arcs(&[2, 999, 2]).unwrap());
    let server = |transparency| {
        issue(
            &name("fuzz.example"),
            &keys.leaf,
            2,
            &[
                basic_constraints(straumr_pki::x509::DeclaredRole::EndEntity),
                key_usage(KeyUsageBits::DIGITAL_SIGNATURE).unwrap(),
                extended_key_usage(&[oid::ID_KP_SERVER_AUTH, oid::ID_KP_CLIENT_AUTH]).unwrap(),
                names.clone(),
                identifier(&keys.leaf),
                authority_key_identifier(&ca_identifier),
                certificate_policies(&[&own]).unwrap(),
                crl_distribution_points(&["http://fuzz.example/crl"]).unwrap(),
                transparency,
            ],
        )
    };
    let precertificate = server(ct_poison());
    let data = reconstruct_precert_tbs(&precertificate);
    let issuer = ca_certificate.spki_der();
    let vouched = sct(|sct| sct.signed_data_for_precert(issuer, &data).unwrap());
    let leaf = server(sct_list(&parse_sct_list(&framed(&framed(&vouched))).unwrap()).unwrap());

    let limits = [
        basic_constraints(straumr_pki::x509::DeclaredRole::Ca {
            path_len: Some(straumr_pki::x509::CertificateCount(1)),
        }),
        key_usage(signs).unwrap(),
        name_constraints(straumr_pki::x509::ConstraintSet {
            permitted: &[
                Subtree::Dns(straumr_pki::x509::DnsBase::parse("fuzz.example").unwrap()),
                Subtree::Email(straumr_pki::x509::EmailBase::parse("fuzz.example").unwrap()),
            ],
            excluded: &[
                Subtree::Dns(straumr_pki::x509::DnsBase::parse("no.fuzz.example").unwrap()),
                Subtree::UriHost(straumr_pki::x509::UriBase::parse(".fuzz.example").unwrap()),
                Subtree::Directory(ca_certificate.subject()),
            ],
        })
        .unwrap(),
        certificate_policies(&[&own, &other]).unwrap(),
        policy_mappings(&[straumr_pki::x509::extension::Mapping {
            issuer: &own,
            subject: &other,
        }])
        .unwrap(),
        policy_constraints(straumr_pki::x509::extension::PolicyCounters {
            require_explicit: Some(straumr_pki::x509::CertificateCount(0)),
            inhibit_mapping: Some(straumr_pki::x509::CertificateCount(2)),
        })
        .unwrap(),
        inhibit_any_policy(straumr_pki::x509::CertificateCount(1)),
    ];
    let authority = issue(&name("Fuzz authority"), &keys.leaf, 3, &limits);

    let mut names = subject_alt_name(&[dns("fuzz.example")]).unwrap();
    names.critical = true;
    let nameless = issue(&DistinguishedName::new(), &keys.leaf, 4, &[names]);

    let responder = issue(
        &name("Fuzz responder"),
        &keys.responder,
        5,
        &[
            key_usage(KeyUsageBits::DIGITAL_SIGNATURE).unwrap(),
            extended_key_usage(&[oid::ID_KP_OCSP_SIGNING]).unwrap(),
        ],
    );
    Certificates {
        ca: ca_certificate,
        leaf,
        precertificate,
        authority,
        nameless,
        responder,
        unread: issue(&name("fuzz.example"), &keys.leaf, 6, &[unread_names()]),
        small: Certificate::from_pem(SMALL_CERTIFICATE).unwrap(),
    }
});

/// A `subjectAltName` with a host and one name of each form that is not read, critical.
pub fn unread_names() -> Extension {
    let text = encode_string(tag::TextTag::UTF8_STRING, "a");
    let kind = encode_oid(OidBuf::from_arcs(&[2, 999, 4]).unwrap().as_oid());
    let names = [
        encode_tlv(tag::Tag::primitive::<2>(), b"fuzz.example"),
        // An otherName, an x400Address, an ediPartyName and a registeredID.
        encode_context::<0>(&[kind.clone(), encode_context::<0>(&text)].concat()),
        encode_context::<3>(&encode_sequence(&[])),
        encode_context::<5>(&encode_context::<1>(&text)),
        encode_tlv(tag::Tag::primitive::<8>(), &kind[2..]),
    ];
    Extension {
        oid: OidBuf::from_static(oid::SUBJECT_ALT_NAME),
        critical: true,
        value: encode_sequence(&names.concat()),
    }
}

/// The one log of certificate transparency that is trusted here.
pub static LOG: LazyLock<CtLog> =
    LazyLock::new(|| CtLog::from_spki_der(&public(&KEYS.log).to_spki_der()).unwrap());

/// `bytes` with their length before them, as everything in a list of SCTs has it.
pub fn framed(bytes: &[u8]) -> Vec<u8> {
    let len = u16::try_from(bytes.len()).expect("a short input");
    [&len.to_be_bytes()[..], bytes].concat()
}

/// A timestamp by [`LOG`] over what `data` makes of it.
fn sct(data: impl Fn(&Sct) -> Vec<u8>) -> Vec<u8> {
    let timestamp = 1_700_000_000_000u64.to_be_bytes();
    // Without extensions, by ECDSA with SHA-256, and still without a signature.
    let rest = [0, 0, 4, 3, 0, 0];
    let unsigned = [&[0][..], LOG.log_id().as_bytes(), &timestamp, &rest].concat();
    signed_sct(&unsigned, data).expect("one of version 1")
}

/// The timestamp in `entry` with a new signature by [`LOG`], if it can be read.
pub fn signed_sct(entry: &[u8], data: impl Fn(&Sct) -> Vec<u8>) -> Option<Vec<u8>> {
    let list = parse_sct_list(&framed(&framed(entry))).ok()?;
    let ListedSct::V1(mut sct) = list.first()?.clone() else {
        return None;
    };
    sct.signature = KEYS.log.sign_natural(&data(&sct)).ok()?.to_der();
    sct.to_bytes().ok()
}

/// A timestamp for all of the server certificate, as it comes beside it.
pub fn standalone_sct() -> Vec<u8> {
    let leaf = CERTIFICATES.leaf.to_der();
    sct(|sct| sct.signed_data_for_x509(leaf).unwrap())
}

/// Requests of the leaf's key: one with nothing but a name, one for several names and more,
/// and one that is known by those alone.
pub fn requests() -> [CertificationRequest; 3] {
    let signer = CertSigner::Ecdsa(&KEYS.leaf);
    let name = DistinguishedName::common_name("fuzz.example")
        .with_email_address(straumr_pki::x509::Mailbox::parse("a@fuzz.example").unwrap());
    let nobody = DistinguishedName::new();
    let names = ["fuzz.example", "192.0.2.1", "2001:db8::1"];
    let all = [
        subject_alt_name(&[
            GeneralName::dns("fuzz.example").unwrap(),
            GeneralName::Ip([192, 0, 2, 1].into()),
            GeneralName::email("a@fuzz.example").unwrap(),
            GeneralName::uri("https://fuzz.example/").unwrap(),
            GeneralName::DirectoryName(CERTIFICATES.ca.subject()),
        ])
        .unwrap(),
        // The CA does not go by these.
        basic_constraints(straumr_pki::x509::DeclaredRole::Ca { path_len: None }),
        key_usage(KeyUsageBits::KEY_CERT_SIGN).unwrap(),
    ];
    [
        CertificationRequest::create(&signer, &name, &[]).unwrap(),
        CertificationRequest::create_with_extensions(&signer, &name, &all).unwrap(),
        CertificationRequest::create(&signer, &nobody, &GeneralName::hosts(names).unwrap())
            .unwrap(),
    ]
}

/// A list of the CA with nobody on it, and one with several.
pub fn crls() -> [CertificateRevocationList; 2] {
    let issuer = Issuer::from_certificate(&CERTIFICATES.ca, CertSigner::Ecdsa(&KEYS.ca)).unwrap();
    let builder = |number| {
        issuer
            .crl(
                number,
                Time::utc_checked(2029, 12, 1, 0, 0, 0).expect("valid fixture date"),
                Time::utc_checked(2030, 2, 1, 0, 0, 0).expect("valid fixture date"),
            )
            .unwrap()
    };
    let then = || Time::utc_checked(2028, 1, 1, 0, 0, 0).expect("valid fixture date");
    let mut full = builder(300.into());
    full.revoke(
        straumr_pki::x509::SerialNumber::from_magnitude(&[2]),
        then(),
        Some(RevocationReason::KeyCompromise),
    )
    .revoke(
        straumr_pki::x509::SerialNumber::from_magnitude(&[1; 20]),
        then(),
        None,
    )
    .revoke(
        straumr_pki::x509::SerialNumber::from_magnitude(&[0x80]),
        then(),
        Some(RevocationReason::CertificateHold),
    );
    [builder(1.into()).sign().unwrap(), full.sign().unwrap()]
}

/// A name for each OCSP response about the server certificate, and its DER.
pub fn staples() -> [(&'static str, Vec<u8>); 4] {
    let Certificates {
        ca,
        leaf,
        responder,
        ..
    } = &*CERTIFICATES;
    let from = Time::utc_checked(2029, 12, 31, 0, 0, 0).expect("valid fixture date");
    let until = Some(Time::utc_checked(2030, 1, 7, 0, 0, 0).expect("valid fixture date"));
    let issuer = Issuer::from_certificate(ca, CertSigner::Ecdsa(&KEYS.ca)).unwrap();
    let delegate = Issuer::from_certificate(responder, CertSigner::Ecdsa(&KEYS.responder)).unwrap();
    let good = || {
        issuer
            .ocsp(leaf, OcspCertStatus::Good, from, until)
            .unwrap()
    };
    let revoked = issuer
        .ocsp(
            leaf,
            OcspCertStatus::Revoked {
                revocation_time: Time::utc_checked(2028, 1, 1, 0, 0, 0).unwrap(),
                reason: Some(RevocationReason::Superseded),
            },
            from,
            None,
        )
        .unwrap()
        .responder_id_by_name();
    let der = |builder: Response<'_>| builder.sign().unwrap().to_der().to_vec();
    [
        ("good", der(good())),
        ("revoked", der(revoked)),
        (
            "nonce",
            der(good()
                .hash_algorithm(OcspHash::Sha256)
                .nonce(NONCE)
                .unwrap()),
        ),
        ("delegated", der(good().delegated(&delegate))),
    ]
}

/// The envelope that OpenSSL wrote, and what OpenSSL reads out of it.
pub fn openssl_envelope() -> (Vec<u8>, Vec<u8>) {
    (
        pem_decode(
            OPENSSL_ENVELOPE,
            straumr_crypto::der::PemLabel::EncryptedPrivateKey,
        )
        .unwrap(),
        pem_decode(OPENSSL_PLAIN, straumr_crypto::der::PemLabel::PrivateKey).unwrap(),
    )
}

/// One record with the whole ClientHello.
pub fn client_hello() -> Vec<u8> {
    let (digits, _) = CLIENT_HELLO.trim().as_bytes().as_chunks::<2>();
    let hello: Vec<u8> = digits
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect();
    [&[0x16, 3, 1][..], &framed(&hello)].concat()
}
