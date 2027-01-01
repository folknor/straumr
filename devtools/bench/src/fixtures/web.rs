//! The PKI inputs that are shaped as on the public web: full names, the
//! extensions that public authorities put into certificates, issuers without
//! P-256 keys, stapled responses, CRLs with a reason for each entry, and a
//! bundle of roots.
//!
//! * `pki/web-{p384,rsa}/`: a root, one intermediate and two leaves for the same
//!   names and key, `few` with 3 DNS names and `many` with 100, some of them
//!   wildcards. In both the last name, a wildcard, is the only one that matches
//!   the hostname of the manifest. For each leaf the responses `ocsp-NAMES-issuer`
//!   (signed by the intermediate), `ocsp-NAMES-delegated` (by a responder whose
//!   certificate it carries, with `ocsp-nocheck`) and `ocsp-NAMES-revoked`.
//!   `p384` has P-384 authorities and a P-256 leaf. `rsa` has a root of 4096
//!   bits, an intermediate of 3072 and a leaf of 2048, all signing PKCS#1 v1.5
//!   over SHA-256.
//! * `pki/crl-5k-{random,reasons}/`: the files of the other CRL fixtures, under
//!   P-384 authorities. The entries have random serials of 16 bytes in random
//!   order and dates over a year. The two lists differ only by the reason on
//!   each entry.
//! * `pki/roots/`: `bundle.pem`, 120 roots of about the mix of keys that Mozilla's
//!   have, each with a key of its own but for a few renewals, which share name
//!   and key with an earlier one.
//! * `pki/roots-bundled/`: a manifest with count and digest of the roots compiled
//!   into the crate, so that a run on another bundle does not pass for the same.
//! * `pki/keys/NAME.p8e`: the leaf keys of `tls/NAME/`, encrypted as OpenSSL does
//!   (PBKDF2 with HMAC-SHA-256, AES-256-CBC), under [`PASSWORD`].
//!
//! The SCTs in the leaves have the right structure and signatures of nobody.

use super::FixtureDrbg;
use super::{
    Issuers, Key, LEAF_SERIAL, Manifest, REVOKED_SERIAL, VERIFY_AT, drbg, failed, magnitude, time,
    write,
};
use crate::common::Failure;
use std::collections::BTreeSet;
use std::path::Path;
use straumr_crypto::der::{
    Oid, encode_integer, encode_null, encode_oid, encode_sequence, encode_string, encode_tlv, tag,
};
use straumr_crypto::ec::{CurveId, EcdsaPrivateKey};
use straumr_crypto::hash::Sha256;
use straumr_crypto::keys::pbes2::{self, CipherChoice, Pbes2Params, Prf};
use straumr_crypto::rng::RngCore as _;
use straumr_crypto::rsa::RsaPrivateKey;
use straumr_pki::issue::Issuer;
use straumr_pki::x509::{
    Certificate, DistinguishedName, Extension, GeneralName, KeyUsageBits, OcspCertStatus,
    PolicyOid, RevocationReason, Time, Validity, extension, oid,
};

use crate::manifest::{PASSWORD, bundled_roots};

/// The hostname that the last name of each leaf matches.
const WEB_HOST: &str = "api.eu.shop.example";
const WEB_WILDCARD: &str = "*.eu.shop.example";

/// `id-pe-authorityInfoAccess` and its two access methods.
const AUTHORITY_INFO_ACCESS: Oid<'static> = straumr_crypto::oid!(1, 3, 6, 1, 5, 5, 7, 1, 1);
const ACCESS_OCSP: Oid<'static> = straumr_crypto::oid!(1, 3, 6, 1, 5, 5, 7, 48, 1);
const ACCESS_CA_ISSUERS: Oid<'static> = straumr_crypto::oid!(1, 3, 6, 1, 5, 5, 7, 48, 2);

/// "Organization validated" of the CA/Browser Forum, and one of the long
/// identifiers that authorities have for their own policies.
const POLICY_OV: PolicyOid = PolicyOid::from_static(straumr_crypto::oid!(2, 23, 140, 1, 2, 2));
const POLICY_OWN: PolicyOid = PolicyOid::from_static(straumr_crypto::oid!(
    1, 3, 6, 1, 4, 1, 99_999, 131_072, 20, 2, 1, 31
));

/// The number of entries of the CRLs.
const CRL_ENTRIES: usize = 5_000;

/// How many roots the bundle has, renewals included.
const ROOTS: usize = 120;
const RENEWALS: usize = 4;

type Drbg = FixtureDrbg<Sha256>;

pub fn generate(out: &Path) -> Result<u64, Failure> {
    let mut n = 0;
    for kind in [Web::P384, Web::Rsa] {
        n += web_fixture(&out.join(format!("pki/web-{}", kind.fixture_token())), kind)?;
    }
    n += crl_fixture(&out.join("pki/crl-5k-random"), false)?;
    n += crl_fixture(&out.join("pki/crl-5k-reasons"), true)?;
    n += roots_fixture(&out.join("pki/roots"))?;
    n += bundled_fixture(&out.join("pki/roots-bundled"))?;
    for name in ["ecdsa-p256", "ecdsa-p384", "rsa2048", "rsa3072", "mldsa65"] {
        n += encrypted_key(out, name)?;
    }
    Ok(n)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Web {
    P384,
    Rsa,
}

impl Web {
    fn fixture_token(self) -> &'static str {
        match self {
            Self::P384 => "p384",
            Self::Rsa => "rsa",
        }
    }
}

fn ec(curve: CurveId, rng: &mut Drbg) -> Result<Key, Failure> {
    EcdsaPrivateKey::try_generate(curve, rng)
        .map(Key::Ecdsa)
        .map_err(failed("EC key generation"))
}

fn rsa(bits: u32, rng: &mut Drbg) -> Result<Key, Failure> {
    RsaPrivateKey::try_generate(bits, rng)
        .map(|key| Key::Rsa(Box::new(key)))
        .map_err(failed("RSA key generation"))
}

fn name(common: &str) -> DistinguishedName {
    DistinguishedName::common_name(common)
        .with_organization("Straumr Bench Trust Services AS")
        .with_country("NO")
}

/// An authority: its name, key and certificate.
struct Authority {
    key: Key,
    cert: Certificate,
}

impl Authority {
    fn root(common: &str, key: Key, serial: u64, validity: &Validity) -> Result<Self, Failure> {
        let name = name(common).with_organizational_unit("Public Root Authorities");
        let public = key.public();
        let extensions = [
            extension::basic_constraints(straumr_pki::x509::DeclaredRole::Ca { path_len: None }),
            extension::key_usage(
                KeyUsageBits::KEY_CERT_SIGN
                    | KeyUsageBits::CRL_SIGN
                    | KeyUsageBits::DIGITAL_SIGNATURE,
            )
            .map_err(failed("fixture usage"))?,
            extension::subject_key_identifier(
                &straumr_pki::x509::KeyIdentifier::of(&public).map_err(failed("key identifier"))?,
            ),
        ];
        let cert = key.issue(None, &name, &public, validity, serial, &extensions)?;
        Ok(Self { key, cert })
    }

    fn key_identifier(&self) -> Result<Extension, Failure> {
        let identifier = self
            .cert
            .subject_key_identifier()
            .map_err(failed("key identifier"))?
            .ok_or("an authority has a key identifier")?;
        Ok(extension::authority_key_identifier(&identifier))
    }

    /// An intermediate below this one, with the eight extensions of one.
    fn intermediate(&self, common: &str, key: Key, serial: u64) -> Result<Self, Failure> {
        let name = name(common);
        let public = key.public();
        let extensions = [
            extension::basic_constraints(straumr_pki::x509::DeclaredRole::Ca {
                path_len: Some(straumr_pki::x509::CertificateCount(0)),
            }),
            extension::key_usage(
                KeyUsageBits::KEY_CERT_SIGN
                    | KeyUsageBits::CRL_SIGN
                    | KeyUsageBits::DIGITAL_SIGNATURE,
            )
            .map_err(failed("fixture usage"))?,
            extension::extended_key_usage(&[
                oid::ID_KP_SERVER_AUTH,
                oid::ID_KP_CLIENT_AUTH,
                oid::ID_KP_OCSP_SIGNING,
            ])
            .map_err(failed("fixture extension"))?,
            extension::subject_key_identifier(
                &straumr_pki::x509::KeyIdentifier::of(&public).map_err(failed("key identifier"))?,
            ),
            self.key_identifier()?,
            information_access(None, "http://pki.bench.example/certs/root.cer"),
            policies(),
            extension::crl_distribution_points(&["http://pki.bench.example/crls/root.crl"])
                .map_err(failed("fixture extension"))?,
        ];
        let validity =
            Validity::new(time(2023, 9, 1), time(2033, 9, 1)).map_err(failed("validity"))?;
        let cert = self.key.issue(
            Some(&self.cert),
            &name,
            &public,
            &validity,
            serial,
            &extensions,
        )?;
        Ok(Self { key, cert })
    }

    /// A server's certificate below this one, with the ten extensions of one.
    fn leaf(&self, key: &Key, names: &[String], serial: u64) -> Result<Certificate, Failure> {
        let subject = DistinguishedName::common_name("shop.example")
            .with_organizational_unit("Web Operations")
            .with_organization("Example Shop International AS")
            .with_country("NO");
        let public = key.public();
        let names: Vec<_> = GeneralName::hosts(names).map_err(failed("names"))?;
        let extensions = [
            extension::basic_constraints(straumr_pki::x509::DeclaredRole::EndEntity),
            extension::key_usage(KeyUsageBits::DIGITAL_SIGNATURE)
                .map_err(failed("fixture extension"))?,
            extension::extended_key_usage(&[oid::ID_KP_SERVER_AUTH, oid::ID_KP_CLIENT_AUTH])
                .map_err(failed("fixture extension"))?,
            extension::subject_key_identifier(
                &straumr_pki::x509::KeyIdentifier::of(&public).map_err(failed("key identifier"))?,
            ),
            self.key_identifier()?,
            information_access(
                Some("http://ocsp.bench.example"),
                "http://pki.bench.example/certs/issuing-ca-3.cer",
            ),
            extension::subject_alt_name(&names).map_err(failed("fixture extension"))?,
            policies(),
            extension::crl_distribution_points(&[
                "http://pki.bench.example/crls/issuing-ca-3/17.crl",
            ])
            .map_err(failed("fixture extension"))?,
            sct_list(serial)?,
        ];
        self.key.issue(
            Some(&self.cert),
            &subject,
            &public,
            &Validity::new(time(2026, 4, 20), time(2026, 7, 19)).map_err(failed("validity"))?,
            serial,
            &extensions,
        )
    }

    /// The certificate of a responder for this authority.
    fn responder(&self, key: &Key, serial: u64) -> Result<Certificate, Failure> {
        let public = key.public();
        let extensions = [
            extension::basic_constraints(straumr_pki::x509::DeclaredRole::EndEntity),
            extension::key_usage(KeyUsageBits::DIGITAL_SIGNATURE)
                .map_err(failed("fixture extension"))?,
            extension::extended_key_usage(&[oid::ID_KP_OCSP_SIGNING])
                .map_err(failed("fixture extension"))?,
            extension::subject_key_identifier(
                &straumr_pki::x509::KeyIdentifier::of(&public).map_err(failed("key identifier"))?,
            ),
            self.key_identifier()?,
            Extension {
                oid: oid::ID_PKIX_OCSP_NOCHECK.into(),
                critical: false,
                value: encode_null(),
            },
        ];
        self.key.issue(
            Some(&self.cert),
            &name("Straumr Bench OCSP Responder 41"),
            &public,
            &Validity::new(time(2026, 5, 20), time(2026, 6, 19)).map_err(failed("validity"))?,
            serial,
            &extensions,
        )
    }
}

fn uri(uri: &str) -> Vec<u8> {
    encode_tlv(tag::Tag::primitive::<6>(), uri.as_bytes())
}

/// `authorityInfoAccess`, for which the crate has no writer.
fn information_access(ocsp: Option<&str>, issuers: &str) -> Extension {
    let access = |method, at| encode_sequence(&[encode_oid(method), uri(at)].concat());
    let mut body = ocsp.map_or_else(Vec::new, |at| access(ACCESS_OCSP, at));
    body.extend(access(ACCESS_CA_ISSUERS, issuers));
    Extension {
        oid: AUTHORITY_INFO_ACCESS.into(),
        critical: false,
        value: encode_sequence(&body),
    }
}

/// `certificatePolicies` with the address of a practice statement at the second,
/// which the crate's writer leaves out.
fn policies() -> Extension {
    let statement = encode_string(
        tag::TextTag::IA5_STRING,
        "https://pki.bench.example/repository",
    );
    let qualifier = encode_sequence(&[encode_oid(oid::CPS_URI), statement].concat());
    let own = [encode_oid(POLICY_OWN.oid()), encode_sequence(&qualifier)].concat();
    Extension {
        value: encode_sequence(
            &[
                encode_sequence(&encode_oid(POLICY_OV.oid())),
                encode_sequence(&own),
            ]
            .concat(),
        ),
        ..extension::certificate_policies(&[&POLICY_OV]).expect("one policy")
    }
}

/// Two timestamps with the structure of real ones (RFC 6962 section 3.2), and
/// signatures of nobody.
fn sct_list(serial: u64) -> Result<Extension, Failure> {
    let mut rng = drbg(&format!("straumr-bench/pki/web/sct/{serial}"));
    let mut random = || {
        let mut bytes = [0; 32];
        rng.try_fill_bytes(&mut bytes)
            .map(|()| bytes)
            .map_err(failed("fixture randomness"))
    };
    let prefixed = |bytes: &[u8]| {
        let length = u16::try_from(bytes.len()).map_err(|e| e.to_string())?;
        Ok::<_, Failure>([&length.to_be_bytes()[..], bytes].concat())
    };
    let mut scts = Vec::new();
    for _ in 0..2 {
        let log_id = random()?;
        let (mut r, mut s) = (random()?, random()?);
        // Positive, and of one length.
        r[0] = 0x40 | r[0] >> 2;
        s[0] = 0x40 | s[0] >> 2;
        let signature = encode_sequence(&[encode_integer(&r), encode_integer(&s)].concat());
        let timestamp: u64 = 1_776_643_200_000;
        let sct = [
            // Version 1.
            &[0][..],
            &log_id,
            &timestamp.to_be_bytes(),
            // No extensions, then SHA-256 and ECDSA.
            &[0, 0, 4, 3],
            &prefixed(&signature)?,
        ]
        .concat();
        scts.extend(prefixed(&sct)?);
    }
    let list =
        straumr_pki::x509::sct::parse_sct_list(&prefixed(&scts)?).map_err(failed("SCT list"))?;
    extension::sct_list(&list).map_err(failed("SCT list"))
}

/// The names of a leaf: `count` of them, the last of which matches [`WEB_HOST`].
fn web_names(count: usize) -> Vec<String> {
    let mut names = vec!["shop.example".to_owned(), "www.shop.example".to_owned()];
    for i in names.len()..count - 1 {
        names.push(if i % 5 == 0 {
            format!("*.region{i:02}.shop.example")
        } else {
            format!("store{i:02}.shop.example")
        });
    }
    names.push(WEB_WILDCARD.to_owned());
    names
}

fn authorities(kind: Web, rng: &mut Drbg) -> Result<(Authority, Authority), Failure> {
    let (root_key, key) = match kind {
        Web::P384 => (ec(CurveId::P384, rng)?, ec(CurveId::P384, rng)?),
        Web::Rsa => (rsa(4096, rng)?, rsa(3072, rng)?),
    };
    let validity = Validity::new(time(2015, 6, 4), time(2040, 6, 4)).map_err(failed("validity"))?;
    let root = Authority::root(
        "Straumr Bench Global Root G2",
        root_key,
        0x1122_3344,
        &validity,
    )?;
    let issuing = root.intermediate("Straumr Bench TLS OV Issuing CA 3", key, 0x5566_7788)?;
    Ok((root, issuing))
}

fn web_fixture(dir: &Path, kind: Web) -> Result<u64, Failure> {
    let mut rng = drbg(&format!("straumr-bench/pki/web-{}", kind.fixture_token()));
    let (root, issuing) = authorities(kind, &mut rng)?;
    let (leaf_key, responder_key) = match kind {
        Web::P384 => (ec(CurveId::P256, &mut rng)?, ec(CurveId::P256, &mut rng)?),
        Web::Rsa => (rsa(2048, &mut rng)?, rsa(2048, &mut rng)?),
    };
    let responder = issuing.responder(&responder_key, 0x3000_0001)?;
    let mut n = 0;
    n += write(dir, "root.der", root.cert.to_der())?;
    n += write(dir, "intermediate.der", issuing.cert.to_der())?;
    n += write(dir, "leaf-key.p8", &leaf_key.pkcs8())?;
    let (names_few, names_many) = (3, 100);
    for (names, count, serial) in [
        ("few", names_few, 0x2000_0001),
        ("many", names_many, 0x2000_0002),
    ] {
        let leaf = issuing.leaf(&leaf_key, &web_names(count), serial)?;
        n += write(dir, &format!("leaf-{names}.der"), leaf.to_der())?;
        let (since, until) = (time(2026, 5, 30), time(2026, 6, 6));
        let issuer = Issuer::from_certificate(&issuing.cert, issuing.key.signer())
            .map_err(failed("issuer"))?;
        let delegate = Issuer::from_certificate(&responder, responder_key.signer())
            .map_err(failed("responder"))?;
        let response = |status| {
            issuer
                .ocsp(&leaf, status, since, Some(until))
                .map_err(failed("OCSP response"))
        };
        let revoked = OcspCertStatus::Revoked {
            revocation_time: time(2026, 5, 25),
            reason: Some(RevocationReason::Superseded),
        };
        for (what, response) in [
            ("issuer", response(OcspCertStatus::Good)?),
            (
                "delegated",
                response(OcspCertStatus::Good)?.delegated(&delegate),
            ),
            ("revoked", response(revoked)?),
        ] {
            let signed = response.sign().map_err(failed("OCSP response"))?;
            n += write(dir, &format!("ocsp-{names}-{what}.der"), signed.to_der())?;
        }
    }
    let text = Manifest::Web {
        kind: kind.fixture_token().into(),
        issuer_key: straumr_bench::plan::key_name(issuing.cert.decoded_key()),
        subject_key: straumr_bench::plan::key_name(&leaf_key.public()),
        verification_time: VERIFY_AT.into(),
        hostname: WEB_HOST.into(),
        names_few,
        names_many,
    }
    .encode()?;
    n += write(dir, "manifest.json", text.as_bytes())?;
    Ok(n)
}

/// The two lists draw the same keys, serials and dates from one seed.
fn crl_fixture(dir: &Path, reasons: bool) -> Result<u64, Failure> {
    const REASONS: [RevocationReason; 5] = [
        RevocationReason::KeyCompromise,
        RevocationReason::Superseded,
        RevocationReason::CessationOfOperation,
        RevocationReason::AffiliationChanged,
        RevocationReason::PrivilegeWithdrawn,
    ];
    let mut rng = drbg("straumr-bench/pki/crl-5k");
    let (root, issuing) = authorities(Web::P384, &mut rng)?;
    let leaf_key = ec(CurveId::P256, &mut rng)?;
    let names = web_names(3);
    let good = issuing.leaf(&leaf_key, &names, LEAF_SERIAL)?;
    let revoked = issuing.leaf(&leaf_key, &names, REVOKED_SERIAL)?;

    let issuer =
        Issuer::from_certificate(&issuing.cert, issuing.key.signer()).map_err(failed("issuer"))?;
    let mut list = issuer
        .crl(4711.into(), time(2026, 5, 31), time(2026, 6, 10))
        .map_err(failed("CRL"))?;
    let mut seen = BTreeSet::new();
    for i in 0..CRL_ENTRIES {
        let reason = reasons.then(|| REASONS[i % REASONS.len()]);
        if i + 1 == CRL_ENTRIES {
            // The one that a leaf has, which a scan would find last.
            list.revoke(
                straumr_pki::x509::SerialNumber::from_magnitude(&magnitude(REVOKED_SERIAL)),
                revoked_at(i),
                reason,
            );
            break;
        }
        let mut serial = [0; 16];
        rng.try_fill_bytes(&mut serial)
            .map_err(failed("fixture randomness"))?;
        // Positive, and all of one length.
        serial[0] = 0x40 | serial[0] >> 2;
        if !seen.insert(serial) {
            return Err("a random serial came twice".to_owned().into());
        }
        list.revoke(
            straumr_pki::x509::SerialNumber::from_magnitude(&serial),
            revoked_at(i),
            reason,
        );
    }
    let list = list.sign().map_err(failed("CRL"))?;

    let mut n = 0;
    n += write(dir, "root.der", root.cert.to_der())?;
    n += write(dir, "intermediate.der", issuing.cert.to_der())?;
    n += write(dir, "leaf.der", good.to_der())?;
    n += write(dir, "leaf-revoked.der", revoked.to_der())?;
    n += write(dir, "crl.der", list.to_der())?;
    let text = Manifest::Crl {
        verification_time: VERIFY_AT.into(),
        hostname: WEB_HOST.into(),
        crl_entries: CRL_ENTRIES,
        entries_with_reason: if reasons { CRL_ENTRIES } else { 0 },
        p256_issuers: Issuers::Refused,
    }
    .encode()?;
    n += write(dir, "manifest.json", text.as_bytes())?;
    Ok(n)
}

/// Some moment of the year before the list was made.
fn revoked_at(i: usize) -> Time {
    // Bounded by the remainders.
    let part = |modulus: usize| u8::try_from(i % modulus).unwrap_or(0);
    Time::utc_checked(
        2025,
        1 + part(12),
        1 + part(28),
        part(24),
        part(60),
        part(59),
    )
    .expect("valid fixture date")
}

fn roots_fixture(dir: &Path) -> Result<u64, Failure> {
    let mut rng = drbg("straumr-bench/pki/roots");
    let mut text = String::new();
    let mut renewed = Vec::new();
    for i in 0..ROOTS - RENEWALS {
        // Half of them with 4096 bits, a quarter each with 2048 and P-384.
        let key = match i % 4 {
            0 | 1 => rsa(4096, &mut rng)?,
            2 => rsa(2048, &mut rng)?,
            _ => ec(CurveId::P384, &mut rng)?,
        };
        let validity =
            Validity::new(time(2012, 3, 1), time(2037, 3, 1)).map_err(failed("validity"))?;
        let common = format!("Straumr Bench Root Certification Authority {i:03}");
        let serial = 0x0100_0000 + i as u64;
        let root = Authority::root(&common, key, serial, &validity)?;
        text.push_str(&root.cert.to_pem());
        if renewed.len() < RENEWALS {
            renewed.push((common, root.key, serial));
        }
    }
    for (common, key, serial) in renewed {
        let validity =
            Validity::new(time(2022, 3, 1), time(2047, 3, 1)).map_err(failed("validity"))?;
        let root = Authority::root(&common, key, serial + 0x0100_0000, &validity)?;
        text.push_str(&root.cert.to_pem());
    }
    let count = Manifest::Roots { roots: ROOTS }.encode()?;
    Ok(write(dir, "bundle.pem", text.as_bytes())? + write(dir, "manifest.json", count.as_bytes())?)
}

fn bundled_fixture(dir: &Path) -> Result<u64, Failure> {
    let (count, digest) = bundled_roots();
    let text = Manifest::Bundled {
        roots: count,
        sha256: digest,
    }
    .encode()?;
    write(dir, "manifest.json", text.as_bytes())
}

fn encrypted_key(out: &Path, name: &str) -> Result<u64, Failure> {
    let plain = straumr_bench::fixture::Fixture::Object
        .read(&out.join(format!("tls/{name}/leaf-key.p8")))?;
    let params = Pbes2Params::new(
        Prf::Sha256,
        Pbes2Params::MIN_ITERATIONS,
        CipherChoice::Aes256Cbc,
        16,
    )
    .map_err(failed("key encryption parameters"))?;
    let mut rng = drbg(&format!("straumr-bench/pki/keys/{name}"));
    let encrypted = pbes2::encrypt(
        pbes2::Plaintext(&plain),
        straumr_crypto::kdf::Password(PASSWORD.as_bytes()),
        &params,
        &mut rng,
    )
    .map_err(failed("key encryption"))?;
    write(&out.join("pki/keys"), &format!("{name}.p8e"), &encrypted)
}
