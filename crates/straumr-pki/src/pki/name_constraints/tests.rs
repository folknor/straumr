use super::*;

use crate::pki::test_support::*;
use crate::pki::{
    CrlStore, RootCertStore,
    search::{ChainPurpose, Verifier},
};
use crate::pki::{identity::dns_name_matches, is_self_signed};
use crate::refusal::expect::*;
use crate::x509::oid;
use crate::x509::{Certificate, CertificateInspection, DistinguishedName, Time};

mod directory;
mod dns_and_ip;
mod email_and_uri;
mod propagation;

// ======================================================================
// RFC 5280 §4.2.1.10 - rfc822Name / uniformResourceIdentifier /
// directoryName subtrees, criticality-independent enforcement, and the
// fail-closed rule for subtree forms the crate cannot evaluate.
// ======================================================================

/// Builds `root → int → leaf`. `root_nc` / `int_nc` are optional
/// `nameConstraints` extensions for the root / intermediate. The
/// intermediate has subject `int_subject` and SAN `int_sans`, the leaf
/// subject `leaf_subject` and SAN `leaf_sans`; an empty SAN slice means
/// "no subjectAltName extension at all" (the CN fallback keys off
/// extension presence). `leaf_extra` is appended to the leaf's
/// extensions verbatim (raw SAN encodings the typed builder cannot
/// express). They are signed without the checks of issuance, which refuses
/// constraints that a verifier has to deal with. Returns `(root, int, leaf)`.
#[allow(clippy::too_many_arguments)]
fn build_nc_chain(
    root_nc: Option<crate::x509::Extension>,
    int_nc: Option<crate::x509::Extension>,
    int_subject: &DistinguishedName,
    int_sans: &[crate::x509::GeneralName],
    leaf_subject: &dyn crate::x509::ToName,
    leaf_sans: &[crate::x509::GeneralName],
    leaf_extra: &[crate::x509::Extension],
) -> (
    CertificateInspection,
    CertificateInspection,
    CertificateInspection,
) {
    use crate::x509::{
        CertSigner, Extension, KeyUsageBits,
        extension::{basic_constraints, extended_key_usage, key_usage, subject_alt_name},
    };
    use straumr_crypto::ec::{CurveId, EcdsaPrivateKey};

    let mut rng = straumr_test_crypto::drbg(b"nc-forms", b"n");
    let root_key = EcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
    let int_key = EcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
    let leaf_key = EcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
    let root_signer = CertSigner::Ecdsa(&root_key);
    let int_signer = CertSigner::Ecdsa(&int_key);
    let root_name = DistinguishedName::common_name("nc-forms-root");

    let mut root_exts: alloc::vec::Vec<Extension> = alloc::vec![
        basic_constraints(crate::x509::DeclaredRole::Ca { path_len: None }),
        key_usage(KeyUsageBits::KEY_CERT_SIGN | KeyUsageBits::CRL_SIGN).unwrap(),
    ];
    root_exts.extend(root_nc);
    let root = Certificate::fixture_with_extensions(
        &root_signer,
        &root_name,
        &root_name,
        &root_signer.public_key(),
        &validity(),
        1,
        &root_exts,
    );

    let mut int_exts: alloc::vec::Vec<Extension> = alloc::vec![
        basic_constraints(crate::x509::DeclaredRole::Ca {
            path_len: Some(crate::x509::CertificateCount(0))
        }),
        key_usage(KeyUsageBits::KEY_CERT_SIGN | KeyUsageBits::CRL_SIGN).unwrap(),
    ];
    int_exts.extend(int_nc);
    if !int_sans.is_empty() {
        int_exts.push(subject_alt_name(int_sans).unwrap());
    }
    let int_pub = straumr_crypto::keys::AnyPublicKey::Ecdsa(int_key.public_key());
    let int = Certificate::fixture_with_extensions(
        &root_signer,
        &root_name,
        int_subject,
        &int_pub,
        &validity(),
        2,
        &int_exts,
    );

    let mut leaf_exts = alloc::vec![
        basic_constraints(crate::x509::DeclaredRole::EndEntity),
        key_usage(KeyUsageBits::DIGITAL_SIGNATURE).unwrap(),
        extended_key_usage(&[oid::ID_KP_SERVER_AUTH]).unwrap(),
    ];
    if !leaf_sans.is_empty() {
        // Peer names include malformed mailboxes and relative URIs.
        let body: Vec<_> = leaf_sans
            .iter()
            .flat_map(crate::x509::GeneralName::to_der)
            .collect();
        leaf_exts.push(Extension {
            oid: oid::SUBJECT_ALT_NAME.into(),
            critical: leaf_subject.to_name().unwrap().is_empty(),
            value: straumr_crypto::der::encode_sequence(&body),
        });
    }
    leaf_exts.extend_from_slice(leaf_extra);
    let leaf_pub = straumr_crypto::keys::AnyPublicKey::Ecdsa(leaf_key.public_key());
    let leaf = Certificate::fixture_with_extensions(
        &int_signer,
        int_subject,
        leaf_subject,
        &leaf_pub,
        &validity(),
        3,
        &leaf_exts,
    );
    (root, int, leaf)
}

/// Verifies `[leaf, int]` anchored at `root` under the modern policy.
fn verify_nc_chain(
    root: &impl AsRef<[u8]>,
    int: &impl AsRef<[u8]>,
    leaf: &impl AsRef<[u8]>,
) -> Result<(), Error> {
    let mut store = RootCertStore::new();
    store
        .add_der(root.as_ref())
        .map_err(|_| Error::from(Fault::from(Reason::Malformed(None))))?;
    let now = Time::fixture();
    Verifier::new(
        &store,
        &CrlStore::new(),
        &now,
        &policy(),
        ChainPurpose::Server,
    )
    .verify(&[leaf.as_ref().to_vec(), int.as_ref().to_vec()])
    .map(|_| ())
    .map_err(Into::into)
}

/// `name_constraints(permitted, excluded)` with the criticality flag set
/// to `critical` (the builder always emits it critical).
fn nc_ext(
    permitted: &[crate::x509::GeneralName],
    excluded: &[crate::x509::GeneralName],
    critical: bool,
) -> crate::x509::Extension {
    let mut ext = crate::x509::extension::name_constraints(crate::x509::ConstraintSet {
        permitted: &crate::x509::Subtree::fixture_bases(permitted),
        excluded: &crate::x509::Subtree::fixture_bases(excluded),
    })
    .unwrap();
    ext.critical = critical;
    ext
}

/// A `nameConstraints` extension whose subtree bases are supplied as raw
/// `GeneralName` TLVs - for shapes the typed builder cannot express (IP
/// address + arbitrary mask, otherName, a Name in a non-conventional RDN order).
fn nc_ext_raw(
    permitted: &[Vec<u8>],
    excluded: &[Vec<u8>],
    critical: bool,
) -> crate::x509::Extension {
    use straumr_crypto::der::{encode_context, encode_sequence};
    let subtrees =
        |bases: &[Vec<u8>]| -> Vec<u8> { bases.iter().flat_map(|b| encode_sequence(b)).collect() };
    let mut body = Vec::new();
    if !permitted.is_empty() {
        body.extend_from_slice(&encode_context::<0>(&subtrees(permitted)));
    }
    if !excluded.is_empty() {
        body.extend_from_slice(&encode_context::<1>(&subtrees(excluded)));
    }
    crate::x509::Extension {
        oid: oid::NAME_CONSTRAINTS.into(),
        critical,
        value: encode_sequence(&body),
    }
}

/// A raw DER `Name` from `(attribute OID, string tag, value)` RDNs, in
/// the order given.
fn raw_name(rdns: &[(Oid<'_>, u8, &str)]) -> Vec<u8> {
    use straumr_crypto::der::{encode_oid, encode_sequence, encode_string, encode_tlv, tag};
    let body: Vec<u8> = rdns
        .iter()
        .flat_map(|&(o, t, v)| {
            let atv = encode_sequence(
                &[
                    encode_oid(o),
                    encode_string(straumr_crypto::der::tag::TextTag::new(t).unwrap(), v),
                ]
                .concat(),
            );
            encode_tlv(tag::Tag::SET, &atv)
        })
        .collect();
    encode_sequence(&body)
}

/// Verifies a leaf with subject `leaf_subject` and SAN `leaf_sans` under
/// an intermediate carrying `nc`.
fn leaf_under(
    nc: crate::x509::Extension,
    leaf_subject: &dyn crate::x509::ToName,
    leaf_sans: &[crate::x509::GeneralName],
) -> Result<(), Error> {
    let (root, int, leaf) = build_nc_chain(
        None,
        Some(nc),
        &DistinguishedName::common_name("nc-forms-int"),
        &[],
        leaf_subject,
        leaf_sans,
        &[],
    );
    verify_nc_chain(&root, &int, &leaf)
}

fn corp_dn(cn: &str) -> DistinguishedName {
    DistinguishedName::common_name(cn)
        .with_country("US")
        .with_organization("Corp")
}

fn corp_base() -> crate::x509::GeneralName {
    crate::x509::GeneralName::DirectoryName(
        DistinguishedName::new()
            .with_country("US")
            .with_organization("Corp")
            .to_name()
            .unwrap(),
    )
}

/// Regression: an excluded subtree that is no domain, host or mailbox was
/// compared as text, matched nothing and so excluded nothing.
#[test]
fn nc_invalid_constraint_excludes_all_names_of_its_form_and_permits_none() {
    use crate::x509::GeneralName::{Dns, Email, Uri};
    let cn = DistinguishedName::common_name("leaf");
    let dns = Dns("host.victim.example".into());
    let email = Email("a@host.victim.example".into());
    let uri = Uri("https://host.victim.example/".into());
    let cases = [
        (Dns("*.victim.example".into()), &dns, &email, NameForm::Dns),
        (Dns(".".into()), &dns, &email, NameForm::Dns),
        (Dns("..victim.example".into()), &dns, &email, NameForm::Dns),
        (Dns("victim.example..".into()), &dns, &email, NameForm::Dns),
        (Dns("victim.example ".into()), &dns, &email, NameForm::Dns),
        (Email(String::new().into()), &email, &dns, NameForm::Email),
        (
            Email("@victim.example".into()),
            &email,
            &dns,
            NameForm::Email,
        ),
        (
            Email("*.victim.example".into()),
            &email,
            &dns,
            NameForm::Email,
        ),
        (
            Email("a@.victim.example".into()),
            &email,
            &dns,
            NameForm::Email,
        ),
        (
            Email("a@b@victim.example".into()),
            &email,
            &dns,
            NameForm::Email,
        ),
        (Uri(String::new().into()), &uri, &dns, NameForm::Uri),
        (
            Uri("https://victim.example".into()),
            &uri,
            &dns,
            NameForm::Uri,
        ),
        (Uri("*.victim.example".into()), &uri, &dns, NameForm::Uri),
    ];
    let none: &[Vec<u8>] = &[];
    for (base, name, other, form) in cases {
        let encoded = [base.to_der()];
        let one = encoded.as_slice();
        // `fixture_bases` would take the host out of a URL.
        let bases = match &base {
            Uri(text) => alloc::vec![crate::x509::Subtree::UriHost(text.as_str().into())],
            other => crate::x509::Subtree::fixture_bases(core::slice::from_ref(other)),
        };
        assert!(
            crate::x509::extension::name_constraints(crate::x509::ConstraintSet {
                permitted: &bases,
                excluded: &[]
            })
            .is_err(),
            "{base:?}"
        );
        for (permitted, excluded) in [(none, one), (one, none)] {
            assert_eq!(
                why(leaf_under(
                    nc_ext_raw(permitted, excluded, true),
                    &cn,
                    core::slice::from_ref(name)
                )),
                Fault::at(Reason::NameConstraint(form), crate::ChainIndex(0)),
                "{base:?}"
            );
            // Names of another form are none of its business.
            leaf_under(
                nc_ext_raw(permitted, excluded, true),
                &cn,
                core::slice::from_ref(other),
            )
            .unwrap_or_else(|e| panic!("{base:?}: {e:?}"));
        }
    }
}

/// An underscore is a character like others, in names and in constraints.
#[test]
fn nc_names_with_an_underscore() {
    use crate::x509::GeneralName::{Dns, Email};
    let cn = DistinguishedName::common_name("leaf");
    let dns = |name: &str| Dns(name.into());
    let email = |name: &str| Email(name.into());
    for (base, name, inside, form) in [
        (dns("a_b.example"), dns("a_b.example"), true, NameForm::Dns),
        (
            dns("a_b.example"),
            dns("x.a_b.example"),
            true,
            NameForm::Dns,
        ),
        (dns("a_b.example"), dns("a-b.example"), false, NameForm::Dns),
        (
            email("a_b.example"),
            email("u@a_b.example"),
            true,
            NameForm::Email,
        ),
        (
            email("a_b.example"),
            email("u@a-b.example"),
            false,
            NameForm::Email,
        ),
    ] {
        let (base, name) = ([base], [name]);
        let refused = Fault::at(Reason::NameConstraint(form), crate::ChainIndex(0));
        let permitted = leaf_under(nc_ext(&base, &[], true), &cn, &name);
        let excluded = leaf_under(nc_ext(&[], &base, true), &cn, &name);
        let (accepts, refuses) = if inside {
            (permitted, excluded)
        } else {
            (excluded, permitted)
        };
        assert_eq!(accepts, Ok(()), "{base:?} {name:?}");
        assert_eq!(why(refuses), refused, "{base:?} {name:?}");
    }
    // A wildcard covers the excluded host.
    assert_eq!(
        why(leaf_under(
            nc_ext(&[], &[dns("a_b.example.com")], true),
            &cn,
            &[dns("*.example.com")]
        )),
        Fault::at(Reason::NameConstraint(NameForm::Dns), crate::ChainIndex(0))
    );
}

// ---- criticality --------------------------------------------------------

/// RFC 5280 §6.1.4 processes nameConstraints regardless of criticality
/// - the non-critical form CA/Browser Forum TCSCs commonly use must be
///   enforced, for every subtree form.
#[test]
fn nc_non_critical_constraints_are_enforced() {
    use crate::x509::GeneralName::{Dns, Email, Uri};
    let cn = DistinguishedName::common_name("leaf");
    assert_eq!(
        why(leaf_under(
            nc_ext(&[Dns(".good.example".into())], &[], false),
            &cn,
            &[Dns("host.evil.example".into())]
        )),
        Fault::at(Reason::NameConstraint(NameForm::Dns), crate::ChainIndex(0))
    );
    assert_eq!(
        why(leaf_under(
            nc_ext(&[Email("example.com".into())], &[], false),
            &cn,
            &[Email("x@example.org".into())]
        )),
        Fault::at(
            Reason::NameConstraint(NameForm::Email),
            crate::ChainIndex(0)
        )
    );
    assert_eq!(
        why(leaf_under(
            nc_ext(&[], &[Uri(".blocked.example".into())], false),
            &cn,
            &[Uri("https://x.blocked.example/".into())]
        )),
        Fault::at(Reason::NameConstraint(NameForm::Uri), crate::ChainIndex(0))
    );
    assert_eq!(
        why(leaf_under(
            nc_ext(&[corp_base()], &[], false),
            &cn,
            &[Dns("host.example".into())]
        )),
        Fault::at(
            Reason::NameConstraint(NameForm::Directory),
            crate::ChainIndex(0)
        )
    );
    // And in-range names still pass a non-critical constraint.
    leaf_under(
        nc_ext(&[corp_base(), Dns(".good.example".into())], &[], false),
        &corp_dn("host.good.example"),
        &[Dns("host.good.example".into())],
    )
    .unwrap();
}

/// A CA/Browser Forum technically-constrained sub-CA: non-critical
/// nameConstraints with a dNSName + directoryName permitted subtree and
/// iPAddress `0.0.0.0/0` + `::/0` excluded.
#[test]
fn nc_cab_forum_technically_constrained_sub_ca() {
    use crate::x509::GeneralName::{Dns, Ip};
    use straumr_crypto::der::encode_tlv;
    let tcsc = || {
        let corp = DistinguishedName::new()
            .with_country("US")
            .with_organization("Corp");
        nc_ext_raw(
            &[
                Dns("corp.example".into()).to_der(),
                encode_tlv(
                    straumr_crypto::der::tag::Tag::fixed::<0xA4>(),
                    &corp.to_der(),
                ),
            ],
            &[
                encode_tlv(straumr_crypto::der::tag::Tag::fixed::<0x87>(), &[0u8; 8]),
                encode_tlv(straumr_crypto::der::tag::Tag::fixed::<0x87>(), &[0u8; 32]),
            ],
            false,
        )
    };
    leaf_under(
        tcsc(),
        &corp_dn("www.corp.example"),
        &[Dns("www.corp.example".into()), Dns("corp.example".into())],
    )
    .unwrap();
    // DNS name outside the permitted subtree.
    assert_eq!(
        why(leaf_under(
            tcsc(),
            &corp_dn("www.other.example"),
            &[Dns("www.other.example".into())]
        )),
        Fault::at(Reason::NameConstraint(NameForm::Dns), crate::ChainIndex(0))
    );
    // Subject outside the permitted directoryName subtree.
    assert_eq!(
        why(leaf_under(
            tcsc(),
            &DistinguishedName::common_name("www.corp.example")
                .with_country("US")
                .with_organization("Other"),
            &[Dns("www.corp.example".into())]
        )),
        Fault::at(
            Reason::NameConstraint(NameForm::Directory),
            crate::ChainIndex(0)
        )
    );
    // Any IP address is excluded.
    assert_eq!(
        why(leaf_under(
            tcsc(),
            &corp_dn("www.corp.example"),
            &[Dns("www.corp.example".into()), Ip([10, 1, 2, 3].into())]
        )),
        Fault::at(Reason::NameConstraint(NameForm::Ip), crate::ChainIndex(0))
    );
}

// ---- per-form independence ----------------------------------------------

/// A leaf whose SAN holds only rfc822Name / URI entries is not
/// restricted by a CA that permits only dNSName subtrees: a name form
/// with no constraint is unrestricted (RFC 5280 §4.2.1.10). The SAN
/// extension is present, so the CN is not a dNSName fallback either.
#[test]
fn nc_leaf_with_only_email_or_uri_sans_passes_dns_only_permitted() {
    use crate::x509::GeneralName::{Dns, Email, Uri};
    let nc = || nc_ext(&[Dns(".good.example".into())], &[], true);
    let cn = DistinguishedName::common_name("nc-leaf");
    leaf_under(nc(), &cn, &[Email("alice@anywhere.example".into())]).unwrap();
    leaf_under(nc(), &cn, &[Uri("https://anywhere.example/".into())]).unwrap();
    // With a dNSName alongside, that dNSName is still held to the
    // subtree.
    assert_eq!(
        why(leaf_under(
            nc(),
            &cn,
            &[
                Email("alice@anywhere.example".into()),
                Dns("host.evil.example".into())
            ]
        )),
        Fault::at(Reason::NameConstraint(NameForm::Dns), crate::ChainIndex(0))
    );
    // Without any SAN, the CN fallback still applies - "nc-leaf" is
    // outside `.good.example`.
    assert_eq!(
        why(leaf_under(nc(), &cn, &[])),
        Fault::at(Reason::NameConstraint(NameForm::Dns), crate::ChainIndex(0))
    );
}

// ---- unsupported subtree forms -----------------------------------------

/// A raw `otherName` GeneralName (`[0]`, constructed): a UPN-style
/// `IMPLICIT SEQUENCE { type-id OID, value [0] EXPLICIT UTF8String }`.
fn other_name_tlv(value: &str) -> Vec<u8> {
    use straumr_crypto::der::{encode_context, encode_oid, encode_string, tag};
    // Microsoft UPN 1.3.6.1.4.1.311.20.2.3.
    let body = [
        encode_oid(straumr_crypto::oid!(1, 3, 6, 1, 4, 1, 311, 20, 2, 3)),
        encode_context::<0>(&encode_string(tag::TextTag::UTF8_STRING, value)),
    ]
    .concat();
    encode_context::<0>(&body)
}

/// A raw `subjectAltName` extension from pre-encoded GeneralName TLVs.
fn raw_san(entries: &[Vec<u8>]) -> crate::x509::Extension {
    crate::x509::Extension {
        oid: oid::SUBJECT_ALT_NAME.into(),
        critical: false,
        value: straumr_crypto::der::encode_sequence(&entries.concat()),
    }
}

/// An otherName subtree (a form the crate cannot match) is inert for a
/// certificate that presents no otherName - whether the extension is
/// critical or not - and fatal for one that does, in either direction.
#[test]
fn nc_unsupported_subtree_form_fails_closed_only_when_presented() {
    use crate::x509::GeneralName::Dns;
    let dns_tlv = Dns("host.example".into()).to_der();
    let cn = DistinguishedName::common_name("host.example");
    for critical in [true, false] {
        // Permitted otherName, no otherName in the SAN: ignored.
        let nc = nc_ext_raw(&[other_name_tlv("ca@corp")], &[], critical);
        leaf_under(nc, &cn, &[Dns("host.example".into())]).unwrap();
        // Excluded otherName, no otherName in the SAN: ignored.
        let nc = nc_ext_raw(&[], &[other_name_tlv("ca@corp")], critical);
        leaf_under(nc, &cn, &[Dns("host.example".into())]).unwrap();
        // Either direction with an otherName in the SAN: refused.
        for (pm, ex) in [
            (alloc::vec![other_name_tlv("ca@corp")], alloc::vec![]),
            (alloc::vec![], alloc::vec![other_name_tlv("ca@corp")]),
        ] {
            let (root, int, leaf) = build_nc_chain(
                None,
                Some(nc_ext_raw(&pm, &ex, critical)),
                &DistinguishedName::common_name("nc-forms-int"),
                &[],
                &cn,
                &[],
                &[raw_san(&[dns_tlv.clone(), other_name_tlv("user@corp")])],
            );
            assert_eq!(
                why(verify_nc_chain(&root, &int, &leaf)),
                Fault::at(
                    Reason::NameConstraint(NameForm::Unsupported),
                    crate::ChainIndex(0)
                )
            );
        }
    }
    // A different unsupported form in the SAN (registeredID) is not
    // what an otherName subtree constrains.
    let registered_id = straumr_crypto::der::encode_tlv(
        straumr_crypto::der::tag::Tag::fixed::<0x88>(),
        &[0x2b, 0x06, 0x01],
    );
    let (root, int, leaf) = build_nc_chain(
        None,
        Some(nc_ext_raw(&[other_name_tlv("ca@corp")], &[], true)),
        &DistinguishedName::common_name("nc-forms-int"),
        &[],
        &cn,
        &[],
        &[raw_san(&[dns_tlv.clone(), registered_id])],
    );
    verify_nc_chain(&root, &int, &leaf).unwrap();
}

// ---- forms that are not read, in a critical subjectAltName ---------------

/// RFC 5280 §4.2: whoever cannot process all of a critical extension refuses the
/// certificate. No reader does it for them, so each that goes on to trust one has to. The
/// DNS name matches, or the check of the name would hide that nobody did.
#[test]
fn a_critical_san_with_an_unread_form_is_refused_by_whoever_relies_on_it() {
    use crate::x509::{Extension, Fault as Broken, GeneralName::Dns};
    use crate::{NameCheck, ReferenceName, StoreError, pki::platform_leaf};
    let host = Dns("host.example".into()).to_der();
    let cn = DistinguishedName::common_name("host.example");
    let reference = ReferenceName::parse("host.example").unwrap();
    let id = oid::SUBJECT_ALT_NAME;
    let unsupported = || Reason::UnsupportedCritical(id.into());
    let build = |root: Option<Extension>, int: Option<Extension>, leaf: &[Extension]| {
        let name = DistinguishedName::common_name("nc-forms-int");
        build_nc_chain(root, int, &name, &[], &cn, &[], leaf)
    };
    let registered_id = straumr_crypto::der::encode_tlv(
        straumr_crypto::der::tag::Tag::fixed::<0x88>(),
        &[0x2b, 6, 1],
    );
    for unread in [other_name_tlv("user@corp"), registered_id] {
        for entries in [
            [host.clone(), unread.clone()],
            [unread.clone(), host.clone()],
        ] {
            for critical in [false, true] {
                let odd = Extension {
                    critical,
                    ..raw_san(&entries)
                };
                let refused = critical.then(unsupported);

                let (root, int, leaf) = build(None, None, core::slice::from_ref(&odd));
                let read = Certificate::from_der((leaf.to_der()).to_vec()).unwrap();
                assert_eq!(read.subject_alt_names(), ["host.example"]);
                let verdict = verify_nc_chain(&root, &int, &leaf);
                let expected = refused
                    .clone()
                    .map(|reason| Fault::at(reason, crate::ChainIndex(0)));
                assert_eq!(verdict.err().map(why_err), expected);
                for check in [NameCheck::Required, NameCheck::Exempt] {
                    let verdict = platform_leaf(
                        leaf.to_der(),
                        check.of(&reference),
                        crate::pki::LeafSource::Peer,
                        &crate::signature_registry::SignaturePolicy::modern(),
                    );
                    let reason = verdict.err().map(|error| error.reason().clone());
                    assert_eq!(reason, refused);
                }
                // A pin is refused as it is installed.
                let added = |cert: &CertificateInspection| {
                    let added = RootCertStore::new().add_der(cert.to_der());
                    added.err()
                };
                let anchor = critical.then(|| StoreError::UnsupportedCritical(id.into()));
                assert_eq!(added(&leaf), anchor);

                let good = raw_san(core::slice::from_ref(&host));
                let good = core::slice::from_ref(&good);
                let (root, int, leaf) = build(Some(odd.clone()), None, good);
                assert_eq!(added(&root), anchor);
                if !critical {
                    verify_nc_chain(&root, &int, &leaf).unwrap();
                }
                let (root, int, leaf) = build(None, Some(odd), good);
                let expected = refused.map(|reason| {
                    Fault::at(
                        Reason::RejectedIssuerCandidate(reason.into()),
                        crate::ChainIndex(1),
                    )
                });
                let verdict = verify_nc_chain(&root, &int, &leaf);
                assert_eq!(verdict.err().map(why_err), expected);
            }
        }
    }

    // The first that cannot be processed is told, and what is wrong with an extension
    // behind comes before either.
    let odd = Extension {
        critical: true,
        ..raw_san(&[host, other_name_tlv("user@corp")])
    };
    let private = Extension {
        oid: straumr_crypto::oid!(1, 2, 3, 5).into(),
        critical: true,
        value: alloc::vec![5, 0],
    };
    let empty = Extension {
        oid: oid::CERTIFICATE_POLICIES.into(),
        critical: false,
        value: straumr_crypto::der::encode_sequence(&[]),
    };
    let first = Reason::UnsupportedCritical(private.oid.as_oid().into());
    let broken = crate::x509::Error::Malformed(Broken::EmptyPolicies);
    for (extensions, reason) in [
        ([private.clone(), odd.clone()], first),
        ([odd.clone(), private], unsupported()),
        ([odd, empty], Reason::Malformed(Some(broken))),
    ] {
        let (root, int, leaf) = build(None, None, &extensions);
        assert_eq!(
            why(verify_nc_chain(&root, &int, &leaf)),
            Fault::at(reason, crate::ChainIndex(0))
        );
    }
}

// ---- trust-anchor constraints ---------------------------------------------

/// A root whose nameConstraints use the rfc822Name / directoryName /
/// otherName forms is accepted by `add_der` and enforced like an
/// in-chain CA's (including the fail-closed rule for otherName).
#[test]
fn anchor_name_constraints_cover_every_form() {
    use crate::x509::GeneralName::{Dns, Email};
    let int_dn = corp_dn("Corp Issuing CA");
    let leaf_ok = corp_dn("host.corp.example");
    let build = |root_nc, leaf_dn: &DistinguishedName, sans: &[crate::x509::GeneralName]| {
        build_nc_chain(Some(root_nc), None, &int_dn, &[], leaf_dn, sans, &[])
    };
    // rfc822Name on the anchor.
    let nc = nc_ext(&[Email("corp.example".into())], &[], true);
    let (root, int, leaf) = build(nc.clone(), &leaf_ok, &[Email("a@corp.example".into())]);
    verify_nc_chain(&root, &int, &leaf).unwrap();
    let (root, int, leaf) = build(nc, &leaf_ok, &[Email("a@other.example".into())]);
    assert_eq!(
        why(verify_nc_chain(&root, &int, &leaf)),
        Fault::at(
            Reason::NameConstraint(NameForm::Email),
            crate::ChainIndex(0)
        )
    );
    // directoryName on the anchor governs the intermediate as well.
    let nc = nc_ext(&[corp_base()], &[], false);
    let (root, int, leaf) = build(nc.clone(), &leaf_ok, &[Dns("host.corp.example".into())]);
    verify_nc_chain(&root, &int, &leaf).unwrap();
    let (root, int, leaf) = build_nc_chain(
        Some(nc),
        None,
        &DistinguishedName::common_name("Rogue CA"),
        &[],
        &leaf_ok,
        &[Dns("host.corp.example".into())],
        &[],
    );
    assert_eq!(
        why(verify_nc_chain(&root, &int, &leaf)),
        Fault::at(
            Reason::NameConstraint(NameForm::Directory),
            crate::ChainIndex(1)
        )
    );
    // otherName on the anchor: installed, inert without an otherName
    // SAN, fatal with one.
    let nc = nc_ext_raw(&[other_name_tlv("ca@corp")], &[], true);
    let (root, int, leaf) = build(nc.clone(), &leaf_ok, &[Dns("host.corp.example".into())]);
    verify_nc_chain(&root, &int, &leaf).unwrap();
    let (root, int, leaf) = build_nc_chain(
        Some(nc),
        None,
        &int_dn,
        &[],
        &leaf_ok,
        &[],
        &[raw_san(&[other_name_tlv("user@corp")])],
    );
    assert_eq!(
        why(verify_nc_chain(&root, &int, &leaf)),
        Fault::at(
            Reason::NameConstraint(NameForm::Unsupported),
            crate::ChainIndex(0)
        )
    );
}

#[test]
fn every_plausible_common_name_is_constrained_on_a_sanless_server_leaf() {
    use crate::x509::{GeneralName::Dns, Name};
    use straumr_crypto::der::tag::UTF8_STRING;
    let inside = (oid::COMMON_NAME, UTF8_STRING, "www.corp.example");
    let outside = (oid::COMMON_NAME, UTF8_STRING, "www.other.example");
    let nc = || nc_ext_raw(&[Dns("corp.example".into()).to_der()], &[], true);
    for order in [[outside, inside], [inside, outside]] {
        let subject = Name::from_der(&raw_name(&order)).unwrap();
        assert_eq!(
            why(leaf_under(nc(), &subject, &[])),
            Fault::at(Reason::NameConstraint(NameForm::Dns), crate::ChainIndex(0))
        );
        leaf_under(nc(), &subject, &[Dns("www.corp.example".into())]).unwrap();
    }
}

#[test]
fn charged_names_follow_the_role_and_mail_selection() {
    use crate::x509::GeneralName::{Dns, Email};
    let ca = DistinguishedName::common_name("ca");
    let subject = DistinguishedName::common_name("www.corp.example");
    for (san, mail, legacy) in [
        (vec![], 1, 1),
        (vec![Dns("www.corp.example".into())], 1, 0),
        (vec![Email("san@corp.example".into())], 0, 0),
    ] {
        let (_, _, leaf) = build_nc_chain(None, None, &ca, &[], &subject, &san, &[]);
        let mut fields = Certificate::decode_fields(leaf.to_der()).unwrap();
        fields.subject_emails.push("subject@corp.example".into());
        for role in [None, Some(ChainPurpose::Client), Some(ChainPurpose::Server)] {
            let names = Names::select(&fields, role);
            let cn = if role == Some(ChainPurpose::Server) {
                legacy
            } else {
                0
            };
            assert_eq!(names.candidates.len(), cn);
            assert_eq!(names.fallback.len(), mail);
            assert_eq!(names.cost(), 1 + san.len() + cn + mail);
        }
    }
}

#[test]
fn an_excluded_mapped_network_prevents_anchor_admission() {
    use crate::x509::fault::{ConstraintList, ConstraintRule};
    use crate::x509::{CertSigner, Extension, extension};
    use crate::{RootCertStore, StoreError};
    use straumr_crypto::der::{encode_sequence, encode_tlv};

    let address = core::net::Ipv4Addr::new(10, 0, 0, 0)
        .to_ipv6_mapped()
        .octets();
    let network = [&address[..], &[0xff; 13], &[0; 3]].concat();
    let subtree = encode_sequence(&encode_tlv(
        straumr_crypto::der::tag::Tag::fixed::<0x87>(),
        &network,
    ));
    let excluded = Extension {
        oid: oid::NAME_CONSTRAINTS.into(),
        critical: false,
        value: encode_sequence(&encode_tlv(
            straumr_crypto::der::tag::Tag::fixed::<0xa1>(),
            &subtree,
        )),
    };
    let ca = extension::basic_constraints(crate::x509::DeclaredRole::Ca { path_len: None });
    let key = straumr_test_crypto::rsa_test_key_a();
    let signer = CertSigner::Rsa(&key);
    let name = DistinguishedName::common_name("mapped");
    let cert = Certificate::fixture_with_extensions(
        &signer,
        &name,
        &name,
        &signer.public_key(),
        &crate::test_dates::validity(),
        1,
        &[ca, excluded],
    );
    let error = ConstraintList::Excluded.breaks(ConstraintRule::MappedAddress);
    assert_eq!(cert.name_constraints(), Err(error.clone()));
    assert_eq!(
        Certificate::from_der((cert.to_der()).to_vec()),
        Err(error.clone())
    );
    let mut roots = RootCertStore::new();
    assert_eq!(
        roots.add_der(cert.to_der()),
        Err(StoreError::Certificate(error))
    );
    assert!(roots.is_empty());
}
