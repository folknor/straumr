//! Path validation over chains whose certificates were changed and signed again.
//!
//! An input is one octet and then certificates: the anchor, the leaf and whatever else the
//! peer sends. With 1 to [`RUNGS`] in the octet the chain is a ladder instead: so many
//! authorities one below the other, each with the extensions of the first one after the leaf.
//! That makes a long path of a short input, and whoever multiplies the policies of a path from
//! one certificate to the next does not get to the end of it. With [`PIN`] the peer sends the
//! anchor as its own certificate, and all others after it.
//!
//! The verdict is compared with the one of [`mod@reference`]. An accepted chain has a path that
//! holds by that, or one that it leaves open, and a refused one has none that holds. Why a
//! chain is refused is not compared: the verifier may tell of a path that it had not
//! followed to the leaf.

mod reference;

use straumr_crypto::{
    der::{OidBuf, Reader},
    ec::EcdsaPrivateKey,
};
use straumr_fuzz_engine::{Marks, Rng, Seed, Target};
use straumr_tls::{
    tls::{CertificatePolicy, CertificateReason, Error, RootCertStore},
    x509::{
        CertSigner, Certificate, DistinguishedName, Extension, GeneralName, KeyUsageBits,
        PolicyOid, SerialNumber,
        extension::{
            basic_constraints, certificate_policies, extended_key_usage, inhibit_any_policy,
            key_usage, name_constraints, policy_constraints, policy_mappings, subject_alt_name,
        },
        oid,
    },
};

use crate::{
    der::WORDS as DER_WORDS,
    fixtures::{self, KEYS, unread_names},
    tree,
    x509::sign,
};
use reference::{Concern, Read, Verdict};

pub const TARGETS: &[Target] = &[Target {
    name: "path",
    run: path,
    words: DER_WORDS,
    seeds,
    mutate: Some(mutate),
}];

/// One rung more than a path can have authorities.
const RUNGS: u8 = 10;
/// The anchor is the leaf as well.
const PIN: u8 = RUNGS + 1;

/// The certificates in `der`, as far as they are framed.
fn split(der: &[u8]) -> Vec<Vec<u8>> {
    let mut rest = Reader::new(der);
    let mut found = Vec::new();
    while let Ok(element) = rest
        .read_element()
        .map(straumr_crypto::der::DerElement::encoded)
    {
        found.push(element.to_vec());
    }
    found
}

fn path(data: &[u8], marks: &mut Marks) {
    let Some((&form, der)) = data.split_first() else {
        return;
    };
    let mut chain = split(der);
    if chain.is_empty() {
        return;
    }
    let anchor = chain.remove(0);
    let mut roots = RootCertStore::new();
    if roots.add_der(anchor.clone()).is_err() {
        return;
    }
    let form = form % (PIN + 1);
    let rungs = if form == PIN { 0 } else { form };
    if form == PIN {
        chain.insert(0, anchor.clone());
    }
    let anchor = Read::new(&anchor).expect("the store has read it");
    assert!(anchor.critical(true), "an anchor with an unknown demand");
    if rungs > 0 {
        let Some(ladder) = ladder(rungs, der, &chain) else {
            return;
        };
        chain = ladder;
    }

    let now = fixtures::now();
    let verdict = CertificatePolicy::new(roots).verify_server_path(&chain, &now);
    let Some(judged) = reference::judge(&anchor, &chain, &now) else {
        return;
    };
    match verdict {
        Ok(()) => {
            assert_ne!(
                judged.verdict,
                Verdict::Fails,
                "accepted: {:?}",
                judged.alone
            );
            marks.reached("accepted");
            if judged.verdict == Verdict::Holds {
                let shown = judged.shown;
                for (mark, reached) in [
                    ("ladder", rungs > 0),
                    ("names", shown.names),
                    ("policy", shown.policy),
                    ("mapped", shown.mapped),
                    ("pinned", shown.pinned),
                ] {
                    if reached {
                        marks.reached(mark);
                    }
                }
            }
        }
        // Without the work that it may take, no path need have been found.
        Err(Error::Certificate(refusal))
            if matches!(refusal.reason(), CertificateReason::Limit(_)) => {}
        Err(refusal) => {
            assert_ne!(judged.verdict, Verdict::Holds, "refused: {refusal:?}");
            if judged.verdict == Verdict::Fails {
                for concern in judged.alone {
                    marks.reached(match concern {
                        Concern::Critical => "refused critical",
                        Concern::Role => "refused role",
                        Concern::Length => "refused length",
                        Concern::Names => "refused name",
                        Concern::Policy => "refused policy",
                    });
                }
            }
        }
    }
}

/// The leaf of `chain` below so many copies of the authority after it, the last of them below
/// the anchor, which `der` begins with.
fn ladder(rungs: u8, der: &[u8], chain: &[Vec<u8>]) -> Option<Vec<Vec<u8>>> {
    let read = |der: &[u8]| Certificate::parse_der(der).ok();
    let anchor = read(split(der).first()?)?;
    let [leaf, authority, ..] = chain else {
        return None;
    };
    let (leaf, authority) = (read(leaf)?, read(authority)?);
    let extensions = authority.extensions().ok()?;
    let (mut signer, mut above) = (key_of(&anchor)?, anchor.subject().ok()?);
    let mut made = Vec::new();
    for rung in 1..=rungs {
        let name = DistinguishedName::common_name(&format!("Rung {rung}"));
        let cert = Certificate::issue_with_extensions(
            &CertSigner::Ecdsa(signer),
            &above,
            &name,
            &fixtures::public(&KEYS.responder),
            &fixtures::validity(),
            u64::from(rung),
            &extensions,
        );
        made.push(cert.ok()?.to_der().to_vec());
        (signer, above) = (&KEYS.responder, name.to_name().ok()?);
    }
    let leaf = Certificate::issue_with_extensions(
        &CertSigner::Ecdsa(signer),
        &above,
        &leaf.subject().ok()?,
        &fixtures::public(&KEYS.leaf),
        &fixtures::validity(),
        99,
        &leaf.extensions().ok()?,
    );
    made.push(leaf.ok()?.to_der().to_vec());
    made.reverse();
    Some(made)
}

/// The private key of a certificate that has one of the fixtures'.
fn key_of(cert: &Certificate) -> Option<&'static EcdsaPrivateKey> {
    let keys = &*KEYS;
    [&keys.ca, &keys.responder, &keys.leaf, &keys.log]
        .into_iter()
        .find(|key| cert.subject_public_key_matches(&fixtures::public(key)) == Ok(true))
}

/// Changes the DER of the certificates or an extension of one. Seven times in eight, each is
/// signed again then, if one of them has the name of its issuer and a key that is known here.
fn mutate(input: &mut Vec<u8>, other: &[u8], rng: &mut Rng) {
    let (form, der) = input.split_first().unwrap_or((&0, &[]));
    let mut form = *form;
    let mut der = der.to_vec();
    if rng.below(8) == 0 {
        form = [0, rng.byte() % (PIN + 1)][rng.below(2)];
    }
    if rng.below(2) == 0 || !change_extension(&mut der, rng) {
        tree::mutate(&mut der, other.get(1..).unwrap_or_default(), DER_WORDS, rng);
    }
    let mut certs = split(&der);
    let signs = rng.below(8) != 0;
    let known: Vec<_> = certs
        .iter()
        .filter_map(|der| {
            let cert = Certificate::from_der(der.clone()).ok()?;
            Some((cert.subject().ok()?, key_of(&cert)?))
        })
        .collect();
    for der in &mut certs {
        let issuer = Certificate::from_der(der.clone()).and_then(|cert| cert.issuer());
        if let Ok(issuer) = issuer
            && signs
        {
            let of_name: Vec<_> = known.iter().filter(|(name, _)| *name == issuer).collect();
            if let Some((_, key)) = of_name.get(rng.below(of_name.len())) {
                sign(der, |_| key);
            }
        }
    }
    *input = [&[form][..], &certs.concat()].concat();
}

/// Gives one of the certificates another extension that is in order, or takes one away, and
/// now and then has it issued by another one.
fn change_extension(der: &mut Vec<u8>, rng: &mut Rng) -> bool {
    let mut certs = split(der);
    let at = rng.below(certs.len());
    let by = rng.below(certs.len());
    let read = |i: usize| Certificate::from_der(certs.get(i)?.clone()).ok();
    let mut changed = || {
        let (cert, by) = (read(at)?, read(by)?);
        let mut extensions = cert.extensions().ok()?;
        if rng.below(6) == 0 && !extensions.is_empty() {
            drop(extensions.remove(rng.below(extensions.len())));
        } else {
            let mut new = some_extension(rng)?;
            new.critical ^= rng.below(8) == 0;
            match extensions.iter_mut().find(|old| old.oid == new.oid) {
                Some(old) => *old = new,
                None => extensions.push(new),
            }
        }
        let issuer = if rng.below(8) == 0 {
            by.subject()
        } else {
            cert.issuer()
        };
        // Whoever signs in the end is found by the name.
        let new = Certificate::issue_with_extensions(
            &CertSigner::Ecdsa(&KEYS.ca),
            &issuer.ok()?,
            &cert.subject().ok()?,
            &cert.subject_public_key().ok()?,
            &fixtures::validity(),
            cert.serial_number().ok()?,
            &extensions,
        );
        Some(new.ok()?.to_der().to_vec())
    };
    let Some(new) = changed() else {
        return false;
    };
    certs[at] = new;
    *der = certs.concat();
    true
}

/// Three policies and `anyPolicy`, the last.
fn policies() -> [PolicyOid; 4] {
    let policy = |n| PolicyOid::from(OidBuf::from_arcs(&[2, 999, n]).unwrap());
    [policy(1), policy(2), policy(3), PolicyOid::ANY]
}

fn some_extension(rng: &mut Rng) -> Option<Extension> {
    let policies = policies();
    let mut number = || [Some(0), Some(1), Some(2), None][rng.below(4)];
    let (first, second) = (number(), number());
    let made = match rng.below(12) {
        0..3 => {
            let chosen: Vec<_> = policies.iter().filter(|_| rng.below(2) == 0).collect();
            certificate_policies(&chosen)
        }
        3 | 4 => {
            let pairs: Vec<_> = (0..1 + rng.below(4))
                .map(|_| straumr_tls::x509::extension::Mapping {
                    issuer: &policies[rng.below(3)],
                    subject: &policies[rng.below(3)],
                })
                .collect();
            policy_mappings(&pairs)
        }
        5 | 6 => policy_constraints(straumr_tls::x509::extension::PolicyCounters {
            require_explicit: first,
            inhibit_mapping: second,
        }),
        7 => Ok(inhibit_any_policy(first.unwrap_or(3))),
        8 => Ok(basic_constraints(if first.is_some() || second.is_some() {
            straumr_tls::x509::DeclaredRole::Ca { path_len: first }
        } else {
            straumr_tls::x509::DeclaredRole::EndEntity
        })),
        9 => {
            let some = |rng: &mut Rng| -> Vec<_> {
                let count = rng.below(3);
                (0..count).map(|_| some_name(rng, true)).collect()
            };
            name_constraints(straumr_tls::x509::ConstraintSet {
                permitted: &straumr_tls::x509::Subtree::from_names(&some(rng)),
                excluded: &straumr_tls::x509::Subtree::from_names(&some(rng)),
            })
        }
        10 => {
            let names: Vec<_> = (0..1 + rng.below(3))
                .map(|_| some_name(rng, false))
                .collect();
            subject_alt_name(&names)
        }
        _ => match rng.below(5) {
            0 => key_usage(KeyUsageBits::KEY_CERT_SIGN),
            1 => key_usage(KeyUsageBits::DIGITAL_SIGNATURE),
            2 => extended_key_usage(&[oid::ID_KP_SERVER_AUTH]),
            3 => extended_key_usage(&[oid::ANY_EXTENDED_KEY_USAGE]),
            _ => extended_key_usage(&[oid::ID_KP_CLIENT_AUTH]),
        },
    };
    made.ok()
}

/// One of a few that are within each other, as a constraint or as what a certificate is for.
fn some_name(rng: &mut Rng, constraint: bool) -> GeneralName {
    const HOSTS: [&str; 6] = [
        "fuzz.example",
        "a.fuzz.example",
        "b.a.fuzz.example",
        "A.Fuzz.Example.",
        "other.example",
        "example",
    ];
    let host = HOSTS[rng.below(HOSTS.len())];
    let dot = if rng.below(3) == 0 { "." } else { "" };
    match (rng.below(6), constraint) {
        (0 | 1, true) => GeneralName::Dns(format!("{dot}{host}")),
        (0, false) => GeneralName::Dns(format!("*.{host}")),
        (1, false) => GeneralName::Dns(host.into()),
        (2, true) if dot.is_empty() => GeneralName::Email(format!("a@{host}")),
        (2, true) => GeneralName::Email(format!("{dot}{host}")),
        (2, false) => GeneralName::Email(format!("{}@{host}", ["a", "b"][rng.below(2)])),
        (3, true) => GeneralName::Uri(format!("{dot}{host}")),
        (3, false) => GeneralName::Uri(format!("https://{host}/")),
        (4, _) => GeneralName::Ip([192, 0, 2, if rng.below(2) == 0 { 1 } else { 2 }].into()),
        _ => {
            let name = if rng.below(2) == 0 {
                DistinguishedName::common_name("fuzz.example").with_organization("Fuzz")
            } else {
                DistinguishedName::new().with_organization("FUZZ")
            };
            GeneralName::DirectoryName(name.to_name().expect("a good name"))
        }
    }
}

/// Somebody who has a certificate.
struct Party {
    name: DistinguishedName,
    key: &'static EcdsaPrivateKey,
}

fn root() -> Party {
    Party {
        name: DistinguishedName::common_name("Fuzz root"),
        key: &KEYS.ca,
    }
}

fn authority() -> Party {
    Party {
        name: DistinguishedName::common_name("Fuzz authority").with_organization("Fuzz"),
        key: &KEYS.responder,
    }
}

fn server() -> Party {
    Party {
        name: DistinguishedName::common_name("fuzz.example").with_organization("Fuzz"),
        key: &KEYS.leaf,
    }
}

impl Party {
    fn issue(&self, subject: &Self, serial: u64, extensions: &[Extension]) -> Vec<u8> {
        Certificate::issue_with_extensions(
            &CertSigner::Ecdsa(self.key),
            &self.name,
            &subject.name,
            &fixtures::public(subject.key),
            &fixtures::validity(),
            SerialNumber::from_magnitude(&serial.to_be_bytes()),
            extensions,
        )
        .unwrap()
        .to_der()
        .to_vec()
    }
}

/// What an authority has, and these.
fn issuing(more: &[Extension]) -> Vec<Extension> {
    let signs = key_usage(KeyUsageBits::KEY_CERT_SIGN | KeyUsageBits::CRL_SIGN);
    let mut all = vec![
        basic_constraints(straumr_tls::x509::DeclaredRole::Ca { path_len: None }),
        signs.unwrap(),
    ];
    all.extend_from_slice(more);
    all
}

/// What a server has, and these. Its names are among them.
fn serving(more: &[Extension]) -> Vec<Extension> {
    let mut all = vec![
        basic_constraints(straumr_tls::x509::DeclaredRole::EndEntity),
        key_usage(KeyUsageBits::DIGITAL_SIGNATURE).unwrap(),
        extended_key_usage(&[oid::ID_KP_SERVER_AUTH]).unwrap(),
    ];
    all.extend_from_slice(more);
    all
}

fn host() -> Extension {
    subject_alt_name(&[GeneralName::Dns("fuzz.example".into())]).unwrap()
}

/// The input for a root, an authority and a server with these extensions beside the usual.
fn three(rungs: u8, above: &[Extension], between: &[Extension], leaf: &[Extension]) -> Vec<u8> {
    let (root, authority, server) = (root(), authority(), server());
    [
        vec![rungs],
        root.issue(&root, 1, &issuing(above)),
        authority.issue(&server, 3, &serving(leaf)),
        root.issue(&authority, 2, &issuing(between)),
    ]
    .concat()
}

fn seeds() -> Vec<Seed> {
    let [one, two, three_, any] = &policies();
    let asserts = |policies: &[&PolicyOid]| certificate_policies(policies).unwrap();
    let maps = |pairs: &[(&PolicyOid, &PolicyOid)]| {
        policy_mappings(
            &pairs
                .iter()
                .map(|&(issuer, subject)| straumr_tls::x509::extension::Mapping { issuer, subject })
                .collect::<Vec<_>>(),
        )
        .unwrap()
    };
    let demand = || {
        policy_constraints(straumr_tls::x509::extension::PolicyCounters {
            require_explicit: Some(0),
            inhibit_mapping: None,
        })
        .unwrap()
    };
    let limits = name_constraints(straumr_tls::x509::ConstraintSet {
        permitted: &straumr_tls::x509::Subtree::from_names(&[
            GeneralName::Dns("fuzz.example".into()),
            GeneralName::Email("fuzz.example".into()),
            GeneralName::Uri(".fuzz.example".into()),
            GeneralName::Ip([192, 0, 2, 1].into()),
            directory("fuzz"),
        ]),
        excluded: &straumr_tls::x509::Subtree::from_names(&[
            GeneralName::Dns("no.fuzz.example".into()),
            GeneralName::Email("b@fuzz.example".into()),
            GeneralName::Uri("no.fuzz.example".into()),
            GeneralName::Ip([192, 0, 2, 2].into()),
            directory("Other"),
        ]),
    })
    .unwrap();
    let names = |host: &str| {
        subject_alt_name(&[
            GeneralName::Dns(host.into()),
            GeneralName::Email("a@fuzz.example".into()),
            GeneralName::Uri("https://a.fuzz.example/".into()),
            GeneralName::Ip([192, 0, 2, 1].into()),
        ])
        .unwrap()
    };
    let limits = std::slice::from_ref(&limits);

    // All of them are mapped to each other.
    let many: Vec<_> = (10..19)
        .map(|n| PolicyOid::from(OidBuf::from_arcs(&[2, 999, n]).unwrap()))
        .collect();
    let many: Vec<_> = many.iter().collect();
    let crossed: Vec<_> = many
        .iter()
        .flat_map(|a| many.iter().map(move |b| (*a, *b)))
        .collect();

    let (root, authority, server) = (root(), authority(), server());
    let pin = pinned(&server, &server, false);
    let pin_of_another = pinned(&root, &server, false);
    let own_authority = pinned(&server, &server, true);
    let authority_of_another = pinned(&root, &server, true);
    // The authority has a new key, which it has certified itself. No path length and no
    // field that skips certificates counts that one, and an anyPolicy counts there.
    let renewed = Party {
        key: &KEYS.log,
        ..self::authority()
    };
    let rollover = [
        vec![0],
        root.issue(&root, 1, &issuing(&[demand()])),
        renewed.issue(&server, 3, &serving(&[host(), asserts(&[one])])),
        root.issue(
            &authority,
            2,
            &issuing(&[asserts(&[any]), inhibit_any_policy(0)]),
        ),
        authority.issue(&renewed, 4, &issuing(&[asserts(&[any])])),
    ]
    .concat();

    vec![
        Seed::new("plain", three(0, &[], &[], &[host()]), &["accepted"]),
        Seed::new(
            "a policy",
            three(
                0,
                &[demand()],
                &[asserts(&[one])],
                &[host(), asserts(&[one])],
            ),
            &["accepted", "policy"],
        ),
        Seed::new(
            "another policy",
            three(
                0,
                &[demand()],
                &[asserts(&[one])],
                &[host(), asserts(&[two])],
            ),
            &["refused policy"],
        ),
        Seed::new(
            "a mapped policy",
            three(
                0,
                &[demand()],
                &[asserts(&[one, three_]), maps(&[(one, two)])],
                &[host(), asserts(&[two])],
            ),
            &["accepted", "policy", "mapped"],
        ),
        Seed::new(
            "no mapping",
            three(
                0,
                &[
                    policy_constraints(straumr_tls::x509::extension::PolicyCounters {
                        require_explicit: Some(0),
                        inhibit_mapping: Some(0),
                    })
                    .unwrap(),
                ],
                &[asserts(&[one]), maps(&[(one, two)])],
                &[host(), asserts(&[two])],
            ),
            &["refused policy"],
        ),
        Seed::new(
            "anyPolicy that does not count",
            three(
                0,
                &[demand()],
                &[asserts(&[one]), inhibit_any_policy(0)],
                &[host(), asserts(&[any])],
            ),
            &["refused policy"],
        ),
        Seed::new("a rollover", rollover, &["accepted", "policy"]),
        Seed::new(
            "every kind of name",
            three(0, &[], limits, &[names("*.fuzz.example"), asserts(&[one])]),
            // One of the hosts that the wildcard stands for is excluded.
            &["refused name"],
        ),
        Seed::new(
            "names within the limits",
            three(0, &[], limits, &[names("a.fuzz.example")]),
            &["accepted", "names"],
        ),
        Seed::new(
            "critical names of forms that are not read",
            three(0, &[], &[], &[unread_names()]),
            &["refused critical"],
        ),
        Seed::new(
            "no authority",
            three(
                0,
                &[],
                &[extended_key_usage(&[oid::ID_KP_CLIENT_AUTH]).unwrap()],
                &[host()],
            ),
            &["refused role"],
        ),
        Seed::new("a pin", pin, &["accepted", "pinned"]),
        Seed::new(
            "a pin that another issued",
            pin_of_another,
            &["accepted", "pinned"],
        ),
        Seed::new(
            "a pin that may issue",
            own_authority,
            &["accepted", "pinned"],
        ),
        Seed::new(
            "an authority of another issuer as a server",
            authority_of_another,
            &["refused role"],
        ),
        Seed::new(
            "a ladder of policies",
            three(
                9,
                &[demand()],
                &[asserts(&many), maps(&crossed)],
                &[host(), asserts(&many[..1])],
            ),
            &["accepted", "ladder", "policy"],
        ),
        Seed::new(
            "a ladder that is too long",
            three(RUNGS, &[], &[], &[host()]),
            &["refused length"],
        ),
    ]
}

fn directory(organization: &str) -> GeneralName {
    let name = DistinguishedName::new().with_organization(organization);
    GeneralName::DirectoryName(name.to_name().unwrap())
}

/// A server whose own certificate, by `issuer`, is the anchor. Maybe it could issue as well.
fn pinned(issuer: &Party, server: &Party, issues: bool) -> Vec<u8> {
    let extensions = if issues {
        let both = KeyUsageBits::DIGITAL_SIGNATURE | KeyUsageBits::KEY_CERT_SIGN;
        vec![
            basic_constraints(straumr_tls::x509::DeclaredRole::Ca { path_len: None }),
            key_usage(both).unwrap(),
            host(),
        ]
    } else {
        serving(&[host()])
    };
    [vec![PIN], issuer.issue(server, 5, &extensions)].concat()
}
