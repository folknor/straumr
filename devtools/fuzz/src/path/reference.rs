//! A second judgement of a path of certificates, written from RFC 5280 section 6 and without
//! the state that the verifier carries down the path: every question is asked of a whole path.
//!
//! PKI supplies admission, the public key and single-signature verification.
//! For admitted certificates read TBSCertificate again, sharing only the DER
//! primitives and calendar arithmetic. A second reading that fails is a
//! disagreement. Key identifiers are hints, never a filter on issuer paths.
//!
//! Where the RFC leaves a choice, or the verifier is stricter on purpose in a way that is not
//! worth writing twice, the answer is [`Verdict::Open`].

use std::collections::{BTreeMap, BTreeSet};

use straumr_base::{
    calendar::{CivilDate, Month, TimeOfDay},
    time::UnixSecond,
};

use straumr_crypto::{
    der::{Oid, OidBuf, Reader, integer_magnitude, tag},
    keys::AnyPublicKey,
};
use straumr_pki::{
    signature_registry::{SignaturePolicy, Use},
    x509::{Certificate, Time, oid},
};

/// With the leaf there are ten certificates below the anchor at most.
pub(super) const INTERMEDIATES: u8 = 9;
/// So many steps from one certificate to the next are tried.
const STEPS: usize = 400;

/// Ordered, so that all of several hold as far as the least of them, and any of them as far as
/// the greatest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Verdict {
    Fails,
    Open,
    Holds,
}

use Verdict::{Fails, Holds, Open};

impl Verdict {
    fn of(holds: bool) -> Self {
        if holds { Holds } else { Fails }
    }

    fn not(self) -> Self {
        match self {
            Fails => Holds,
            Open => Open,
            Holds => Fails,
        }
    }

    /// `Open` if not everything is known that could speak against it.
    fn unless(self, unknown: bool) -> Self {
        if unknown { self.min(Open) } else { self }
    }

    fn all(verdicts: impl IntoIterator<Item = Self>) -> Self {
        verdicts.into_iter().min().unwrap_or(Holds)
    }

    fn any(verdicts: impl IntoIterator<Item = Self>) -> Self {
        verdicts.into_iter().max().unwrap_or(Fails)
    }
}

/// What can be wrong with a path whose names and signatures fit together.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Concern {
    /// A critical extension that nobody here can process.
    Critical,
    /// Who may issue, be a leaf or be an anchor, and when.
    Role,
    Length,
    Names,
    Policy,
}

/// What a path that holds has shown.
#[derive(Clone, Copy, Debug, Default)]
pub struct Shown {
    /// Some name was held against a constraint.
    pub names: bool,
    /// Somebody demanded a policy.
    pub policy: bool,
    /// And there would be none without the mappings.
    pub mapped: bool,
    /// The leaf is the anchor itself.
    pub pinned: bool,
}

pub struct Judged {
    /// Of the best path.
    pub verdict: Verdict,
    /// Of a path that holds.
    pub shown: Shown,
    /// Each is the only thing wrong with some path, and all else holds there.
    pub alone: BTreeSet<Concern>,
}

/// A `GeneralName`, by its tag.
#[derive(Clone)]
struct General {
    tag: u8,
    value: Vec<u8>,
    /// Its text is in an encoding that is not read here.
    unclear: bool,
}

const EMAIL: u8 = tag::context_primitive::<1>();
const DNS: u8 = tag::context_primitive::<2>();
const DIRECTORY: u8 = tag::context::<4>();
const URI: u8 = tag::context_primitive::<6>();
const IP: u8 = tag::context_primitive::<7>();
/// `otherName`, `x400Address`, `ediPartyName` and `registeredID`.
const UNREAD: [u8; 4] = [
    tag::context::<0>(),
    tag::context::<3>(),
    tag::context::<5>(),
    tag::context_primitive::<8>(),
];

/// Those that are ASCII where all of their octets are.
const STRINGS: [u8; 3] = [tag::UTF8_STRING, tag::PRINTABLE_STRING, tag::IA5_STRING];

/// The elements in `body`, by their tags. The reader has found all of them in order.
fn elements(body: &[u8]) -> Vec<(u8, &[u8])> {
    let mut rest = Reader::new(body);
    let mut found = Vec::new();
    while !rest.is_empty() {
        straumr_fuzz_engine::turn();
        found.push(rest.read_element().expect("it was read").parts());
    }
    found
}

/// The elements in the one that `der` is.
fn inside(der: &[u8]) -> Vec<(u8, &[u8])> {
    let [(_, body)] = elements(der)[..] else {
        panic!("it was read as one element");
    };
    elements(body)
}

/// A count of certificates. More than any path has is as good as another.
fn count(body: &[u8]) -> usize {
    match integer_magnitude(body) {
        [] => 0,
        [n] => usize::from(*n),
        _ => usize::MAX,
    }
}

type Policy = Vec<u8>;

struct Extension {
    oid: OidBuf,
    critical: bool,
    value: Vec<u8>,
}

// RFC 5280 section 4.1.2.5. Two digits span 1950 through 2049.
fn date((kind, bytes): (u8, &[u8])) -> UnixSecond {
    let digits = bytes.strip_suffix(b"Z").unwrap();
    assert!(digits.iter().all(u8::is_ascii_digit));
    let pair = |p: &[u8]| (p[0] - b'0') * 10 + p[1] - b'0';
    let (year, rest) = match kind {
        tag::UTC_TIME => {
            let y = i64::from(pair(digits));
            (if y < 50 { 2000 + y } else { 1900 + y }, &digits[2..])
        }
        tag::GENERALIZED_TIME => (
            i64::from(pair(digits)) * 100 + i64::from(pair(&digits[2..])),
            &digits[4..],
        ),
        _ => panic!("expected a certificate time"),
    };
    let [month, day, hour, minute, second] = rest.as_chunks::<2>().0 else {
        panic!("expected five pairs")
    };
    assert_eq!(rest.len(), 10);
    let date = CivilDate::new(year, Month::new(pair(month)).unwrap(), pair(day)).unwrap();
    date.at(TimeOfDay::new(pair(hour), pair(minute), pair(second)).unwrap())
        .unwrap()
}

fn extensions(tbs: &mut Reader<'_>) -> Vec<Extension> {
    // Optional issuer and subject unique identifiers, in that order.
    for id in [tag::context_primitive::<1>(), tag::context_primitive::<2>()] {
        if tbs.peek_tag() == Some(id) {
            let _id = tbs.read_tlv(id).unwrap();
        }
    }
    if tbs.is_empty() {
        return Vec::new();
    }
    let encoded = tbs.read_tlv(tag::context::<3>()).unwrap();
    assert!(tbs.is_empty());
    let mut list = Reader::only_sequence(encoded).unwrap();
    let mut found = Vec::new();
    while !list.is_empty() {
        straumr_fuzz_engine::turn();
        let mut ext = list.read_sequence().unwrap();
        let oid = ext.read_oid().unwrap().into();
        let critical = ext.peek_tag() == Some(tag::BOOLEAN) && ext.read_boolean().unwrap();
        let value = ext.read_octet_string().unwrap().to_vec();
        assert!(ext.is_empty());
        found.push(Extension {
            oid,
            critical,
            value,
        });
    }
    found
}

#[test]
fn dates_and_optional_fields() {
    assert_eq!(date((tag::UTC_TIME, b"700101000000Z")), UnixSecond::EPOCH);
    for (short, long) in [
        (b"491231235959Z", b"20491231235959Z"),
        (b"500101000000Z", b"19500101000000Z"),
    ] {
        assert_eq!(
            date((tag::UTC_TIME, short)),
            date((tag::GENERALIZED_TIME, long))
        );
    }
    let mut fields = Reader::new(&[
        0x81, 2, 0, 1, 0x82, 2, 0, 2, 0xa3, 10, 0x30, 8, 0x30, 6, 6, 1, 42, 4, 1, 7,
    ]);
    let list = extensions(&mut fields);
    assert_eq!(list.len(), 1);
    assert!(!list[0].critical);
    assert_eq!(list[0].oid.as_oid().body(), [42]);
    assert_eq!(list[0].value, [7]);
}

pub struct Read {
    positive: bool,
    valid: std::ops::RangeInclusive<UnixSecond>,
    der: Vec<u8>,
    cert: Certificate,
    issuer: Vec<u8>,
    subject: Vec<u8>,
    self_issued: bool,
    extensions: Vec<Extension>,
    /// Without `basicConstraints` nothing.
    ca: bool,
    path_len: Option<usize>,
    /// From before there were extensions.
    old: bool,
    key_usage: Option<u8>,
    purposes: Option<Vec<Vec<u8>>>,
    /// The entries of the `subjectAltName`.
    alternative: Option<Vec<General>>,
    permitted: Vec<General>,
    excluded: Vec<General>,
    policies: Vec<Policy>,
    /// Whether all their qualifiers are known.
    qualifiers_known: bool,
    mappings: Vec<(Policy, Policy)>,
    explicit: Option<usize>,
    no_mapping: Option<usize>,
    no_any: Option<usize>,
    key: AnyPublicKey,
}

impl Read {
    pub fn new(der: &[u8]) -> Option<Self> {
        let cert = Certificate::from_der((der).to_vec()).ok()?;
        let mut tbs = Reader::only_sequence(der).unwrap().read_sequence().unwrap();
        let old = if tbs.peek_tag() == Some(tag::context::<0>()) {
            let version = tbs.read_tlv(tag::context::<0>()).unwrap();
            Reader::new(version).read_integer_body().unwrap() != [2]
        } else {
            true
        };
        let serial = tbs.read_integer_body().unwrap();
        let positive = serial[0] & 128 == 0 && serial.iter().any(|b| *b != 0);
        let _algorithm = tbs.read_sequence().unwrap();
        let issuer = tbs.read_element().unwrap().encoded().to_vec();
        let mut validity = tbs.read_sequence().unwrap();
        let first = date(validity.read_element().unwrap().parts());
        let last = date(validity.read_element().unwrap().parts());
        assert!(validity.is_empty());
        let subject = tbs.read_element().unwrap().encoded().to_vec();
        let _spki = tbs.read_sequence().unwrap();
        let mut read = Self {
            positive,
            valid: first..=last,
            der: der.to_vec(),
            self_issued: issuer == subject,
            issuer,
            subject,
            extensions: Vec::new(),
            ca: false,
            path_len: None,
            old,
            key_usage: None,
            purposes: None,
            alternative: None,
            permitted: Vec::new(),
            excluded: Vec::new(),
            policies: Vec::new(),
            qualifiers_known: true,
            mappings: Vec::new(),
            explicit: None,
            no_mapping: None,
            no_any: None,
            key: cert.decoded_key().clone(),
            cert,
        };
        for extension in extensions(&mut tbs) {
            read.take(&extension);
            read.extensions.push(extension);
        }
        Some(read)
    }

    fn take(&mut self, extension: &Extension) {
        let value = &extension.value[..];
        match extension.oid.as_oid() {
            oid::BASIC_CONSTRAINTS => {
                for (t, body) in inside(value) {
                    match t {
                        tag::BOOLEAN => self.ca = true,
                        _ => self.path_len = Some(count(body)),
                    }
                }
            }
            oid::KEY_USAGE => self.key_usage = Some(elements(value)[0].1[1]),
            oid::EXT_KEY_USAGE => {
                self.purposes = Some(inside(value).iter().map(|(_, id)| id.to_vec()).collect());
            }
            oid::SUBJECT_ALT_NAME => {
                let general = |&(tag, value): &(u8, &[u8])| General {
                    tag,
                    value: value.to_vec(),
                    unclear: false,
                };
                self.alternative = Some(inside(value).iter().map(general).collect());
            }
            oid::NAME_CONSTRAINTS => {
                for (list, subtrees) in inside(value) {
                    let trees = elements(subtrees).into_iter().map(|(_, subtree)| {
                        let (tag, value) = elements(subtree)[0];
                        General {
                            tag,
                            value: value.to_vec(),
                            unclear: false,
                        }
                    });
                    match list {
                        0xa0 => self.permitted.extend(trees),
                        _ => self.excluded.extend(trees),
                    }
                }
            }
            oid::CERTIFICATE_POLICIES => {
                for (_, information) in inside(value) {
                    let fields = elements(information);
                    self.policies.push(fields[0].1.to_vec());
                    for (_, qualifiers) in &fields[1..] {
                        for (_, qualifier) in elements(qualifiers) {
                            // What comes after the identifier can have any tag.
                            let id = Reader::new(qualifier).read_oid().expect("it was read");
                            self.qualifiers_known &= [oid::CPS_URI, oid::USER_NOTICE].contains(&id);
                        }
                    }
                }
            }
            oid::POLICY_MAPPINGS => {
                for (_, pair) in inside(value) {
                    let [(_, issuer), (_, subject)] = elements(pair)[..] else {
                        panic!("it was read as a pair");
                    };
                    self.mappings.push((issuer.to_vec(), subject.to_vec()));
                }
            }
            oid::POLICY_CONSTRAINTS => {
                for (field, body) in inside(value) {
                    match field {
                        0x80 => self.explicit = Some(count(body)),
                        _ => self.no_mapping = Some(count(body)),
                    }
                }
            }
            oid::INHIBIT_ANY_POLICY => self.no_any = Some(count(elements(value)[0].1)),
            _ => {}
        }
    }

    fn has(&self, id: Oid<'_>) -> bool {
        self.extensions.iter().any(|e| e.oid.as_oid() == id)
    }

    fn unread_alternative(&self) -> bool {
        let mut names = self.alternative.iter().flatten();
        names.any(|name| UNREAD.contains(&name.tag))
    }

    /// Whether every critical extension can be processed, in an anchor or below one.
    pub fn critical(&self, anchor: bool) -> bool {
        let known = |extension: &Extension| match extension.oid.as_oid() {
            oid::BASIC_CONSTRAINTS
            | oid::KEY_USAGE
            | oid::EXT_KEY_USAGE
            | oid::NAME_CONSTRAINTS
            | oid::POLICY_CONSTRAINTS
            | oid::INHIBIT_ANY_POLICY => true,
            oid::SUBJECT_ALT_NAME => !self.unread_alternative(),
            oid::CERTIFICATE_POLICIES => !anchor && self.qualifiers_known,
            oid::POLICY_MAPPINGS => !anchor,
            _ => false,
        };
        self.extensions.iter().all(|e| !e.critical || known(e))
    }

    /// Bit 5 of the `keyUsage`, if there is one.
    fn may_sign_certificates(&self) -> bool {
        self.key_usage.is_none_or(|bits| bits & 0x04 != 0)
    }

    fn issues(&self) -> bool {
        self.ca && self.may_sign_certificates()
    }

    /// `any` stands for every purpose, in an issuer alone.
    fn serves(&self, issuer: bool) -> bool {
        let has =
            |id: Oid<'_>, purposes: &[Vec<u8>]| purposes.iter().any(|purpose| purpose == id.body());
        self.purposes.as_ref().is_none_or(|purposes| {
            has(oid::ID_KP_SERVER_AUTH, purposes)
                || issuer && has(oid::ANY_EXTENDED_KEY_USAGE, purposes)
        })
    }

    /// What is asked of every certificate that the peer sends.
    fn sound(&self, usage: Use, now: &Time) -> Verdict {
        let current = self.valid.contains(&now.unix_second());
        let admitted = SignaturePolicy::modern()
            .admit_key(usage, &self.key)
            .is_ok();
        let common = matches!(self.key, AnyPublicKey::Ecdsa(_) | AnyPublicKey::Rsa(_));
        Verdict::of(self.positive && current && admitted).unless(!common)
    }

    /// The names that a constraint above is held against, with the subject and with its
    /// addresses if no others are given.
    fn names(&self) -> Vec<General> {
        let mut names = self.alternative.clone().unwrap_or_default();
        if !names.iter().any(|name| name.tag == EMAIL) {
            names.extend(
                attributes(&self.subject)
                    .into_iter()
                    .flatten()
                    .filter(|a| a.id == oid::EMAIL_ADDRESS.body())
                    .map(|a| General {
                        tag: EMAIL,
                        value: a.value.to_vec(),
                        unclear: !STRINGS.contains(&a.tag),
                    }),
            );
        }
        if self.subject != [0x30, 0] {
            names.push(General {
                tag: DIRECTORY,
                value: self.subject.clone(),
                unclear: false,
            });
        }
        names
    }

    /// Whether what this one is called is within what `ca` may certify. The second says that
    /// there was something to compare.
    fn within(&self, ca: &Self, leaf: bool) -> (Verdict, bool) {
        let names = self.names();
        let of = |list: &[General], form: u8| -> Vec<General> {
            list.iter()
                .filter(|name| name.tag == form)
                .cloned()
                .collect()
        };
        let mut verdict = Holds;
        let mut compared = false;
        for form in [EMAIL, DNS, DIRECTORY, URI, IP].into_iter().chain(UNREAD) {
            let (permitted, excluded) = (of(&ca.permitted, form), of(&ca.excluded, form));
            let names = of(&names, form);
            if names.is_empty() || permitted.is_empty() && excluded.is_empty() {
                continue;
            }
            compared = true;
            verdict = verdict.min(Verdict::all(names.iter().map(|name| {
                if name.unclear {
                    return Open;
                }
                let name = &name.value[..];
                let inside = |base: &General, excluded| match form {
                    EMAIL => email(name, &base.value, excluded),
                    DNS => dns(name, &base.value, excluded),
                    DIRECTORY => directory(name, &base.value, excluded),
                    URI => uri(name, &base.value, excluded),
                    IP => Verdict::of(address(name, &base.value)),
                    // It cannot be told, and so it is neither permitted nor free.
                    _ => Verdict::of(excluded),
                };
                let comparable = match form {
                    EMAIL => email_comparable(name),
                    URI => uri_host(name).0,
                    _ => Holds,
                };
                let free = Verdict::any(excluded.iter().map(|base| inside(base, true))).not();
                let granted = if permitted.is_empty() {
                    Holds
                } else {
                    Verdict::any(permitted.iter().map(|base| inside(base, false)))
                };
                comparable.min(free).min(granted)
            })));
        }
        if leaf && self.alternative.is_none() {
            let of_host = |list: &[General]| list.iter().any(|b| [DNS, IP].contains(&b.tag));
            let nameless = !attributes(&self.subject)
                .iter()
                .flatten()
                .any(|a| a.id == oid::COMMON_NAME.body());
            if nameless && of_host(&ca.permitted) {
                verdict = Fails;
            } else if !nameless && (of_host(&ca.permitted) || of_host(&ca.excluded)) {
                // A common name counts if it could be the name of a host.
                verdict = verdict.min(Open);
            }
        }
        (verdict, compared)
    }
}

fn text(value: &[u8]) -> String {
    String::from_utf8_lossy(value).to_ascii_lowercase()
}

/// Without the dot of the root.
fn rootless(name: &str) -> &str {
    name.strip_suffix('.')
        .filter(|rest| !rest.is_empty())
        .unwrap_or(name)
}

/// The labels from the right to the left.
fn labels(name: &str) -> Vec<&str> {
    name.split('.').rev().collect()
}

/// Whether it can be compared as it stands.
fn plain(name: &str) -> bool {
    name.split('.').all(|label| {
        let letter = |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'_';
        !label.is_empty() && label.bytes().all(letter)
    })
}

/// Whether it is a host for everybody: nothing that is an address to some, or no label.
fn simple(name: &str) -> bool {
    let label = |label: &str| {
        (1..=63).contains(&label.len()) && label.bytes().all(|b| b.is_ascii_alphanumeric())
    };
    name.len() <= 200
        && name.split('.').all(label)
        && labels(name)[0].starts_with(|c: char| c.is_ascii_alphabetic())
}

/// A domain that is a constraint: its labels, and whether it stands only for what is below.
/// `None` if nobody knows what was meant.
fn domain(base: &str) -> Option<(Vec<&str>, bool)> {
    let base = rootless(base);
    let (base, below) = base.strip_prefix('.').map_or((base, false), |b| (b, true));
    plain(base).then(|| (labels(base), below))
}

/// What cannot be read excludes everything and permits nothing.
fn unreadable(excluded: bool) -> Verdict {
    Verdict::of(excluded)
}

fn dns(name: &[u8], base: &[u8], excluded: bool) -> Verdict {
    let (name, base) = (text(name), text(base));
    if base.is_empty() {
        return Holds;
    }
    let Some((base, below)) = domain(&base) else {
        return unreadable(excluded);
    };
    let name = labels(rootless(&name));
    if name.starts_with(&base) && (!below || name.len() > base.len()) {
        return Holds;
    }
    // A wildcard stands for all names with one label more. If one of them is excluded so is
    // the wildcard. The verifier goes further and looks at any number of labels.
    match name.split_last() {
        Some((&"*", [])) if excluded => Open,
        Some((&"*", apex)) if excluded && base.starts_with(apex) => {
            Holds.unless(below || base.len() > apex.len() + 1)
        }
        _ => Fails,
    }
}

/// A constraint on a host is about that host, or with a dot about all below it.
fn host(name: &str, base: &str, excluded: bool) -> Verdict {
    let Some((base, below)) = domain(base) else {
        return unreadable(excluded);
    };
    let name = labels(rootless(name));
    Verdict::of(if below {
        name.len() > base.len() && name.starts_with(&base)
    } else {
        name == base
    })
}

fn email_comparable(name: &[u8]) -> Verdict {
    let name = text(name);
    match name.split('@').collect::<Vec<_>>()[..] {
        [local, host] if !local.is_empty() => Holds.unless(!simple(rootless(host))),
        _ => Fails,
    }
}

fn email(name: &[u8], base: &[u8], excluded: bool) -> Verdict {
    // The part before the host is compared as it is written.
    let (name, base) = (String::from_utf8_lossy(name), String::from_utf8_lossy(base));
    let Some((local, at)) = name.rsplit_once('@') else {
        return Open;
    };
    let at = at.to_ascii_lowercase();
    let Some((mailbox, of)) = base.rsplit_once('@') else {
        return host(&at, &base.to_ascii_lowercase(), excluded);
    };
    let of = of.to_ascii_lowercase();
    if mailbox.is_empty() || mailbox.contains('@') || !plain(rootless(&of)) {
        return unreadable(excluded);
    }
    Verdict::of(mailbox == local && rootless(&at) == rootless(&of))
}

/// Whether a URI has a host that can be compared, and that host.
fn uri_host(name: &[u8]) -> (Verdict, String) {
    let name = text(name);
    let authority = name
        .split_once(':')
        .and_then(|(scheme, rest)| Some((scheme, rest.strip_prefix("//")?)));
    let Some((scheme, rest)) = authority else {
        return (Fails, String::new());
    };
    let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if host.is_empty() || host.parse::<std::net::Ipv4Addr>().is_ok() {
        return (Fails, String::new());
    }
    let clear = simple(rootless(host))
        && scheme.starts_with(|c: char| c.is_ascii_alphabetic())
        && scheme.bytes().all(|b| b.is_ascii_alphanumeric());
    (Holds.unless(!clear), host.to_owned())
}

fn uri(name: &[u8], base: &[u8], excluded: bool) -> Verdict {
    match uri_host(name) {
        (Holds, name) => host(&name, &text(base), excluded),
        // It is judged by that alone.
        _ => Open,
    }
}

fn address(name: &[u8], base: &[u8]) -> bool {
    let (network, mask) = base.split_at(base.len() / 2);
    network.len() == name.len()
        && (name.iter().zip(network).zip(mask)).all(|((a, b), mask)| (a ^ b) & mask == 0)
}

struct Attribute<'a> {
    id: &'a [u8],
    tag: u8,
    value: &'a [u8],
}

/// The attributes of a `Name`, those of each relative distinguished name together.
fn attributes(name: &[u8]) -> Vec<Vec<Attribute<'_>>> {
    let rdn = |(_, set)| {
        let mut found = Vec::new();
        for (_, pair) in elements(set) {
            let [(_, id), (tag, value)] = elements(pair)[..] else {
                panic!("it was read as a pair");
            };
            found.push(Attribute { id, tag, value });
        }
        found
    };
    inside(name).into_iter().map(rdn).collect()
}

/// Whether the relative distinguished names of `base` are the first ones of `name`.
fn directory(name: &[u8], base: &[u8], excluded: bool) -> Verdict {
    let (name, base) = (attributes(name), attributes(base));
    if base.len() > name.len() {
        return Fails;
    }
    Verdict::all(name.iter().zip(&base).map(|(a, b)| same(a, b, excluded)))
}

fn same(a: &[Attribute<'_>], b: &[Attribute<'_>], excluded: bool) -> Verdict {
    if let ([a], [b]) = (a, b) {
        if a.id != b.id {
            return Fails;
        }
        if let (Some(a), Some(b)) = (words(a), words(b)) {
            return Verdict::of(a == b);
        }
    }
    let equal = a.len() == b.len()
        && (a.iter().zip(b)).all(|(a, b)| (a.id, a.tag, a.value) == (b.id, b.tag, b.value));
    // One that nobody can compare may not be permitted either.
    if equal && excluded { Holds } else { Open }
}

/// Letters and digits of ASCII without regard to case and spacing, if it is nothing but those.
fn words(attribute: &Attribute<'_>) -> Option<Vec<String>> {
    let clear = |b: &u8| b.is_ascii_alphanumeric() || *b == b' ';
    (STRINGS.contains(&attribute.tag) && attribute.value.iter().all(clear)).then(|| {
        let text = text(attribute.value);
        text.split_whitespace().map(str::to_owned).collect()
    })
}

/// A path from the anchor down, without it and with the leaf.
struct Path<'a> {
    anchor: &'a Read,
    below: &'a [&'a Read],
}

impl Path<'_> {
    /// The certificates between two of them that count, those that are not self-issued.
    fn between(&self, from: usize, to: usize) -> usize {
        let counted = self.below[from..to].iter().filter(|c| !c.self_issued);
        counted.count()
    }

    /// Whether a field with a number of certificates to skip is in force at number `at`. The
    /// field of an anchor is, whatever number it has (RFC 5937 section 2).
    fn in_force(&self, at: usize, field: impl Fn(&Read) -> Option<usize>) -> bool {
        field(self.anchor).is_some()
            || (0..at).any(|i| field(self.below[i]).is_some_and(|n| n <= self.between(i + 1, at)))
    }

    /// Sections 6.1.4 (h) and (i) and 6.1.5 (a) and (b).
    fn demands_policy(&self) -> bool {
        let last = self.below.len() - 1;
        let by_issuer = |i: usize| {
            let skip = self.below[i].explicit;
            skip.is_some_and(|n| n <= self.between(i + 1, last) + 1)
        };
        self.anchor.explicit.is_some()
            || self.below[last].explicit == Some(0)
            || (0..last).any(by_issuer)
    }

    /// Whether something that is expected of certificate `at`, a policy or with `None` any of
    /// them, can be followed down to the leaf.
    fn carried<'p>(
        &'p self,
        at: usize,
        expected: Option<&'p [u8]>,
        with_mappings: bool,
        known: &mut BTreeMap<(usize, Option<&'p [u8]>), bool>,
    ) -> bool {
        if let Some(&carried) = known.get(&(at, expected)) {
            return carried;
        }
        let cert = self.below[at];
        let any = oid::ANY_POLICY.body();
        let leaf = at + 1 == self.below.len();
        let any_counts = cert.policies.iter().any(|p| p == any)
            && (!self.in_force(at, |c| c.no_any) || cert.self_issued && !leaf);
        let asserted = cert.policies.iter().map(|p| &p[..]).filter(|p| *p != any);
        let mappings = if with_mappings {
            &cert.mappings[..]
        } else {
            &[]
        };
        // What exists at this depth.
        let mut here: Vec<&[u8]> = match expected {
            Some(policy) => asserted.filter(|p| *p == policy).collect(),
            None => asserted.collect(),
        };
        if any_counts {
            match expected {
                Some(policy) => here.push(policy),
                None => here.extend(mappings.iter().map(|(issuer, _)| &issuer[..])),
            }
        }
        let carried = if leaf {
            any_counts || !here.is_empty()
        } else {
            let mapped = |policy: &[u8]| mappings.iter().any(|(issuer, _)| issuer == policy);
            let mut next = BTreeSet::new();
            for policy in here {
                if !mapped(policy) {
                    let _new = next.insert(Some(policy));
                } else if !self.in_force(at, |c| c.no_mapping) {
                    let of_it = mappings.iter().filter(|(issuer, _)| issuer == policy);
                    next.extend(of_it.map(|(_, subject)| Some(&subject[..])));
                }
            }
            if any_counts && expected.is_none() {
                let _new = next.insert(None);
            }
            next.into_iter()
                .any(|policy| self.carried(at + 1, policy, with_mappings, known))
        };
        let _new = known.insert((at, expected), carried);
        carried
    }

    fn judge(&self, pinned: bool, now: &Time) -> (Vec<(Concern, Verdict)>, Shown) {
        let anchor = self.anchor;
        let (leaf, issuers) = self.below.split_last().expect("the leaf at least");
        let mut shown = Shown {
            pinned,
            ..Shown::default()
        };

        let critical = anchor.critical(true) && self.below.iter().all(|c| c.critical(false));

        let anchors = (anchor.ca || anchor.old && !anchor.has(oid::BASIC_CONSTRAINTS))
            && anchor.may_sign_certificates();
        let of_issuers = issuers
            .iter()
            .map(|c| Verdict::of(c.issues() && c.serves(true)).min(c.sound(Use::Chain, now)));
        let states_signing = leaf.key_usage.is_some_and(|bits| bits & 0x04 != 0);
        let profile = leaf.serves(false)
            && leaf.key_usage.is_none_or(|bits| bits & 0x80 != 0)
            && (leaf.ca || !states_signing)
            && !leaf.has(oid::NAME_CONSTRAINTS)
            && !leaf.has(oid::POLICY_MAPPINGS)
            && !leaf.has(oid::INHIBIT_ANY_POLICY);
        // A CA is a server only where it is trusted as itself. An anchor that could issue and
        // that somebody else issued is there to issue and is not trusted as itself.
        let place = if pinned {
            leaf.self_issued || !anchors
        } else {
            anchors && !leaf.ca
        };
        let role = Verdict::all(of_issuers)
            .min(leaf.sound(Use::Proof, now))
            .min(Verdict::of(profile && place && anchor.serves(true)));

        // For each that limits the path, those that count below it.
        let last = issuers.len();
        let short =
            |limit: Option<usize>, from| limit.is_none_or(|n| self.between(from, last) <= n);
        let length = last <= usize::from(INTERMEDIATES)
            && short(anchor.path_len, 0)
            && (0..last).all(|i| short(self.below[i].path_len, i + 1));

        let mut names = Holds;
        for (i, cert) in self.below.iter().enumerate() {
            if i < last && cert.self_issued {
                continue;
            }
            for ca in std::iter::once(&anchor).chain(&self.below[..i]) {
                let (verdict, compared) = cert.within(ca, i == last);
                names = names.min(verdict);
                shown.names |= compared;
            }
        }

        shown.policy = self.demands_policy();
        let policy = |with_mappings| self.carried(0, None, with_mappings, &mut BTreeMap::new());
        let policies = !shown.policy || policy(true);
        shown.mapped = shown.policy && policies && !policy(false);

        let verdicts = vec![
            (Concern::Critical, Verdict::of(critical)),
            (Concern::Role, role),
            (Concern::Length, Verdict::of(length)),
            (Concern::Names, names),
            (Concern::Policy, Verdict::of(policies)),
        ];
        (verdicts, shown)
    }
}

struct Search<'a> {
    anchor: &'a Read,
    /// The leaf is the first.
    pool: &'a [Read],
    now: &'a Time,
    steps: usize,
    /// Whether the key of one, the anchor for `None`, has signed another.
    signed: BTreeMap<(Option<usize>, usize), bool>,
    judged: Judged,
}

impl<'a> Search<'a> {
    fn signed(&mut self, issuer: Option<usize>, child: usize) -> bool {
        let key = &issuer.map_or(self.anchor, |i| &self.pool[i]).key;
        let cert = &self.pool[child].cert;
        *self.signed.entry((issuer, child)).or_insert_with(|| {
            cert.verify_signature_with_policy(key, &SignaturePolicy::modern())
                .is_ok()
        })
    }

    fn judge(&mut self, below: &[&Read], pinned: bool) {
        let path = Path {
            anchor: self.anchor,
            below,
        };
        let (verdicts, shown) = path.judge(pinned, self.now);
        let verdict = Verdict::all(verdicts.iter().map(|(_, verdict)| *verdict));
        self.judged.verdict = self.judged.verdict.max(verdict);
        if verdict == Holds {
            self.judged.shown = shown;
        }
        let not_met: Vec<_> = verdicts.iter().filter(|(_, v)| *v != Holds).collect();
        if let [(concern, Fails)] = not_met[..] {
            let _new = self.judged.alone.insert(*concern);
        }
    }

    /// Every path that goes on from `above`, by names and signatures. `None` if it takes too
    /// many steps to see them all.
    fn walk(&mut self, above: &mut Vec<usize>) -> Option<()> {
        let pool = self.pool;
        let issuer = above.last().copied();
        let name = &issuer.map_or(self.anchor, |i| &pool[i]).subject;
        for child in 0..pool.len() {
            if self.judged.verdict == Holds {
                return Some(());
            }
            if pool[child].issuer != *name || above.contains(&child) {
                continue;
            }
            self.steps = self.steps.checked_sub(1)?;
            if !self.signed(issuer, child) {
                continue;
            }
            above.push(child);
            if child == 0 {
                let below: Vec<_> = above.iter().map(|&i| &pool[i]).collect();
                self.judge(&below, false);
            } else if above.len() <= usize::from(INTERMEDIATES) + 1 {
                // One more than there may be, so that what is too long is seen.
                self.walk(above)?;
            }
            let _child = above.pop();
        }
        Some(())
    }
}

/// Whether there is a path from `anchor` to the first certificate of `chain`, over any of the
/// others in any order. `None` if there are too many ways to try.
pub fn judge(anchor: &Read, chain: &[Vec<u8>], now: &Time) -> Option<Judged> {
    let mut pool: Vec<Read> = Vec::new();
    for (i, der) in chain.iter().enumerate() {
        if pool.iter().any(|known| known.der == *der) {
            continue;
        }
        match Read::new(der) {
            Some(read) => pool.push(read),
            // Without a leaf there is no path.
            None if i == 0 => break,
            None => {}
        }
    }
    let mut search = Search {
        anchor,
        pool: &pool,
        now,
        steps: STEPS,
        signed: BTreeMap::new(),
        judged: Judged {
            verdict: Fails,
            shown: Shown::default(),
            alone: BTreeSet::new(),
        },
    };
    let Some(leaf) = pool.first() else {
        return Some(search.judged);
    };
    if leaf.der == anchor.der && (!leaf.self_issued || search.signed(None, 0)) {
        search.judge(&[leaf], true);
    }
    search.walk(&mut Vec::new())?;
    Some(search.judged)
}
