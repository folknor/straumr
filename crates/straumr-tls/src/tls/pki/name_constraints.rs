//! RFC 5280 name constraint evaluation on the selected path.
use super::error::{CertificateReason, NameForm};
use crate::ident::{ReferenceName, is_plain_host, looks_like_ip_literal, strip_trailing_dot};
#[cfg(test)]
use crate::tls::Error;
use crate::x509::{DnsSubtree, EmailSubtree, HostSubtree, NameValue, cert::CertFields};
use alloc::{string::String, vec::Vec};
use straumr_crypto::der::Oid;

use crate::x509::cert::ChainPurpose;

struct Names<'a> {
    cert: &'a CertFields<'a>,
    legacy_server: bool,
    candidates: &'a [String],
    fallback: &'a [String],
}

impl<'a> Names<'a> {
    fn select(cert: &'a CertFields<'a>, leaf: Option<ChainPurpose>) -> Self {
        let legacy_server = leaf == Some(ChainPurpose::Server) && cert.san.count == 0;
        Self {
            cert,
            legacy_server,
            candidates: if legacy_server {
                &cert.common_names
            } else {
                &[]
            },
            fallback: if cert.san.emails.is_empty() {
                &cert.subject_emails
            } else {
                &[]
            },
        }
    }

    // Charge the subject even when empty, all SANs including unhandled
    // forms, and every selected CN before filtering for DNS syntax.
    fn cost(&self) -> usize {
        self.cert.san.count + 1 + self.candidates.len() + self.fallback.len()
    }
}

/// Charge all comparisons on this edge to the shared search budget.
pub(super) fn check_names(
    cert: &CertFields<'_>,
    in_scope: &[&crate::x509::NameConstraints],
    leaf: Option<ChainPurpose>,
    work: &mut super::search::Work,
) -> Result<(), CertificateReason> {
    if in_scope.is_empty() {
        return Ok(());
    }
    let names = Names::select(cert, leaf);
    for nc in in_scope {
        for set in [&nc.excluded, &nc.permitted] {
            work.compare_names(names.cost(), set.comparison_cost())?;
        }
    }
    enforce_constraints_on_cert(names, in_scope)
}

/// Enforces the accumulated, in-scope name constraints (`active`) against a
/// single subordinate certificate, per RFC 5280 §4.2.1.10 / §6.1.4 step (g).
///
/// Each constraint in `active` is checked independently, which yields the
/// RFC's accumulated state (intersection of the permitted subtrees, union of
/// the excluded ones): a name matching an excluded subtree of *any* in-scope
/// CA is fatal, and every CA that declares a permitted subtree of some form
/// requires every name of that form in `cert` to fall within one of its
/// entries. A form no CA constrains is unrestricted - a leaf whose SAN holds
/// only rfc822Name / URI entries passes a CA that permits only dNSName
/// subtrees untouched, as the RFC requires.
///
/// The names of `cert` that take part, by form:
///   * dNSName - SAN entries. For SAN-less server leaves retain the
///     conservative constraint on a DNS-like CN. This can only reject
///     a path. Hostname authentication always requires a SAN.
///   * iPAddress - the SAN iPAddress entries.
///   * rfc822Name - the SAN rfc822Name entries, or, when there are none, the
///     PKCS#9 `emailAddress` attributes of the subject DN (§4.2.1.10). Under
///     any constraint of this form, permitted or excluded, an address whose
///     host is not one in ASCII is refused.
///   * uniformResourceIdentifier - the SAN URI entries; the constraint
///     applies to each URI's host component ([`uri_in_subtree`]). Under any
///     constraint of this form, permitted or excluded, a URI without a host
///     name must be refused (§4.2.1.10, [`uri_names_host`]).
///   * directoryName - the subject DN (unless empty) plus every SAN
///     directoryName entry, matched by RDN prefix ([`in_directory`]).
///   * otherName / x400Address / ediPartyName / registeredID - forms this
///     crate cannot match. When some in-scope CA declares a subtree of such a
///     form *and* `cert` presents a SAN entry of that form, the certificate
///     is refused (it could be neither admitted nor excluded correctly);
///     when `cert` presents no name of that form the subtree is inert and
///     ignored, exactly as the RFC's per-form rule prescribes.
///
/// A dNSName wildcard SAN is treated as the subtree it spans when tested
/// against excluded subtrees (see the body); the permitted direction needs
/// no such treatment.
///
/// A constraint that is no domain, host or mailbox ([`DnsSubtree::Invalid`],
/// [`HostSubtree::Invalid`]) says nothing about which names were meant. It
/// excludes every name of its form, or permits none.
///
/// Beyond the RFC, a *leaf* with no subjectAltName extension and no
/// DNS-plausible CN - nothing `verify_hostname` could ever match - is
/// refused while some in-scope CA declares a permitted dNSName / iPAddress
/// subtree: this validator serves TLS, and a nameless leaf under a
/// host-constrained CA is never what the constraint intended (modern PKI -
/// CA/B Forum BR §7.1.4.2 - requires a SAN on server certificates anyway).
/// A CA that declared ONLY excluded subtrees does not by itself force a name
/// to exist. Intermediates are exempt: their names are never authenticated,
/// and a CA certificate carries no SAN as a rule.
fn enforce_constraints_on_cert(
    Names {
        cert,
        candidates,
        fallback,
        legacy_server,
    }: Names<'_>,
    active: &[&crate::x509::NameConstraints],
) -> Result<(), CertificateReason> {
    let san = &cert.san;
    let ips = &san.ips;
    let hosts = core::cell::OnceCell::new();
    let mail = core::cell::OnceCell::new();
    let forms = san.forms;

    // Conservatively constrain legacy CN assertions without authenticating them.
    let common_names: Vec<_> = candidates
        .iter()
        .map(String::as_str)
        .filter(|cn| cn_is_plausible_dns_name(cn))
        .collect();
    let dns = san.dns.iter().copied().chain(common_names.iter().copied());
    // RFC 5280 §4.2.1.10 falls back to all subject emailAddress attributes
    // only in the absence of an rfc822Name.
    let emails = san
        .emails
        .iter()
        .copied()
        .chain(fallback.iter().map(String::as_str));
    // The subject DN itself is a directoryName unless empty (§6.1.4 g).
    // Prepare each name once, even under several directory subtrees.
    let dir_names = core::cell::OnceCell::new();
    let directories = || {
        dir_names.get_or_init(|| {
            (cert.subject != crate::x509::EMPTY_NAME)
                .then_some(cert.subject)
                .into_iter()
                .chain(san.directory.iter().copied())
                .map(dn_rdns)
                .collect::<Vec<_>>()
        })
    };

    // Nameless-leaf rule (see above): no SAN extension and no DNS-plausible
    // CN. A SAN holding only names of other forms is not nameless - those
    // names are simply of forms a dNSName / iPAddress subtree does not
    // restrict.
    if legacy_server && common_names.is_empty() {
        let any_permitted_host = active
            .iter()
            .any(|nc| !nc.permitted.dns.is_empty() || !nc.permitted.ip.is_empty());
        if any_permitted_host {
            return Err(CertificateReason::NameConstraint(NameForm::MissingHost));
        }
    }

    // A wildcard SAN authorises every host under its suffix, so an excluded
    // subtree that falls anywhere inside that span must count as a match.
    // Comparing literally (`dns_in_subtree("*.example.com",
    // "secure.example.com")` is false, because "*" is just a label) let the
    // standard "delegate example.com but not secure.example.com" pattern be
    // defeated: a leaf with `SAN = *.example.com` passed both the permitted
    // and excluded checks and then authenticated `secure.example.com` via
    // `dns_names_match`. Normalise the wildcard to the subtree it covers.
    //
    // The permitted-subtree direction below needs no such treatment: a
    // wildcard is permitted only when its literal suffix already sits inside
    // a permitted base, which is the conservative answer.
    let excluded_dns_hit = |name: &str, base: &DnsSubtree| {
        matches!(base, DnsSubtree::Invalid)
            || dns_in_subtree(name, base)
            || super::identity::PresentedDns::new(name)
                .wildcard_suffix()
                .is_some_and(|apex| match base {
                    DnsSubtree::Any | DnsSubtree::Invalid => true,
                    DnsSubtree::Domain(domain) | DnsSubtree::Subdomains(domain) => {
                        domain_or_below(domain, apex)
                    }
                })
    };

    for nc in active {
        // A subtree form we cannot evaluate, constraining a form the
        // certificate presents: fail closed.
        if nc.unsupported_forms().intersects(forms) {
            return Err(CertificateReason::NameConstraint(NameForm::Unsupported));
        }

        // A subject attribute can hold any character. `ReferenceName` maps some
        // to ASCII, and the comparison below would not: the mailbox of an
        // excluded host could be spelled so that it is not found.
        let emails = if nc.permitted.email.is_empty() && nc.excluded.email.is_empty() {
            &[][..]
        } else {
            mail.get_or_init(|| {
                emails
                    .clone()
                    .map(|e| {
                        let (local, host) = e.rsplit_once('@')?;
                        if local.is_empty() || local.contains('@') || !host.is_ascii() {
                            return None;
                        }
                        ReferenceName::parse(host)?;
                        Some((local, host))
                    })
                    .collect::<Option<Vec<_>>>()
            })
            .as_deref()
            .ok_or(CertificateReason::NameConstraint(NameForm::Email))?
        };
        let uris = if nc.permitted.uri.is_empty() && nc.excluded.uri.is_empty() {
            &[][..]
        } else {
            hosts
                .get_or_init(|| {
                    san.uris
                        .iter()
                        .map(|uri| {
                            let pair = [uri_host(uri, true), uri_host(uri, false)];
                            uri_names_host(&pair).then_some(pair)
                        })
                        .collect::<Option<Vec<_>>>()
                })
                .as_deref()
                .ok_or(CertificateReason::NameConstraint(NameForm::Uri))?
        };

        // Excluded subtrees: any match in any in-scope CA is fatal.
        let ex = &nc.excluded;
        if dns
            .clone()
            .any(|n| ex.dns.iter().any(|b| excluded_dns_hit(n, b)))
        {
            return Err(CertificateReason::NameConstraint(NameForm::Dns));
        }
        if ips
            .iter()
            .any(|ip| ex.ip.iter().any(|base| base.contains(*ip)))
        {
            return Err(CertificateReason::NameConstraint(NameForm::Ip));
        }
        if emails
            .iter()
            .copied()
            .any(|n| ex.email.iter().any(|b| email_excluded_hit(n, b)))
        {
            return Err(CertificateReason::NameConstraint(NameForm::Email));
        }
        if uris
            .iter()
            .any(|n| ex.uri.iter().any(|b| uri_excluded_hit(n, b)))
        {
            return Err(CertificateReason::NameConstraint(NameForm::Uri));
        }
        if ex.directory.iter().any(|base| {
            let base = dn_rdns(base.to_der());
            directories()
                .iter()
                .any(|name| in_directory(name, &base, true))
        }) {
            return Err(CertificateReason::NameConstraint(NameForm::Directory));
        }

        // Permitted subtrees: for each form this CA constrains, every name
        // of that form must match at least one of its entries. A form with
        // no permitted entry here is unrestricted by this CA.
        let pm = &nc.permitted;
        if !pm.dns.is_empty()
            && !dns
                .clone()
                .all(|n| pm.dns.iter().any(|b| dns_in_subtree(n, b)))
        {
            return Err(CertificateReason::NameConstraint(NameForm::Dns));
        }
        if !pm.ip.is_empty()
            && !ips
                .iter()
                .all(|ip| pm.ip.iter().any(|base| base.contains(*ip)))
        {
            return Err(CertificateReason::NameConstraint(NameForm::Ip));
        }
        if !pm.email.is_empty()
            && !emails
                .iter()
                .copied()
                .all(|n| pm.email.iter().any(|b| email_in_subtree(n, b)))
        {
            return Err(CertificateReason::NameConstraint(NameForm::Email));
        }
        if !pm.uri.is_empty()
            && !uris
                .iter()
                .all(|n| pm.uri.iter().any(|b| uri_in_subtree(n, b)))
        {
            return Err(CertificateReason::NameConstraint(NameForm::Uri));
        }
        if !pm.directory.is_empty() {
            let bases: Vec<_> = pm.directory.iter().map(|b| dn_rdns(b.to_der())).collect();
            if !directories()
                .iter()
                .all(|name| bases.iter().any(|base| in_directory(name, base, false)))
            {
                return Err(CertificateReason::NameConstraint(NameForm::Directory));
            }
        }
    }
    Ok(())
}

/// True if `name` falls within the dNSName subtree `base` per RFC 5280
/// §4.2.1.10. The constraint is a domain name in standard form:
/// * base "example.com" matches "example.com" and any host of the form
///   "*.example.com" (label-aligned suffix match).
/// * base ".example.com" (leading dot) matches any "*.example.com" but
///   NOT "example.com" itself (this leading-dot convention is widely
///   implemented for "all subdomains, not the apex").
///
/// Case-insensitive compare per RFC 4343 §2. A single trailing dot (the
/// fully-qualified "root" form, `host.example.com.`) is stripped from both
/// sides first - see [`strip_trailing_dot`].
fn dns_in_subtree(name: &str, base: &DnsSubtree) -> bool {
    let name = strip_trailing_dot(name);
    match base {
        DnsSubtree::Any => true,
        DnsSubtree::Domain(domain) => domain_or_below(name, domain),
        DnsSubtree::Subdomains(suffix) => ends_with_ascii(name, suffix),
        DnsSubtree::Invalid => false,
    }
}

fn ends_with_ascii(name: &str, suffix: &str) -> bool {
    name.len() >= suffix.len()
        && name.as_bytes()[name.len() - suffix.len()..].eq_ignore_ascii_case(suffix.as_bytes())
}

fn domain_or_below(name: &str, domain: &str) -> bool {
    ends_with_ascii(name, domain)
        && (name.len() == domain.len() || name.as_bytes()[name.len() - domain.len() - 1] == b'.')
}

/// True if `host` (the domain part of a mailbox, or the host component of a
/// URI) falls within the host-form constraint `base` per RFC 5280 §4.2.1.10:
/// * base "example.com" matches exactly that host;
/// * base ".example.com" (leading dot) matches any host in the domain -
///   "a.example.com", "a.b.example.com" - but NOT "example.com" itself.
///
/// Unlike dNSName subtrees, a host-form constraint without a leading dot
/// names one host, not a domain. Case-insensitive (RFC 4343 §2). A single
/// trailing dot (the fully-qualified form) is stripped from both sides first
/// ([`strip_trailing_dot`]), so `a@victim.example.` cannot escape an
/// excluded `victim.example`.
fn host_in_subtree(host: &str, base: &HostSubtree) -> bool {
    let host = strip_trailing_dot(host);
    match base {
        HostSubtree::Exact(name) => host.eq_ignore_ascii_case(name),
        HostSubtree::Subdomains(suffix) => {
            host.len() > suffix.len() && ends_with_ascii(host, suffix)
        }
        HostSubtree::Invalid => false,
    }
}

/// True if the rfc822Name `mailbox` falls within the rfc822Name subtree
/// `base` per RFC 5280 §4.2.1.10. `base` is either a full mailbox
/// (`user@example.com`: exact match, the domain part compared
/// case-insensitively and the local part verbatim, as RFC 5321 §2.4 leaves
/// local-part case to the receiving host; a single trailing dot on either
/// domain is ignored) or a host / leading-dot domain
/// applied to the mailbox's domain part ([`host_in_subtree`]). A name
/// without an `@` has no domain part and matches no subtree.
fn email_in_subtree((local, domain): (&str, &str), base: &EmailSubtree) -> bool {
    match base {
        EmailSubtree::Mailbox {
            local: user,
            domain: host,
        } => local == user && strip_trailing_dot(domain).eq_ignore_ascii_case(host),
        EmailSubtree::Host(base) => host_in_subtree(domain, base),
    }
}

/// Whether `mailbox` falls within the `excluded` rfc822Name subtree `base`,
/// which excludes every mailbox if it cannot be read.
fn email_excluded_hit(mailbox: (&str, &str), base: &EmailSubtree) -> bool {
    matches!(base, EmailSubtree::Host(HostSubtree::Invalid)) || email_in_subtree(mailbox, base)
}

/// The host component of `uri` (`scheme://[userinfo@]host[:port]/...`), or
/// `None` when the URI has no authority (`mailto:`, `urn:`, ...), an empty
/// host, or an IP-literal host (`[::1]`, `10.0.0.1`). RFC 5280 §4.2.1.10:
/// "The constraint MUST be specified as a fully qualified domain name"; a
/// URI whose host is an IP address can therefore match no host-name subtree.
///
/// `backslash_ends_authority` picks how a `\` in the authority is read:
/// RFC 3986 does not allow it there (so a lenient parser keeps it in the
/// userinfo/host), while WHATWG URL parsing treats it as `/` for the special
/// schemes (`https://evil.example\@victim.example/` is a request to
/// `evil.example`). Name-constraint checks evaluate both readings
/// ([`uri_in_subtree`], [`uri_excluded_hit`]).
fn uri_host(uri: &str, backslash_ends_authority: bool) -> Option<&str> {
    let (scheme, rest) = uri.split_once(':')?;
    // RFC 3986 §3.1: scheme = ALPHA *( ALPHA / DIGIT / "+" / "-" / "." ).
    let mut scheme_bytes = scheme.bytes();
    if !scheme_bytes.next().is_some_and(|b| b.is_ascii_alphabetic())
        || !scheme_bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        return None;
    }
    let rest = rest.strip_prefix("//")?;
    let end = if backslash_ends_authority {
        rest.find(['/', '?', '#', '\\'])
    } else {
        rest.find(['/', '?', '#'])
    }
    .unwrap_or(rest.len());
    let authority = &rest[..end];
    let hostport = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    // `[...]` is an IP-literal (IPv6 or IPvFuture); a bare host never contains
    // ':' so the split is unambiguous for the reg-name case.
    if hostport.starts_with('[') {
        return None;
    }
    let host = hostport.split_once(':').map_or(hostport, |(h, _)| h);
    if host.is_empty() || looks_like_ip_literal(host) {
        return None;
    }
    Some(host)
}

type UriHosts<'a> = [Option<&'a str>; 2];

/// Whether `uri` has a host name that a URI subtree can be compared with, in
/// both readings of [`uri_host`]. RFC 5280 §4.2.1.10: under a URI constraint a
/// URI without an authority, or with an IP address in it, MUST be refused. A
/// host in another spelling (`victim%2eexample`) would escape an excluded
/// subtree just the same. A single label counts as a name, as in the trust
/// domains of SPIFFE.
fn uri_names_host(uri: &UriHosts<'_>) -> bool {
    uri.iter()
        .all(|reading| reading.is_some_and(|host| is_plain_host(strip_trailing_dot(host))))
}

/// True if the host component of `uri` falls within the URI subtree `base`
/// (a host or leading-dot domain, [`host_in_subtree`]). A URI with no host
/// name component ([`uri_host`]) matches no subtree. Used for `permitted`
/// subtrees, so it fails closed: when a `\` makes the host ambiguous, both
/// readings must fall within `base`.
fn uri_in_subtree(uri: &UriHosts<'_>, base: &HostSubtree) -> bool {
    uri.iter()
        .all(|reading| reading.is_some_and(|host| host_in_subtree(host, base)))
}

/// Whether `uri` falls within the `excluded` URI subtree `base`. Fails
/// closed: it is a hit when *either* reading of an ambiguous (`\`-bearing)
/// authority falls within `base` (see [`uri_host`]); without a backslash the
/// two readings coincide and this is [`uri_in_subtree`]. A `base` that cannot
/// be read excludes every URI.
fn uri_excluded_hit(uri: &UriHosts<'_>, base: &HostSubtree) -> bool {
    matches!(base, HostSubtree::Invalid)
        || uri.iter().flatten().any(|host| host_in_subtree(host, base))
}

/// A prepared attribute. An undefined comparison still requires equal OIDs.
struct Attribute<'a> {
    oid: Oid<'a>,
    /// The value as encoded, the whole element.
    der: &'a [u8],
    value: Option<NameValue<'a>>,
}

type Directory<'a> = Option<Vec<Vec<Attribute<'a>>>>;

/// Splits a DER `Name` TLV into its RDNs, each as the list of its
/// `AttributeTypeAndValue`s, or `None` if the bytes are not a well-formed
/// `SEQUENCE OF SET OF SEQUENCE { OID, ANY }`.
fn dn_rdns(name_der: &[u8]) -> Directory<'_> {
    let mut reader = straumr_crypto::der::Reader::new(name_der);
    let mut seq = reader.read_sequence().ok()?;
    reader.finish().ok()?;
    let mut out = Vec::new();
    while !seq.is_empty() {
        let mut set =
            straumr_crypto::der::Reader::new(seq.read_tlv(straumr_crypto::der::tag::SET).ok()?);
        let mut atvs = Vec::new();
        while !set.is_empty() {
            let mut atv = set.read_sequence().ok()?;
            let ty = atv.read_oid().ok()?;
            let der = atv.read_unknown().ok()?;
            atv.finish().ok()?;
            // Framed already, so what fails here is a tag number that no known type has.
            let value = straumr_crypto::der::Reader::new(der).read_any();
            let value = value.ok().and_then(|(t, v)| NameValue::decode(ty, t, v));
            atvs.push(Attribute {
                oid: ty,
                der,
                value: match value {
                    Some(NameValue::Text(s)) => normalize_dir_string(&s).map(NameValue::Text),
                    Some(bits @ NameValue::Bits(_)) => Some(bits),
                    None => None,
                },
            });
        }
        if atvs.is_empty() {
            return None;
        }
        out.push(atvs);
    }
    Some(out)
}

/// The same bytes for two DER `Name`s exactly if RFC 5280 §7.1 makes them one
/// name: the same RDNs in the same order, each with the same attributes in any
/// order, whatever string type, case and spacing their values are written in.
/// A value that cannot be compared stands for its own encoding alone, and so do
/// bytes that are no `Name`.
pub(super) fn name_key(name_der: &[u8]) -> Vec<u8> {
    use straumr_crypto::der::{encode_oid, encode_sequence, encode_string, encode_tlv, tag};
    let Some(rdns) = dn_rdns(name_der) else {
        return name_der.to_vec();
    };
    let mut key = Vec::with_capacity(name_der.len());
    for rdn in &rdns {
        let mut attributes: Vec<Vec<u8>> = rdn
            .iter()
            .map(|attribute| {
                let value = match &attribute.value {
                    Some(NameValue::Text(text)) => encode_string(tag::UTF8_STRING, text),
                    Some(NameValue::Bits(_)) | None => attribute.der.to_vec(),
                };
                encode_sequence(&[encode_oid(attribute.oid), value].concat())
            })
            .collect();
        attributes.sort_unstable();
        key.extend_from_slice(&encode_tlv(tag::SET, &attributes.concat()));
    }
    encode_sequence(&key)
}

/// The form in which two spellings of one value are the same string: RFC 5280
/// §7.1 with the string preparation of RFC 4518 §2 for caseIgnoreMatch, by the
/// Unicode version of the tables and not the 3.2 that the RFC was written for.
/// Characters that are not assigned, private, or stand for one that was lost
/// give `None`, since nobody can say what they equal.
fn normalize_dir_string(s: &str) -> Option<String> {
    use icu_normalizer::{ComposingNormalizerBorrowed, DecomposingNormalizerBorrowed};
    use icu_properties::{
        CodePointMapData, CodePointSetData,
        props::{DefaultIgnorableCodePoint, GeneralCategory as Category},
    };
    let category = CodePointMapData::<Category>::new();
    let ignorable = CodePointSetData::new::<DefaultIgnorableCodePoint>();

    let mut mapped = String::with_capacity(s.len());
    for c in s.chars() {
        match (category.get(c), c) {
            (Category::Unassigned | Category::PrivateUse, _) | (_, '\u{fffd}') => return None,
            // §2.2 makes a space of every separator, tabs and line ends
            // included, and drops the other control characters and what has
            // no glyph, and by name U+1806 and U+FFFC.
            (
                Category::SpaceSeparator | Category::LineSeparator | Category::ParagraphSeparator,
                _,
            )
            | (_, '\t'..='\r' | '\u{85}') => mapped.push(' '),
            (Category::Control | Category::Format, _) | (_, '\u{1806}' | '\u{fffc}') => {}
            // A filler takes the place of a Hangul letter and is not seen.
            // The RFC does not drop it, and nobody would see it left.
            (Category::OtherLetter, c) if ignorable.contains(c) => return None,
            (_, c) if ignorable.contains(c) => {}
            (_, c) => mapped.push(c),
        }
    }

    // Folding can undo a normalization and the other way around, so both are
    // done twice (Unicode §3.13, compatibility caseless match).
    let nfkc = ComposingNormalizerBorrowed::new_nfkc();
    let decomposed = DecomposingNormalizerBorrowed::new_nfd().normalize_iter(mapped.chars());
    let folded: String = nfkc.normalize_iter(fold_case(decomposed)).collect();
    let mut chars = nfkc.normalize_iter(fold_case(folded.chars())).peekable();

    let mut out = String::with_capacity(folded.len());
    let mut space = false;
    while let Some(c) = chars.next() {
        // For equality the common outer padding can be omitted and
        // each internal run represented by one separator (§2.6.1). A space
        // that carries a combining mark belongs to the text.
        let padding = c == ' '
            && !chars.peek().is_some_and(|&next| {
                matches!(
                    category.get(next),
                    Category::NonspacingMark | Category::SpacingMark | Category::EnclosingMark
                )
            });
        if padding {
            space = !out.is_empty();
        } else {
            if space {
                out.push(' ');
                space = false;
            }
            out.push(c);
        }
    }
    Some(out)
}

/// Full case folding, by the case mappings of the standard library: down, up
/// and down again takes every spelling to one form (`ẞ`, `ß` and `SS` to `ss`).
/// The dotless i has its capital in common with the other one and is still
/// another letter, which Unicode does not fold.
fn fold_case(chars: impl Iterator<Item = char>) -> impl Iterator<Item = char> {
    chars.flat_map(char::to_lowercase).flat_map(|c| {
        let kept = (c == '\u{131}').then_some(c);
        let folded = kept
            .is_none()
            .then(|| c.to_uppercase().flat_map(char::to_lowercase));
        kept.into_iter().chain(folded.into_iter().flatten())
    })
}

/// Upper bound on the attributes of one RDN that [`rdn_matches`] pairs up;
/// a larger RDN is treated as undecodable.
const MAX_RDN_ATTRS: usize = super::VERIFY_LIMITS.rdn_attributes;

/// Whether two RDNs (sets of `AttributeTypeAndValue`) match: same number of
/// attributes and a one-to-one pairing of matching attributes, irrespective
/// of order (an RDN is a SET).
///
/// A value that could not be prepared matches none, or with `fail_closed`
/// any of its attribute type. Equal values can be paired off first in any
/// order: whoever takes one of them takes nothing from the others. So there
/// is nothing to try out, which a CA could make expensive.
fn rdn_matches(name: &[Attribute<'_>], base: &[Attribute<'_>], fail_closed: bool) -> bool {
    fn count(attributes: &[&Attribute<'_>], oid: Oid<'_>, known: bool) -> usize {
        let of_type = attributes.iter().filter(|a| a.oid == oid);
        of_type.filter(|a| a.value.is_some() == known).count()
    }
    if name.len() != base.len() {
        return false;
    }
    // Multi-valued RDNs are rare and tiny.
    if name.len() > MAX_RDN_ATTRS {
        return fail_closed;
    }
    let mut bases: Vec<&Attribute<'_>> = base.iter().collect();
    let mut names: Vec<&Attribute<'_>> = Vec::new();
    for attribute in name {
        let equal = bases.iter().position(|b| {
            b.oid == attribute.oid && attribute.value.is_some() && b.value == attribute.value
        });
        match equal {
            Some(at) => {
                bases.swap_remove(at);
            }
            None => names.push(attribute),
        }
    }
    if !fail_closed {
        return names.is_empty();
    }
    // What is left differs in every known value, so each of those needs a
    // partner on the other side that is not known. With as many of the type on
    // both sides, enough for one side is enough for the other.
    names.iter().all(|a| {
        let (known, unknown) = (count(&names, a.oid, true), count(&names, a.oid, false));
        let partners = count(&bases, a.oid, false);
        known + unknown == count(&bases, a.oid, true) + partners && known <= partners
    })
}

/// True if the distinguished name `name` (a DER `Name` TLV) falls within
/// the directoryName subtree `base` (likewise): RFC 5280 §4.2.1.10 - the
/// subtree's RDN sequence is a prefix of the name's. RDNs are compared per
/// RFC 5280 §7.1 / RFC 4518: attribute types exactly, values
/// decoded from whichever string type carries them (PrintableString,
/// UTF8String, IA5String, TeletexString as Latin-1, BMPString,
/// UniversalString), case-folded and whitespace-normalized
/// ([`normalize_dir_string`]), so an encoding or case difference can no
/// longer slip a name past an `excluded` subtree. The bits of an
/// `x500UniqueIdentifier` are compared as they are. A different RDN order is
/// a non-match. An empty subtree is a prefix of every name.
///
/// `fail_closed` selects how bytes that cannot be decoded are treated:
/// `true` (excluded subtrees) counts them as a match and `false` (permitted
/// subtrees) as a non-match, so either way a name the validator cannot
/// read is refused rather than admitted.
fn in_directory(name: &Directory<'_>, base: &Directory<'_>, fail_closed: bool) -> bool {
    match (name, base) {
        (Some(n), Some(b)) => {
            b.len() <= n.len() && n.iter().zip(b).all(|(x, y)| rdn_matches(x, y, fail_closed))
        }
        _ => fail_closed,
    }
}

#[cfg(test)]
fn dn_in_subtree(name: &[u8], base: &[u8], fail_closed: bool) -> bool {
    in_directory(&dn_rdns(name), &dn_rdns(base), fail_closed)
}

/// A legacy CN that constraints must cover, never an authenticated identity.
pub(super) fn cn_is_plausible_dns_name(cn: &str) -> bool {
    crate::x509::cert::dns_san_name(cn.as_bytes()).is_ok()
}

#[cfg(test)]
mod tests;
