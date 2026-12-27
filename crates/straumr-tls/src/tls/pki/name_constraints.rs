//! RFC 5280 name constraint evaluation on the selected path.
use super::error::{CertificateReason, NameForm, PathLimit};
use crate::ident::{ReferenceName, is_plain_host, looks_like_ip_literal, strip_trailing_dot};
#[cfg(test)]
use crate::tls::Error;
use crate::x509::{DnsSubtree, EmailSubtree, HostSubtree, NameValue, cert::CertFields};
use alloc::{string::String, vec::Vec};
use straumr_crypto::der::Oid;

/// Charge all comparisons on this edge to the shared search budget.
pub(super) fn check_names(
    cert: &CertFields<'_>,
    in_scope: &[&crate::x509::NameConstraints],
    server_leaf: bool,
    work: &mut super::search::Work,
) -> Result<(), CertificateReason> {
    if in_scope.is_empty() {
        return Ok(());
    }
    let mut names = cert.san.count + 1;
    if cert.san.emails.is_empty() {
        names += cert.subject_emails.len();
    }
    for nc in in_scope {
        for set in [&nc.excluded, &nc.permitted] {
            let count = set.dns.len()
                + set.ip.len()
                + set.email.len()
                + set.uri.len()
                + set.directory.len();
            work.comparisons = work.comparisons.saturating_add(names.saturating_mul(count));
            if work.comparisons > work.limits.comparisons {
                return Err(CertificateReason::Limit(PathLimit::Comparisons));
            }
        }
    }
    enforce_constraints_on_cert(cert, in_scope, server_leaf)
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
    cert: &CertFields<'_>,
    active: &[&crate::x509::NameConstraints],
    is_leaf: bool,
) -> Result<(), CertificateReason> {
    let san = &cert.san;
    let has_san = san.count != 0;
    let ips = &san.ips;
    let uris = &san.uris;
    let forms = san.forms;

    // Conservatively constrain legacy CN assertions without authenticating them.
    let cn = cert
        .common_name
        .as_deref()
        .filter(|cn| is_leaf && !has_san && cn_is_plausible_dns_name(cn));
    let dns = san.dns.iter().copied().chain(cn);
    // RFC 5280 §4.2.1.10 falls back to all subject emailAddress attributes
    // only in the absence of an rfc822Name.
    let fallback = if san.emails.is_empty() {
        cert.subject_emails.as_slice()
    } else {
        &[]
    };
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
            (cert.subject != [0x30, 0])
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
    if is_leaf && !has_san && cn.is_none() {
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
    // `dns_name_matches`. Normalise the wildcard to the subtree it covers.
    //
    // The permitted-subtree direction below needs no such treatment: a
    // wildcard is permitted only when its literal suffix already sits inside
    // a permitted base, which is the conservative answer.
    let excluded_dns_hit = |name: &str, base: &DnsSubtree| {
        matches!(base, DnsSubtree::Invalid)
            || dns_in_subtree(name, base)
            || name.strip_prefix("*.").is_some_and(|apex| match base {
                DnsSubtree::Any | DnsSubtree::Invalid => true,
                DnsSubtree::Domain(domain) | DnsSubtree::Subdomains(domain) => {
                    domain_or_below(domain, strip_trailing_dot(apex))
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
        if (!nc.permitted.email.is_empty() || !nc.excluded.email.is_empty())
            && emails.clone().any(|e| {
                e.split_once('@').is_none_or(|(user, host)| {
                    user.is_empty()
                        || host.contains('@')
                        || !host.is_ascii()
                        || ReferenceName::parse(host).is_none()
                })
            })
        {
            return Err(CertificateReason::NameConstraint(NameForm::Email));
        }
        if (!nc.permitted.uri.is_empty() || !nc.excluded.uri.is_empty())
            && !uris.iter().all(|uri| uri_names_host(uri))
        {
            return Err(CertificateReason::NameConstraint(NameForm::Uri));
        }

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
            .clone()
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
                .clone()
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
fn email_in_subtree(mailbox: &str, base: &EmailSubtree) -> bool {
    let Some((local, domain)) = mailbox.rsplit_once('@') else {
        return false;
    };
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
fn email_excluded_hit(mailbox: &str, base: &EmailSubtree) -> bool {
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

/// Whether `uri` has a host name that a URI subtree can be compared with, in
/// both readings of [`uri_host`]. RFC 5280 §4.2.1.10: under a URI constraint a
/// URI without an authority, or with an IP address in it, MUST be refused. A
/// host in another spelling (`victim%2eexample`) would escape an excluded
/// subtree just the same. A single label counts as a name, as in the trust
/// domains of SPIFFE.
fn uri_names_host(uri: &str) -> bool {
    [true, false].into_iter().all(|backslash_ends_authority| {
        uri_host(uri, backslash_ends_authority)
            .is_some_and(|host| is_plain_host(strip_trailing_dot(host)))
    })
}

/// True if the host component of `uri` falls within the URI subtree `base`
/// (a host or leading-dot domain, [`host_in_subtree`]). A URI with no host
/// name component ([`uri_host`]) matches no subtree. Used for `permitted`
/// subtrees, so it fails closed: when a `\` makes the host ambiguous, both
/// readings must fall within `base`.
fn uri_in_subtree(uri: &str, base: &HostSubtree) -> bool {
    uri_host(uri, true).is_some_and(|host| host_in_subtree(host, base))
        && uri_host(uri, false).is_some_and(|host| host_in_subtree(host, base))
}

/// Whether `uri` falls within the `excluded` URI subtree `base`. Fails
/// closed: it is a hit when *either* reading of an ambiguous (`\`-bearing)
/// authority falls within `base` (see [`uri_host`]); without a backslash the
/// two readings coincide and this is [`uri_in_subtree`]. A `base` that cannot
/// be read excludes every URI.
fn uri_excluded_hit(uri: &str, base: &HostSubtree) -> bool {
    matches!(base, HostSubtree::Invalid)
        || uri_host(uri, true).is_some_and(|host| host_in_subtree(host, base))
        || uri_host(uri, false).is_some_and(|host| host_in_subtree(host, base))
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

/// Apply the SAN dNSName rules to the common name used for CN fallback.
pub(super) fn cn_is_plausible_dns_name(cn: &str) -> bool {
    crate::x509::cert::dns_san_name(cn.as_bytes()).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blank_cn_is_not_a_dns_name() {
        assert!(!cn_is_plausible_dns_name(" "));
        assert!(cn_is_plausible_dns_name("example.org"));
    }

    use crate::tls::pki::test_support::*;
    use crate::tls::pki::{
        CrlStore, RootCertStore,
        search::{ChainPurpose, CheckTime, Verifier},
        verify_hostname,
    };
    use crate::tls::pki::{identity::dns_name_matches, is_self_signed};
    use crate::tls::refusal::expect::*;
    use crate::x509::oid;
    use crate::x509::{Certificate, DistinguishedName, Time};
    /// An excluded dNSName subtree must not be escapable with a
    /// wildcard SAN. The classic delegation shape - `permitted = example.com`,
    /// `excluded = secure.example.com` - was defeated by a leaf carrying
    /// `SAN = *.example.com`: literal subtree comparison treats `*` as an
    /// ordinary label, so the exclusion never matched, yet `dns_name_matches`
    /// then happily authenticated `secure.example.com`.
    #[test]
    fn name_constraints_excluded_not_bypassed_by_wildcard_san() {
        use crate::x509::GeneralName;
        let nc = crate::x509::extension::name_constraints(
            &[GeneralName::Dns("example.com".into())],
            &[GeneralName::Dns("secure.example.com".into())],
        )
        .unwrap();
        let leaf_sans = [GeneralName::Dns("*.example.com".into())];
        let (root, int, leaf) = build_chain_with_nc(nc, "nc-leaf", &leaf_sans);

        // The wildcard really does cover the excluded host - that is the point.
        assert!(dns_name_matches("*.example.com", "secure.example.com"));

        let mut store = RootCertStore::new();
        store.add_der(root.to_der().to_vec()).unwrap();
        let now = Time::utc(2026, 1, 1, 0, 0, 0);
        assert_eq!(
            why(Verifier::new(
                &store,
                &CrlStore::new(),
                CheckTime::At(&now),
                &policy(),
                ChainPurpose::Server
            )
            .verify(&[leaf.to_der().to_vec(), int.to_der().to_vec()])),
            Fault::at(Reason::NameConstraint(NameForm::Dns), 0)
        );
    }

    /// The wildcard normalisation above must not over-reject: a wildcard SAN
    /// whose span does not reach the excluded subtree still verifies.
    #[test]
    fn name_constraints_wildcard_san_outside_excluded_subtree_accepted() {
        use crate::x509::GeneralName;
        let nc = crate::x509::extension::name_constraints(
            &[GeneralName::Dns("example.com".into())],
            &[GeneralName::Dns("secure.example.com".into())],
        )
        .unwrap();
        // "*.eu.example.com" spans only hosts under ".eu.example.com", which
        // does not contain "secure.example.com".
        let leaf_sans = [GeneralName::Dns("*.eu.example.com".into())];
        let (root, int, leaf) = build_chain_with_nc(nc, "nc-leaf", &leaf_sans);

        let mut store = RootCertStore::new();
        store.add_der(root.to_der().to_vec()).unwrap();
        let now = Time::utc(2026, 1, 1, 0, 0, 0);
        Verifier::new(
            &store,
            &CrlStore::new(),
            CheckTime::At(&now),
            &policy(),
            ChainPurpose::Server,
        )
        .verify(&[leaf.to_der().to_vec(), int.to_der().to_vec()])
        .unwrap();
    }

    /// The name-constraint side of the SAN-presence rule must track
    /// `verify_hostname`: an IP-only-SAN leaf has no dNSName for a dNSName
    /// constraint to govern, and its CN is inert (never consulted for
    /// hostname verification), so an excluded-only dNSName constraint cannot
    /// be violated by it.
    #[test]
    fn name_constraints_cn_ignored_when_ip_only_san_present() {
        use crate::x509::GeneralName;
        let nc = crate::x509::extension::name_constraints(
            &[],
            &[GeneralName::Dns(".bad.example".into())],
        )
        .unwrap();
        let leaf_sans = [GeneralName::Ip([10, 0, 0, 1].into())];
        let (root, int, leaf) = build_chain_with_nc(nc, "host.bad.example", &leaf_sans);

        let mut store = RootCertStore::new();
        store.add_der(root.to_der().to_vec()).unwrap();
        let now = Time::utc(2026, 1, 1, 0, 0, 0);
        Verifier::new(
            &store,
            &CrlStore::new(),
            CheckTime::At(&now),
            &policy(),
            ChainPurpose::Server,
        )
        .verify(&[leaf.to_der().to_vec(), int.to_der().to_vec()])
        .unwrap();
        // ...and the CN it carries authenticates nothing.
        assert!(verify_hostname(&leaf, "host.bad.example").is_err());
    }

    // ----------------------------------------------------------------------
    // Name-constraints unit tests (RFC 5280 §4.2.1.10 / §6.1.4).
    // ----------------------------------------------------------------------

    #[test]
    fn dns_in_subtree_label_alignment() {
        // base "example.com" matches exactly + any label-aligned subdomain.
        assert!(super::dns_in_subtree("example.com", &"example.com".into()));
        assert!(super::dns_in_subtree(
            "foo.example.com",
            &"example.com".into()
        ));
        assert!(super::dns_in_subtree(
            "a.b.example.com",
            &"example.com".into()
        ));
        // ...but NOT a name with the same suffix at a different label boundary.
        assert!(!super::dns_in_subtree(
            "notexample.com",
            &"example.com".into()
        ));
        // base ".example.com" matches strict subdomains only.
        assert!(super::dns_in_subtree(
            "foo.example.com",
            &".example.com".into()
        ));
        assert!(!super::dns_in_subtree(
            "example.com",
            &".example.com".into()
        ));
        // Case-insensitive.
        assert!(super::dns_in_subtree(
            "FOO.Example.Com",
            &"example.com".into()
        ));
        // A single trailing dot (the explicit-FQDN form) is normalized away on
        // both sides: it must not let a name escape a subtree.
        assert!(super::dns_in_subtree("example.com.", &"example.com".into()));
        assert!(super::dns_in_subtree(
            "foo.example.com.",
            &"example.com".into()
        ));
        assert!(super::dns_in_subtree("example.com", &"example.com.".into()));
        assert!(super::dns_in_subtree(
            "foo.example.com.",
            &".example.com".into()
        ));
        assert!(!super::dns_in_subtree(
            "notexample.com.",
            &"example.com".into()
        ));
        // RFC 5280 §4.2.1.10: an empty base is a left-extension of every DNS
        // name, so it matches everything (the CA/B "no DNS names" form).
        assert!(super::dns_in_subtree("anything.example", &"".into()));
        assert!(super::dns_in_subtree("example.com", &"".into()));
    }

    /// Regression: a SAN dNSName with a trailing dot used to slip past an
    /// `excluded` dNSName subtree while still authenticating the same host.
    #[test]
    fn trailing_dot_san_cannot_escape_excluded_subtree() {
        use crate::x509::GeneralName;
        let nc = crate::x509::extension::name_constraints(
            &[],
            &[GeneralName::Dns("secure.example.com".into())],
        )
        .unwrap();
        let leaf_sans = [GeneralName::Dns("secure.example.com.".into())];
        let (root, int, leaf) = build_chain_with_nc(nc, "nc-leaf", &leaf_sans);

        // The trailing-dot SAN still names the excluded host...
        assert_eq!(
            verify_hostname(&leaf, "secure.example.com."),
            Ok(()),
            "trailing-dot reference identifier matches the trailing-dot SAN"
        );
        assert_eq!(
            verify_hostname(&leaf, "secure.example.com"),
            Ok(()),
            "and the same host without the dot"
        );
        // ...so the chain must be rejected by the excluded subtree.
        let mut store = RootCertStore::new();
        store.add_der(root.to_der().to_vec()).unwrap();
        let now = Time::utc(2026, 1, 1, 0, 0, 0);
        assert_eq!(
            why(Verifier::new(
                &store,
                &CrlStore::new(),
                CheckTime::At(&now),
                &policy(),
                ChainPurpose::Server
            )
            .verify(&[leaf.to_der().to_vec(), int.to_der().to_vec()])
            .map(|_| ())),
            Fault::at(Reason::NameConstraint(NameForm::Dns), 0)
        );
    }

    /// An empty `excluded` dNSName constraint (CA/Browser Forum
    /// technically-constrained sub-CA, "this CA may not issue for any DNS
    /// name") parses and forbids every DNS name; an empty `permitted` one
    /// allows every DNS name.
    #[test]
    fn empty_dns_name_constraint_matches_all_names() {
        use crate::x509::GeneralName;
        let store_and_chain = |nc: crate::x509::Extension, sans: &[GeneralName]| {
            let (root, int, leaf) = build_chain_with_nc(nc, "nc-leaf", sans);
            let mut store = RootCertStore::new();
            store.add_der(root.to_der().to_vec()).unwrap();
            let now = Time::utc(2026, 1, 1, 0, 0, 0);
            Verifier::new(
                &store,
                &CrlStore::new(),
                CheckTime::At(&now),
                &policy(),
                ChainPurpose::Server,
            )
            .verify(&[leaf.to_der().to_vec(), int.to_der().to_vec()])
            .map(|_| ())
        };
        // Excluded "" → no DNS name may be issued.
        let excluded_all = crate::x509::extension::name_constraints(
            &[],
            &[GeneralName::Dns(alloc::string::String::new())],
        )
        .unwrap();
        assert_eq!(
            why(store_and_chain(
                excluded_all,
                &[GeneralName::Dns("host.example".into())]
            )),
            Fault::at(Reason::NameConstraint(NameForm::Dns), 0)
        );
        // Permitted "" → every DNS name is inside the subtree.
        let permitted_all = crate::x509::extension::name_constraints(
            &[GeneralName::Dns(alloc::string::String::new())],
            &[],
        )
        .unwrap();
        assert_eq!(
            store_and_chain(permitted_all, &[GeneralName::Dns("host.example".into())]),
            Ok(())
        );
    }

    #[test]
    fn ip_in_subtree_cidr() {
        // 10.0.0.0/8 matches 10.x.y.z, not 11.x.y.z.
        use crate::x509::IpSubtree;
        let network = IpSubtree::new([10, 0, 0, 9].into(), 8).unwrap();
        assert!(network.contains([10, 1, 2, 3].into()));
        assert!(network.contains([10, 0, 0, 0].into()));
        assert!(!network.contains([11, 0, 0, 1].into()));
        let all_v6 = IpSubtree::new([0; 16].into(), 0).unwrap();
        assert!(!all_v6.contains([10, 0, 0, 1].into()));
        assert!(all_v6.contains([255; 16].into()));
        let exact = IpSubtree::new([1; 16].into(), 128).unwrap();
        assert!(exact.contains([1; 16].into()));
        assert!(!exact.contains([0; 16].into()));
        assert!(IpSubtree::new([0; 4].into(), 33).is_err());
        assert!(IpSubtree::new([1; 16].into(), 129).is_err());

        // What is behind the prefix is kept, and is no matter. This one ends inside an octet.
        let base = core::net::IpAddr::from([192, 0, 2, 0b1010_0101]);
        let network = IpSubtree::new(base, 27).unwrap();
        assert_eq!((network.address(), network.prefix_len()), (base, 27));
        for (last, within) in [
            (0b1010_0000, true),
            (0b1011_0101, true),
            (0b1011_1111, true),
            (0b1000_0101, false),
            (0b1100_0000, false),
        ] {
            assert_eq!(network.contains([192, 0, 2, last].into()), within);
        }

        let v4 = core::net::Ipv4Addr::new(10, 0, 0, 1);
        let mapped = core::net::IpAddr::from(v4.to_ipv6_mapped());
        let network = IpSubtree::new(mapped, 128).unwrap();
        assert_eq!(network.address(), mapped);
        assert!(network.contains(mapped));
        assert!(!network.contains(v4.into()));
        assert!(!IpSubtree::new(v4.into(), 0).unwrap().contains(mapped));
    }

    /// Builds a 2-CA chain (root → intermediate → leaf) with the intermediate
    /// carrying the supplied `nameConstraints` extension. The leaf is a
    /// server cert with `Certificate::issue_with_extensions` so SANs are
    /// caller-controlled; `leaf_cn` is the leaf's subject commonName (the
    /// CN-fallback tests put constraint-relevant names there).
    fn build_chain_with_nc(
        nc_ext: crate::x509::Extension,
        leaf_cn: &str,
        leaf_sans: &[crate::x509::GeneralName],
    ) -> (Certificate, Certificate, Certificate) {
        use crate::x509::{
            CertSigner, DistinguishedName, Extension, GeneralName, KeyUsageBits,
            extension::{basic_constraints, extended_key_usage, key_usage, subject_alt_name},
        };
        use straumr_crypto::ec::{BoxedEcdsaPrivateKey, CurveId};

        let _ = GeneralName::Dns; // silence unused-import warning if no DNS SAN
        let mut rng = crate::test_util::drbg(b"nc-chain", b"n");
        let root_key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let int_key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let leaf_key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let root_signer = CertSigner::Ecdsa(&root_key);
        let int_signer = CertSigner::Ecdsa(&int_key);

        let root_name = DistinguishedName::common_name("nc-root");
        let int_name = DistinguishedName::common_name("nc-intermediate");
        let leaf_name = DistinguishedName::common_name(leaf_cn);

        let root_exts = [
            basic_constraints(true, None).unwrap(),
            key_usage(KeyUsageBits::KEY_CERT_SIGN | KeyUsageBits::CRL_SIGN).unwrap(),
        ];
        let root = Certificate::self_signed_with_extensions(
            &root_signer,
            &root_name,
            &validity(),
            1,
            &root_exts,
        )
        .unwrap();

        let int_exts: alloc::vec::Vec<Extension> = alloc::vec![
            basic_constraints(true, Some(0)).unwrap(),
            key_usage(KeyUsageBits::KEY_CERT_SIGN | KeyUsageBits::CRL_SIGN).unwrap(),
            nc_ext,
        ];
        let int_pub = straumr_crypto::keys::AnyPublicKey::Ecdsa(int_key.public_key());
        let int = Certificate::issue_with_extensions(
            &root_signer,
            &root_name,
            &int_name,
            &int_pub,
            &validity(),
            2,
            &int_exts,
        )
        .unwrap();

        // An EMPTY `leaf_sans` means "no subjectAltName extension at all", not
        // "a SAN extension holding nothing": the CN fallback (here and in
        // `verify_hostname`) keys off extension PRESENCE, so emitting an empty
        // SAN would silently turn the CN-fallback tests into no-name tests.
        let mut leaf_exts = alloc::vec![
            basic_constraints(false, None).unwrap(),
            key_usage(KeyUsageBits::DIGITAL_SIGNATURE).unwrap(),
            extended_key_usage(&[oid::ID_KP_SERVER_AUTH]).unwrap(),
        ];
        if !leaf_sans.is_empty() {
            let mut san = subject_alt_name(leaf_sans).unwrap();
            san.critical = leaf_name == DistinguishedName::new();
            leaf_exts.push(san);
        }
        let leaf_pub = straumr_crypto::keys::AnyPublicKey::Ecdsa(leaf_key.public_key());
        let leaf = Certificate::issue_with_extensions(
            &int_signer,
            &int_name,
            &leaf_name,
            &leaf_pub,
            &validity(),
            3,
            &leaf_exts,
        )
        .unwrap();
        (root, int, leaf)
    }

    #[test]
    fn name_constraints_permitted_dns_accepts_matching() {
        use crate::x509::GeneralName;
        let nc = crate::x509::extension::name_constraints(
            &[GeneralName::Dns(".good.example".into())],
            &[],
        )
        .unwrap();
        let leaf_sans = [GeneralName::Dns("host.good.example".into())];
        let (root, int, leaf) = build_chain_with_nc(nc, "nc-leaf", &leaf_sans);

        let mut store = RootCertStore::new();
        store.add_der(root.to_der().to_vec()).unwrap();
        let now = Time::utc(2026, 1, 1, 0, 0, 0);
        Verifier::new(
            &store,
            &CrlStore::new(),
            CheckTime::At(&now),
            &policy(),
            ChainPurpose::Server,
        )
        .verify(&[leaf.to_der().to_vec(), int.to_der().to_vec()])
        .unwrap();
    }

    #[test]
    fn name_constraints_permitted_dns_rejects_outside_subtree() {
        use crate::x509::GeneralName;
        let nc = crate::x509::extension::name_constraints(
            &[GeneralName::Dns(".good.example".into())],
            &[],
        )
        .unwrap();
        // Leaf claims a host outside the permitted subtree.
        let leaf_sans = [GeneralName::Dns("attacker.example".into())];
        let (root, int, leaf) = build_chain_with_nc(nc, "nc-leaf", &leaf_sans);

        let mut store = RootCertStore::new();
        store.add_der(root.to_der().to_vec()).unwrap();
        let now = Time::utc(2026, 1, 1, 0, 0, 0);
        assert_eq!(
            why(Verifier::new(
                &store,
                &CrlStore::new(),
                CheckTime::At(&now),
                &policy(),
                ChainPurpose::Server
            )
            .verify(&[leaf.to_der().to_vec(), int.to_der().to_vec()])),
            Fault::at(Reason::NameConstraint(NameForm::Dns), 0)
        );
    }

    #[test]
    fn name_constraints_excluded_dns_rejects_matching() {
        use crate::x509::GeneralName;
        let nc = crate::x509::extension::name_constraints(
            &[],
            &[GeneralName::Dns(".bad.example".into())],
        )
        .unwrap();
        let leaf_sans = [GeneralName::Dns("host.bad.example".into())];
        let (root, int, leaf) = build_chain_with_nc(nc, "nc-leaf", &leaf_sans);

        let mut store = RootCertStore::new();
        store.add_der(root.to_der().to_vec()).unwrap();
        let now = Time::utc(2026, 1, 1, 0, 0, 0);
        assert_eq!(
            why(Verifier::new(
                &store,
                &CrlStore::new(),
                CheckTime::At(&now),
                &policy(),
                ChainPurpose::Server
            )
            .verify(&[leaf.to_der().to_vec(), int.to_der().to_vec()])),
            Fault::at(Reason::NameConstraint(NameForm::Dns), 0)
        );
    }

    #[test]
    fn name_constraints_chain_rejects_san_less_leaf() {
        // CN-fallback under a permitted constraint: a leaf without SAN is
        // evaluated through its commonName ("nc-leaf"), which falls outside
        // the permitted subtree - the chain must be refused. (Before the CN
        // fallback existed, the same chain was refused by the blanket
        // SAN-less-under-permitted rule; either way it must not verify.)
        use crate::x509::GeneralName;
        let nc = crate::x509::extension::name_constraints(
            &[GeneralName::Dns(".good.example".into())],
            &[],
        )
        .unwrap();
        // No SAN on the leaf - only a CN.
        let leaf_sans: [GeneralName; 0] = [];
        let (root, int, leaf) = build_chain_with_nc(nc, "nc-leaf", &leaf_sans);

        let mut store = RootCertStore::new();
        store.add_der(root.to_der().to_vec()).unwrap();
        let now = Time::utc(2026, 1, 1, 0, 0, 0);
        assert_eq!(
            why(Verifier::new(
                &store,
                &CrlStore::new(),
                CheckTime::At(&now),
                &policy(),
                ChainPurpose::Server
            )
            .verify(&[leaf.to_der().to_vec(), int.to_der().to_vec()])),
            Fault::at(Reason::NameConstraint(NameForm::Dns), 0)
        );
    }

    #[test]
    fn name_constraints_excluded_cn_fallback_rejected() {
        // The CN-fallback bypass this closes: a CA constrained by ONLY
        // excluded subtrees issues a SAN-less leaf whose CN sits inside the
        // excluded subtree. With no dNSName SAN to iterate, the old code
        // accepted the chain, and `verify_hostname` would then match the
        // host against that very CN. The CN must be evaluated against the
        // excluded dNSName subtrees as if it were a dNSName.
        use crate::x509::GeneralName;
        let nc = crate::x509::extension::name_constraints(
            &[],
            &[GeneralName::Dns(".bad.example".into())],
        )
        .unwrap();
        let leaf_sans: [GeneralName; 0] = [];
        let (root, int, leaf) = build_chain_with_nc(nc, "host.bad.example", &leaf_sans);

        let mut store = RootCertStore::new();
        store.add_der(root.to_der().to_vec()).unwrap();
        let now = Time::utc(2026, 1, 1, 0, 0, 0);
        assert_eq!(
            why(Verifier::new(
                &store,
                &CrlStore::new(),
                CheckTime::At(&now),
                &policy(),
                ChainPurpose::Server
            )
            .verify(&[leaf.to_der().to_vec(), int.to_der().to_vec()])),
            Fault::at(Reason::NameConstraint(NameForm::Dns), 0)
        );
    }

    #[test]
    fn permitted_cn_does_not_authenticate_a_host() {
        // Passing path constraints does not authenticate a DNS name.
        use crate::x509::GeneralName;
        let nc = crate::x509::extension::name_constraints(
            &[GeneralName::Dns(".good.example".into())],
            &[],
        )
        .unwrap();
        let leaf_sans: [GeneralName; 0] = [];
        let (root, int, leaf) = build_chain_with_nc(nc, "host.good.example", &leaf_sans);
        assert!(verify_hostname(&leaf, "host.good.example").is_err());

        let mut store = RootCertStore::new();
        store.add_der(root.to_der().to_vec()).unwrap();
        let now = Time::utc(2026, 1, 1, 0, 0, 0);
        Verifier::new(
            &store,
            &CrlStore::new(),
            CheckTime::At(&now),
            &policy(),
            ChainPurpose::Server,
        )
        .verify(&[leaf.to_der().to_vec(), int.to_der().to_vec()])
        .unwrap();
    }

    #[test]
    fn name_constraints_cn_ignored_when_dns_san_present() {
        // Certs WITH dNSName SANs keep the current behavior: the CN is not
        // consulted (mirroring `verify_hostname`, which never falls back to
        // CN when a dNSName SAN exists). An excluded-subtree CN next to an
        // unconstrained SAN must not fail the chain.
        use crate::x509::GeneralName;
        let nc = crate::x509::extension::name_constraints(
            &[],
            &[GeneralName::Dns(".bad.example".into())],
        )
        .unwrap();
        let leaf_sans = [GeneralName::Dns("host.good.example".into())];
        let (root, int, leaf) = build_chain_with_nc(nc, "host.bad.example", &leaf_sans);

        let mut store = RootCertStore::new();
        store.add_der(root.to_der().to_vec()).unwrap();
        let now = Time::utc(2026, 1, 1, 0, 0, 0);
        Verifier::new(
            &store,
            &CrlStore::new(),
            CheckTime::At(&now),
            &policy(),
            ChainPurpose::Server,
        )
        .verify(&[leaf.to_der().to_vec(), int.to_der().to_vec()])
        .unwrap();
    }

    #[test]
    fn name_constraints_ip_shaped_cn_not_dns_evaluated() {
        // An IP-shaped CN is kept out of the dNSName evaluation (and is
        // inert for hostname verification: `verify_hostname` never consults
        // the CN for IP-literal hosts and `dns_name_matches` refuses
        // IP-shaped patterns). Under an excluded-only dNSName constraint the
        // SAN-less leaf therefore presents no evaluable name, which cannot
        // violate an exclusion - the chain verifies.
        use crate::x509::GeneralName;
        let nc = crate::x509::extension::name_constraints(
            &[],
            &[GeneralName::Dns(".bad.example".into())],
        )
        .unwrap();
        let leaf_sans: [GeneralName; 0] = [];
        let (root, int, leaf) = build_chain_with_nc(nc, "10.0.0.1", &leaf_sans);

        let mut store = RootCertStore::new();
        store.add_der(root.to_der().to_vec()).unwrap();
        let now = Time::utc(2026, 1, 1, 0, 0, 0);
        Verifier::new(
            &store,
            &CrlStore::new(),
            CheckTime::At(&now),
            &policy(),
            ChainPurpose::Server,
        )
        .verify(&[leaf.to_der().to_vec(), int.to_der().to_vec()])
        .unwrap();
    }

    #[test]
    fn name_constraints_critical_rfc822_subtree_is_evaluated() {
        // A critical nameConstraints carrying an rfc822Name subtree is
        // evaluated like any other form: a leaf with only a dNSName SAN
        // presents no rfc822Name-form name, so it is unrestricted and the
        // chain validates (it used to be refused as an unevaluable critical
        // extension); a leaf with an out-of-range rfc822Name is refused.
        use crate::x509::GeneralName;
        let nc = crate::x509::extension::name_constraints(
            &[GeneralName::Email("admin@example.com".into())],
            &[],
        )
        .unwrap();
        let leaf_sans = [GeneralName::Dns("leaf.example".into())];
        let (root, int, leaf) = build_chain_with_nc(nc.clone(), "nc-leaf", &leaf_sans);

        let mut store = RootCertStore::new();
        store.add_der(root.to_der().to_vec()).unwrap();
        let now = Time::utc(2026, 1, 1, 0, 0, 0);
        Verifier::new(
            &store,
            &CrlStore::new(),
            CheckTime::At(&now),
            &policy(),
            ChainPurpose::Server,
        )
        .verify(&[leaf.to_der().to_vec(), int.to_der().to_vec()])
        .unwrap();

        let leaf_sans = [
            GeneralName::Dns("leaf.example".into()),
            GeneralName::Email("other@example.com".into()),
        ];
        let (root, int, leaf) = build_chain_with_nc(nc, "nc-leaf", &leaf_sans);
        let mut store = RootCertStore::new();
        store.add_der(root.to_der().to_vec()).unwrap();
        assert_eq!(
            why(Verifier::new(
                &store,
                &CrlStore::new(),
                CheckTime::At(&now),
                &policy(),
                ChainPurpose::Server
            )
            .verify(&[leaf.to_der().to_vec(), int.to_der().to_vec()])),
            Fault::at(Reason::NameConstraint(NameForm::Email), 0)
        );
    }

    // ----------------------------------------------------------------------
    // RFC 5280 §6.1.4 propagation regression tests: a CA's nameConstraints
    // must apply to EVERY subordinate certificate (intermediates + leaf), not
    // only the end-entity leaf. The constraint is declared on the topmost
    // in-chain intermediate (`sub1`); anchor-resident constraints are covered
    // separately by the anchor_name_constraints_* tests below.
    // ----------------------------------------------------------------------

    /// Builds `root → sub1 → sub2 → leaf`. `sub1` (topmost in-chain
    /// intermediate) declares `nameConstraints` permitting only
    /// `.example.com`. `sub2_san` is sub-CA-2's dNSName SAN; `leaf_san` is the
    /// leaf's. The root is unconstrained. Returns `(root, sub1, sub2, leaf)`.
    #[allow(clippy::type_complexity)]
    fn build_propagation_chain(
        sub2_san: &str,
        leaf_san: &str,
    ) -> (Certificate, Certificate, Certificate, Certificate) {
        use crate::x509::{
            CertSigner, GeneralName, KeyUsageBits,
            extension::{
                basic_constraints, extended_key_usage, key_usage, name_constraints,
                subject_alt_name,
            },
        };
        use straumr_crypto::ec::{BoxedEcdsaPrivateKey, CurveId};

        let mut rng = crate::test_util::drbg(b"nc-propagate", b"n");
        let root_key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let sub1_key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let sub2_key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let leaf_key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let root_signer = CertSigner::Ecdsa(&root_key);
        let sub1_signer = CertSigner::Ecdsa(&sub1_key);
        let sub2_signer = CertSigner::Ecdsa(&sub2_key);

        let root_name = DistinguishedName::common_name("prop-root");
        let sub1_name = DistinguishedName::common_name("prop-sub1");
        let sub2_name = DistinguishedName::common_name("prop-sub2");
        let leaf_name = DistinguishedName::common_name("prop-leaf");

        // Unconstrained root: these tests exercise in-chain propagation, so
        // the constraint lives on `sub1` rather than on the anchor.
        let root = Certificate::self_signed_with_extensions(
            &root_signer,
            &root_name,
            &validity(),
            1,
            &[
                basic_constraints(true, None).unwrap(),
                key_usage(KeyUsageBits::KEY_CERT_SIGN | KeyUsageBits::CRL_SIGN).unwrap(),
            ],
        )
        .unwrap();

        // Topmost in-chain intermediate constrains the subtree below it to
        // `.example.com`. It declares no SAN of its own (the constraint it
        // declares governs its subordinates, not itself).
        let sub1_pub = straumr_crypto::keys::AnyPublicKey::Ecdsa(sub1_key.public_key());
        let sub1 = Certificate::issue_with_extensions(
            &root_signer,
            &root_name,
            &sub1_name,
            &sub1_pub,
            &validity(),
            2,
            &[
                basic_constraints(true, None).unwrap(),
                key_usage(KeyUsageBits::KEY_CERT_SIGN | KeyUsageBits::CRL_SIGN).unwrap(),
                name_constraints(&[GeneralName::Dns(".example.com".into())], &[]).unwrap(),
            ],
        )
        .unwrap();

        // Sub-CA-2: a subordinate CA governed by sub1's constraint. Its own
        // SAN is `sub2_san`.
        let sub2_pub = straumr_crypto::keys::AnyPublicKey::Ecdsa(sub2_key.public_key());
        let sub2 = Certificate::issue_with_extensions(
            &sub1_signer,
            &sub1_name,
            &sub2_name,
            &sub2_pub,
            &validity(),
            3,
            &[
                basic_constraints(true, None).unwrap(),
                key_usage(KeyUsageBits::KEY_CERT_SIGN | KeyUsageBits::CRL_SIGN).unwrap(),
                subject_alt_name(&[GeneralName::Dns(sub2_san.into())]).unwrap(),
            ],
        )
        .unwrap();

        // Leaf signed by sub2, with SAN `leaf_san`.
        let leaf_pub = straumr_crypto::keys::AnyPublicKey::Ecdsa(leaf_key.public_key());
        let leaf = Certificate::issue_with_extensions(
            &sub2_signer,
            &sub2_name,
            &leaf_name,
            &leaf_pub,
            &validity(),
            4,
            &[
                basic_constraints(false, None).unwrap(),
                key_usage(KeyUsageBits::DIGITAL_SIGNATURE).unwrap(),
                extended_key_usage(&[oid::ID_KP_SERVER_AUTH]).unwrap(),
                subject_alt_name(&[GeneralName::Dns(leaf_san.into())]).unwrap(),
            ],
        )
        .unwrap();
        (root, sub1, sub2, leaf)
    }

    /// Case a: a constraint-declaring intermediate (`sub1` permits
    /// `.example.com`) plus an out-of-constraint sub-CA (`sub2`'s own SAN is
    /// `evil.com`) plus an in-constraint leaf MUST be rejected - the sub-CA
    /// violates `sub1`'s constraint even though the leaf is in-scope. The old
    /// leaf-only check wrongly accepted this; it never looked at the
    /// intermediate's names.
    #[test]
    fn name_constraints_reject_out_of_scope_intermediate() {
        let (root, sub1, sub2, leaf) = build_propagation_chain("evil.com", "host.example.com");
        let mut store = RootCertStore::new();
        store.add_der(root.to_der().to_vec()).unwrap();
        let now = Time::utc(2026, 1, 1, 0, 0, 0);
        let chain = alloc::vec![
            leaf.to_der().to_vec(),
            sub2.to_der().to_vec(),
            sub1.to_der().to_vec(),
        ];
        assert_eq!(
            why(Verifier::new(
                &store,
                &CrlStore::new(),
                CheckTime::At(&now),
                &policy(),
                ChainPurpose::Server
            )
            .verify(&chain)),
            Fault::at(Reason::NameConstraint(NameForm::Dns), 1)
        );
    }

    /// Case b: a fully in-constraint chain (the sub-CA below the constraint
    /// and the leaf both within `.example.com`) still validates.
    #[test]
    fn name_constraints_accept_fully_in_scope_chain() {
        let (root, sub1, sub2, leaf) =
            build_propagation_chain("ca2.example.com", "host.example.com");
        let mut store = RootCertStore::new();
        store.add_der(root.to_der().to_vec()).unwrap();
        let now = Time::utc(2026, 1, 1, 0, 0, 0);
        let chain = alloc::vec![
            leaf.to_der().to_vec(),
            sub2.to_der().to_vec(),
            sub1.to_der().to_vec(),
        ];
        Verifier::new(
            &store,
            &CrlStore::new(),
            CheckTime::At(&now),
            &policy(),
            ChainPurpose::Server,
        )
        .verify(&chain)
        .unwrap();
    }

    /// Variant of (a): the sub-CA is in-scope but the LEAF is out-of-scope -
    /// still rejected (the leaf check was already correct, and propagation
    /// must not regress it).
    #[test]
    fn name_constraints_reject_out_of_scope_leaf_below_in_scope_intermediate() {
        let (root, sub1, sub2, leaf) = build_propagation_chain("ca2.example.com", "host.evil.com");
        let mut store = RootCertStore::new();
        store.add_der(root.to_der().to_vec()).unwrap();
        let now = Time::utc(2026, 1, 1, 0, 0, 0);
        let chain = alloc::vec![
            leaf.to_der().to_vec(),
            sub2.to_der().to_vec(),
            sub1.to_der().to_vec(),
        ];
        assert_eq!(
            why(Verifier::new(
                &store,
                &CrlStore::new(),
                CheckTime::At(&now),
                &policy(),
                ChainPurpose::Server
            )
            .verify(&chain)),
            Fault::at(Reason::NameConstraint(NameForm::Dns), 0)
        );
    }

    // ----------------------------------------------------------------------
    // Anchor-resident nameConstraints: a `nameConstraints` extension on the
    // trusted ROOT itself (retained by `RootCertStore::add_der`) must seed
    // the RFC 5280 §6.1.4 state and govern the whole validated path -
    // intermediates and leaf - exactly as an in-chain CA's constraints
    // would. Previously the store kept only the root's name + key and the
    // constraint was silently ignored.
    // ----------------------------------------------------------------------

    /// Builds `root → int → leaf` where the ROOT optionally carries
    /// `root_nc` as its `nameConstraints` extension. The intermediate's
    /// dNSName SAN is `int_san` and the leaf's is `leaf_san` (the anchor's
    /// constraints govern both).
    fn build_anchor_nc_chain(
        root_nc: Option<crate::x509::Extension>,
        int_san: &str,
        leaf_san: &str,
    ) -> (Certificate, Certificate, Certificate) {
        use crate::x509::{
            CertSigner, Extension, GeneralName, KeyUsageBits,
            extension::{basic_constraints, extended_key_usage, key_usage, subject_alt_name},
        };
        use straumr_crypto::ec::{BoxedEcdsaPrivateKey, CurveId};

        let mut rng = crate::test_util::drbg(b"anchor-nc", b"n");
        let root_key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let int_key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let leaf_key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let root_signer = CertSigner::Ecdsa(&root_key);
        let int_signer = CertSigner::Ecdsa(&int_key);

        let root_name = DistinguishedName::common_name("anchor-nc-root");
        let int_name = DistinguishedName::common_name("anchor-nc-int");
        let leaf_name = DistinguishedName::common_name("anchor-nc-leaf");

        let mut root_exts: alloc::vec::Vec<Extension> = alloc::vec![
            basic_constraints(true, None).unwrap(),
            key_usage(KeyUsageBits::KEY_CERT_SIGN | KeyUsageBits::CRL_SIGN).unwrap(),
        ];
        if let Some(nc) = root_nc {
            root_exts.push(nc);
        }
        let root = Certificate::self_signed_with_extensions(
            &root_signer,
            &root_name,
            &validity(),
            1,
            &root_exts,
        )
        .unwrap();

        let int_pub = straumr_crypto::keys::AnyPublicKey::Ecdsa(int_key.public_key());
        let int = Certificate::issue_with_extensions(
            &root_signer,
            &root_name,
            &int_name,
            &int_pub,
            &validity(),
            2,
            &[
                basic_constraints(true, Some(0)).unwrap(),
                key_usage(KeyUsageBits::KEY_CERT_SIGN | KeyUsageBits::CRL_SIGN).unwrap(),
                subject_alt_name(&[GeneralName::Dns(int_san.into())]).unwrap(),
            ],
        )
        .unwrap();

        let leaf_pub = straumr_crypto::keys::AnyPublicKey::Ecdsa(leaf_key.public_key());
        let leaf = Certificate::issue_with_extensions(
            &int_signer,
            &int_name,
            &leaf_name,
            &leaf_pub,
            &validity(),
            3,
            &[
                basic_constraints(false, None).unwrap(),
                key_usage(KeyUsageBits::DIGITAL_SIGNATURE).unwrap(),
                extended_key_usage(&[oid::ID_KP_SERVER_AUTH]).unwrap(),
                subject_alt_name(&[GeneralName::Dns(leaf_san.into())]).unwrap(),
            ],
        )
        .unwrap();
        (root, int, leaf)
    }

    /// Case a: a leaf inside the anchor's permitted subtree validates.
    #[test]
    fn anchor_name_constraints_permitted_accepts_in_subtree_leaf() {
        use crate::x509::GeneralName;
        let nc = crate::x509::extension::name_constraints(
            &[GeneralName::Dns(".good.example".into())],
            &[],
        )
        .unwrap();
        let (root, int, leaf) =
            build_anchor_nc_chain(Some(nc), "int.good.example", "host.good.example");
        let mut store = RootCertStore::new();
        store.add_der(root.to_der().to_vec()).unwrap();
        let now = Time::utc(2026, 1, 1, 0, 0, 0);
        Verifier::new(
            &store,
            &CrlStore::new(),
            CheckTime::At(&now),
            &policy(),
            ChainPurpose::Server,
        )
        .verify(&[leaf.to_der().to_vec(), int.to_der().to_vec()])
        .unwrap();
    }

    /// Case b: a leaf outside the anchor's permitted subtree is rejected -
    /// this is exactly the chain that wrongly validated when the store
    /// dropped the root's constraints.
    #[test]
    fn anchor_name_constraints_permitted_rejects_outside_leaf() {
        use crate::x509::GeneralName;
        let nc = crate::x509::extension::name_constraints(
            &[GeneralName::Dns(".good.example".into())],
            &[],
        )
        .unwrap();
        let (root, int, leaf) =
            build_anchor_nc_chain(Some(nc), "int.good.example", "host.evil.example");
        let mut store = RootCertStore::new();
        store.add_der(root.to_der().to_vec()).unwrap();
        let now = Time::utc(2026, 1, 1, 0, 0, 0);
        assert_eq!(
            why(Verifier::new(
                &store,
                &CrlStore::new(),
                CheckTime::At(&now),
                &policy(),
                ChainPurpose::Server
            )
            .verify(&[leaf.to_der().to_vec(), int.to_der().to_vec()])),
            Fault::at(Reason::NameConstraint(NameForm::Dns), 0)
        );
    }

    /// The anchor's constraints govern the INTERMEDIATE too, not only the
    /// leaf: an out-of-subtree intermediate below a constrained anchor is
    /// rejected even when the leaf is in-subtree.
    #[test]
    fn anchor_name_constraints_permitted_rejects_outside_intermediate() {
        use crate::x509::GeneralName;
        let nc = crate::x509::extension::name_constraints(
            &[GeneralName::Dns(".good.example".into())],
            &[],
        )
        .unwrap();
        let (root, int, leaf) =
            build_anchor_nc_chain(Some(nc), "int.evil.example", "host.good.example");
        let mut store = RootCertStore::new();
        store.add_der(root.to_der().to_vec()).unwrap();
        let now = Time::utc(2026, 1, 1, 0, 0, 0);
        assert_eq!(
            why(Verifier::new(
                &store,
                &CrlStore::new(),
                CheckTime::At(&now),
                &policy(),
                ChainPurpose::Server
            )
            .verify(&[leaf.to_der().to_vec(), int.to_der().to_vec()])),
            Fault::at(Reason::NameConstraint(NameForm::Dns), 1)
        );
    }

    /// Case c: a leaf inside the anchor's EXCLUDED subtree is rejected.
    #[test]
    fn anchor_name_constraints_excluded_rejects_matching_leaf() {
        use crate::x509::GeneralName;
        let nc = crate::x509::extension::name_constraints(
            &[],
            &[GeneralName::Dns(".bad.example".into())],
        )
        .unwrap();
        let (root, int, leaf) =
            build_anchor_nc_chain(Some(nc), "int.good.example", "host.bad.example");
        let mut store = RootCertStore::new();
        store.add_der(root.to_der().to_vec()).unwrap();
        let now = Time::utc(2026, 1, 1, 0, 0, 0);
        assert_eq!(
            why(Verifier::new(
                &store,
                &CrlStore::new(),
                CheckTime::At(&now),
                &policy(),
                ChainPurpose::Server
            )
            .verify(&[leaf.to_der().to_vec(), int.to_der().to_vec()])),
            Fault::at(Reason::NameConstraint(NameForm::Dns), 0)
        );
    }

    /// Case d: an unconstrained anchor is unaffected - the same chain shape
    /// with arbitrary SANs still validates.
    #[test]
    fn anchor_without_name_constraints_unaffected() {
        let (root, int, leaf) =
            build_anchor_nc_chain(None, "int.evil.example", "host.evil.example");
        let mut store = RootCertStore::new();
        store.add_der(root.to_der().to_vec()).unwrap();
        let now = Time::utc(2026, 1, 1, 0, 0, 0);
        Verifier::new(
            &store,
            &CrlStore::new(),
            CheckTime::At(&now),
            &policy(),
            ChainPurpose::Server,
        )
        .verify(&[leaf.to_der().to_vec(), int.to_der().to_vec()])
        .unwrap();
    }

    /// A root whose nameConstraints use a form other than dNSName /
    /// iPAddress (here rfc822Name) is installed by `add_der` - every form is
    /// evaluated - and the chain below it is unaffected when it presents no
    /// name of that form (see `anchor_name_constraints_cover_every_form`
    /// for the enforcement itself).
    #[test]
    fn add_der_accepts_anchor_with_rfc822_constraints() {
        use crate::x509::GeneralName;
        let nc = crate::x509::extension::name_constraints(
            &[GeneralName::Email("admin@example.com".into())],
            &[],
        )
        .unwrap();
        let (root, int, leaf) =
            build_anchor_nc_chain(Some(nc), "int.good.example", "host.good.example");
        let mut store = RootCertStore::new();
        store.add_der(root.to_der().to_vec()).unwrap();
        assert_eq!(store.len(), 1);
        let now = Time::utc(2026, 1, 1, 0, 0, 0);
        Verifier::new(
            &store,
            &CrlStore::new(),
            CheckTime::At(&now),
            &policy(),
            ChainPurpose::Server,
        )
        .verify(&[leaf.to_der().to_vec(), int.to_der().to_vec()])
        .unwrap();
    }

    /// Fail closed at add time: a root carrying a nameConstraints extension
    /// that does not parse is refused by `add_der`.
    #[test]
    fn add_der_rejects_anchor_with_malformed_constraints() {
        let garbage_nc = crate::x509::Extension {
            oid: oid::NAME_CONSTRAINTS.into(),
            critical: true,
            value: alloc::vec![0xff, 0x00],
        };
        let (root, _int, _leaf) =
            build_anchor_nc_chain(Some(garbage_nc), "int.good.example", "host.good.example");
        let mut store = RootCertStore::new();
        assert!(matches!(
            store.add_der(root.to_der().to_vec()),
            Err(crate::tls::StoreError::Certificate(_))
        ));
        assert!(store.is_empty());

        let unknown = crate::x509::Extension {
            oid: straumr_crypto::oid!(1, 2, 3, 4).into(),
            critical: true,
            value: alloc::vec![5, 0],
        };
        let (root, _, _) =
            build_anchor_nc_chain(Some(unknown), "int.good.example", "host.good.example");
        let err = store.add_der(root.to_der().to_vec()).unwrap_err();
        assert_eq!(
            alloc::format!("{err:?}"),
            "UnsupportedCritical(UnsupportedExtension)"
        );
        assert!(
            matches!(err, crate::tls::StoreError::UnsupportedCritical(oid) if oid.oid() == straumr_crypto::oid!(1,2,3,4))
        );
        assert!(store.is_empty());
    }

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
    /// express). Returns `(root, int, leaf)`.
    #[allow(clippy::too_many_arguments)]
    fn build_nc_chain(
        root_nc: Option<crate::x509::Extension>,
        int_nc: Option<crate::x509::Extension>,
        int_subject: &DistinguishedName,
        int_sans: &[crate::x509::GeneralName],
        leaf_subject: &DistinguishedName,
        leaf_sans: &[crate::x509::GeneralName],
        leaf_extra: &[crate::x509::Extension],
    ) -> (Certificate, Certificate, Certificate) {
        use crate::x509::{
            CertSigner, Extension, KeyUsageBits,
            extension::{basic_constraints, extended_key_usage, key_usage, subject_alt_name},
        };
        use straumr_crypto::ec::{BoxedEcdsaPrivateKey, CurveId};

        let mut rng = crate::test_util::drbg(b"nc-forms", b"n");
        let root_key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let int_key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let leaf_key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let root_signer = CertSigner::Ecdsa(&root_key);
        let int_signer = CertSigner::Ecdsa(&int_key);
        let root_name = DistinguishedName::common_name("nc-forms-root");

        let mut root_exts: alloc::vec::Vec<Extension> = alloc::vec![
            basic_constraints(true, None).unwrap(),
            key_usage(KeyUsageBits::KEY_CERT_SIGN | KeyUsageBits::CRL_SIGN).unwrap(),
        ];
        root_exts.extend(root_nc);
        let root = Certificate::self_signed_with_extensions(
            &root_signer,
            &root_name,
            &validity(),
            1,
            &root_exts,
        )
        .unwrap();

        let mut int_exts: alloc::vec::Vec<Extension> = alloc::vec![
            basic_constraints(true, Some(0)).unwrap(),
            key_usage(KeyUsageBits::KEY_CERT_SIGN | KeyUsageBits::CRL_SIGN).unwrap(),
        ];
        int_exts.extend(int_nc);
        if !int_sans.is_empty() {
            int_exts.push(subject_alt_name(int_sans).unwrap());
        }
        let int_pub = straumr_crypto::keys::AnyPublicKey::Ecdsa(int_key.public_key());
        let int = Certificate::issue_with_extensions(
            &root_signer,
            &root_name,
            int_subject,
            &int_pub,
            &validity(),
            2,
            &int_exts,
        )
        .unwrap();

        let mut leaf_exts = alloc::vec![
            basic_constraints(false, None).unwrap(),
            key_usage(KeyUsageBits::DIGITAL_SIGNATURE).unwrap(),
            extended_key_usage(&[oid::ID_KP_SERVER_AUTH]).unwrap(),
        ];
        if !leaf_sans.is_empty() {
            let mut san = subject_alt_name(leaf_sans).unwrap();
            san.critical = leaf_subject == &DistinguishedName::new();
            leaf_exts.push(san);
        }
        leaf_exts.extend_from_slice(leaf_extra);
        let leaf_pub = straumr_crypto::keys::AnyPublicKey::Ecdsa(leaf_key.public_key());
        let leaf = Certificate::issue_with_extensions(
            &int_signer,
            int_subject,
            leaf_subject,
            &leaf_pub,
            &validity(),
            3,
            &leaf_exts,
        )
        .unwrap();
        (root, int, leaf)
    }

    /// Verifies `[leaf, int]` anchored at `root` under the modern policy.
    fn verify_nc_chain(
        root: &Certificate,
        int: &Certificate,
        leaf: &Certificate,
    ) -> Result<(), Error> {
        let mut store = RootCertStore::new();
        store
            .add_der(root.to_der().to_vec())
            .map_err(|_| Error::from(Fault::from(Reason::Malformed(None))))?;
        let now = Time::utc(2026, 1, 1, 0, 0, 0);
        Verifier::new(
            &store,
            &CrlStore::new(),
            CheckTime::At(&now),
            &policy(),
            ChainPurpose::Server,
        )
        .verify(&[leaf.to_der().to_vec(), int.to_der().to_vec()])
        .map(|_| ())
    }

    /// `name_constraints(permitted, excluded)` with the criticality flag set
    /// to `critical` (the builder always emits it critical).
    fn nc_ext(
        permitted: &[crate::x509::GeneralName],
        excluded: &[crate::x509::GeneralName],
        critical: bool,
    ) -> crate::x509::Extension {
        let mut ext = crate::x509::extension::name_constraints(permitted, excluded).unwrap();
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
        let subtrees = |bases: &[Vec<u8>]| -> Vec<u8> {
            bases.iter().flat_map(|b| encode_sequence(b)).collect()
        };
        let mut body = Vec::new();
        if !permitted.is_empty() {
            body.extend_from_slice(&encode_context(0, &subtrees(permitted)));
        }
        if !excluded.is_empty() {
            body.extend_from_slice(&encode_context(1, &subtrees(excluded)));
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
                let atv = encode_sequence(&[encode_oid(o), encode_string(t, v)].concat());
                encode_tlv(tag::SET, &atv)
            })
            .collect();
        encode_sequence(&body)
    }

    /// Verifies a leaf with subject `leaf_subject` and SAN `leaf_sans` under
    /// an intermediate carrying `nc`.
    fn leaf_under(
        nc: crate::x509::Extension,
        leaf_subject: &DistinguishedName,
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

    // ---- rfc822Name ------------------------------------------------------

    #[test]
    fn nc_rfc822_host_form_matches_exact_host_only() {
        use crate::x509::GeneralName::{Dns, Email};
        let nc = || nc_ext(&[Email("example.com".into())], &[], true);
        let cn = DistinguishedName::common_name("mail");
        leaf_under(nc(), &cn, &[Email("alice@example.com".into())]).unwrap();
        // Domain part is case-insensitive.
        leaf_under(nc(), &cn, &[Email("alice@EXAMPLE.COM".into())]).unwrap();
        // A host-form constraint names one host: no subdomains.
        assert_eq!(
            why(leaf_under(
                nc(),
                &cn,
                &[Email("alice@sub.example.com".into())]
            )),
            Fault::at(Reason::NameConstraint(NameForm::Email), 0)
        );
        assert_eq!(
            why(leaf_under(nc(), &cn, &[Email("alice@example.org".into())])),
            Fault::at(Reason::NameConstraint(NameForm::Email), 0)
        );
        // One mailbox out of range poisons the certificate.
        assert_eq!(
            why(leaf_under(
                nc(),
                &cn,
                &[
                    Email("alice@example.com".into()),
                    Email("alice@example.org".into())
                ]
            )),
            Fault::at(Reason::NameConstraint(NameForm::Email), 0)
        );
        // A name without a domain part matches no subtree.
        assert_eq!(
            why(leaf_under(nc(), &cn, &[Email("alice".into())])),
            Fault::at(Reason::NameConstraint(NameForm::Email), 0)
        );
        // Other name forms in the same SAN are unaffected by an rfc822Name
        // permitted subtree.
        leaf_under(
            nc(),
            &cn,
            &[
                Email("alice@example.com".into()),
                Dns("anything.example.org".into()),
            ],
        )
        .unwrap();
    }

    #[test]
    fn nc_rfc822_leading_dot_form_matches_subdomains_not_apex() {
        use crate::x509::GeneralName::Email;
        let nc = || nc_ext(&[Email(".example.com".into())], &[], true);
        let cn = DistinguishedName::common_name("mail");
        leaf_under(nc(), &cn, &[Email("alice@sub.example.com".into())]).unwrap();
        leaf_under(nc(), &cn, &[Email("alice@a.b.example.com".into())]).unwrap();
        assert_eq!(
            why(leaf_under(nc(), &cn, &[Email("alice@example.com".into())])),
            Fault::at(Reason::NameConstraint(NameForm::Email), 0)
        );
        // Label boundary: "notexample.com" is not in ".example.com".
        assert_eq!(
            why(leaf_under(
                nc(),
                &cn,
                &[Email("alice@notexample.com".into())]
            )),
            Fault::at(Reason::NameConstraint(NameForm::Email), 0)
        );
    }

    #[test]
    fn nc_rfc822_mailbox_form_is_exact() {
        use crate::x509::GeneralName::Email;
        let nc = || nc_ext(&[Email("alice@example.com".into())], &[], true);
        let cn = DistinguishedName::common_name("mail");
        leaf_under(nc(), &cn, &[Email("alice@example.com".into())]).unwrap();
        leaf_under(nc(), &cn, &[Email("alice@Example.COM".into())]).unwrap();
        assert_eq!(
            why(leaf_under(nc(), &cn, &[Email("bob@example.com".into())])),
            Fault::at(Reason::NameConstraint(NameForm::Email), 0)
        );
        // The local part is compared verbatim (RFC 5321 §2.4).
        assert_eq!(
            why(leaf_under(nc(), &cn, &[Email("Alice@example.com".into())])),
            Fault::at(Reason::NameConstraint(NameForm::Email), 0)
        );
    }

    #[test]
    fn nc_rfc822_excluded_subtree() {
        use crate::x509::GeneralName::Email;
        let nc = || nc_ext(&[], &[Email(".blocked.example".into())], true);
        let cn = DistinguishedName::common_name("mail");
        assert_eq!(
            why(leaf_under(
                nc(),
                &cn,
                &[Email("x@mail.blocked.example".into())]
            )),
            Fault::at(Reason::NameConstraint(NameForm::Email), 0)
        );
        // The apex is outside a leading-dot exclusion...
        leaf_under(nc(), &cn, &[Email("x@blocked.example".into())]).unwrap();
        // ...and so is any other domain.
        leaf_under(nc(), &cn, &[Email("x@ok.example".into())]).unwrap();
        // Excluded wins over permitted.
        let both = nc_ext(
            &[Email(".example".into())],
            &[Email(".blocked.example".into())],
            true,
        );
        assert_eq!(
            why(leaf_under(
                both,
                &cn,
                &[Email("x@mail.blocked.example".into())]
            )),
            Fault::at(Reason::NameConstraint(NameForm::Email), 0)
        );
    }

    /// RFC 5280 §4.2.1.10: with no rfc822Name SAN, the constraint applies to
    /// the subject's `emailAddress` attribute(s); with one, the subject
    /// attribute is not consulted.
    #[test]
    fn nc_rfc822_falls_back_to_subject_email_address() {
        use crate::x509::GeneralName::{Dns, Email};
        let nc = || nc_ext(&[Email("example.com".into())], &[], true);
        let mut inside = DistinguishedName::common_name("host.example.org");
        inside.email_address = Some("alice@example.com".into());
        let mut outside = DistinguishedName::common_name("host.example.org");
        outside.email_address = Some("alice@example.org".into());
        let dns_only = [Dns("host.example.org".into())];
        leaf_under(nc(), &inside, &dns_only).unwrap();
        assert_eq!(
            why(leaf_under(nc(), &outside, &dns_only)),
            Fault::at(Reason::NameConstraint(NameForm::Email), 0)
        );
        // An rfc822Name SAN takes over: the out-of-range subject attribute
        // is then ignored...
        leaf_under(nc(), &outside, &[Email("bob@example.com".into())]).unwrap();
        // ...and an in-range subject attribute does not rescue an
        // out-of-range SAN.
        assert_eq!(
            why(leaf_under(
                nc(),
                &inside,
                &[Email("bob@example.org".into())]
            )),
            Fault::at(Reason::NameConstraint(NameForm::Email), 0)
        );
        // A subject without emailAddress presents no rfc822Name-form name:
        // unconstrained.
        leaf_under(
            nc(),
            &DistinguishedName::common_name("host.example.org"),
            &dns_only,
        )
        .unwrap();
        // Excluded direction, via the subject attribute.
        let ex = nc_ext(&[], &[Email("example.org".into())], true);
        assert_eq!(
            why(leaf_under(ex, &outside, &dns_only)),
            Fault::at(Reason::NameConstraint(NameForm::Email), 0)
        );
    }

    // ---- uniformResourceIdentifier ----------------------------------------

    #[test]
    fn nc_uri_host_form_matches_host_component() {
        use crate::x509::GeneralName::Uri;
        let nc = || nc_ext(&[Uri("example.com".into())], &[], true);
        let cn = DistinguishedName::common_name("svc");
        leaf_under(nc(), &cn, &[Uri("https://example.com/path?q=1#f".into())]).unwrap();
        leaf_under(
            nc(),
            &cn,
            &[Uri("https://user:pw@example.com:8443/x".into())],
        )
        .unwrap();
        leaf_under(nc(), &cn, &[Uri("HTTPS://EXAMPLE.COM".into())]).unwrap();
        leaf_under(nc(), &cn, &[Uri("ldap://example.com".into())]).unwrap();
        assert_eq!(
            why(leaf_under(
                nc(),
                &cn,
                &[Uri("https://sub.example.com/".into())]
            )),
            Fault::at(Reason::NameConstraint(NameForm::Uri), 0)
        );
        assert_eq!(
            why(leaf_under(nc(), &cn, &[Uri("https://example.org/".into())])),
            Fault::at(Reason::NameConstraint(NameForm::Uri), 0)
        );
        // Userinfo cannot smuggle the host: the host here is example.org.
        assert_eq!(
            why(leaf_under(
                nc(),
                &cn,
                &[Uri("https://example.com@example.org/".into())]
            )),
            Fault::at(Reason::NameConstraint(NameForm::Uri), 0)
        );
    }

    #[test]
    fn nc_uri_leading_dot_form_matches_subdomains_not_apex() {
        use crate::x509::GeneralName::Uri;
        let nc = || nc_ext(&[Uri(".example.com".into())], &[], true);
        let cn = DistinguishedName::common_name("svc");
        leaf_under(nc(), &cn, &[Uri("https://a.example.com/".into())]).unwrap();
        leaf_under(nc(), &cn, &[Uri("https://a.b.example.com/".into())]).unwrap();
        assert_eq!(
            why(leaf_under(nc(), &cn, &[Uri("https://example.com/".into())])),
            Fault::at(Reason::NameConstraint(NameForm::Uri), 0)
        );
        assert_eq!(
            why(leaf_under(
                nc(),
                &cn,
                &[Uri("https://notexample.com/".into())]
            )),
            Fault::at(Reason::NameConstraint(NameForm::Uri), 0)
        );
    }

    /// RFC 5280 §4.2.1.10: under a URI constraint, permitted or excluded, a URI
    /// whose host is an IP address, or which has no host at all, MUST be
    /// refused. So is one whose host is spelled in a way that the comparison
    /// cannot see through. Without a URI constraint nothing is asked of it.
    #[test]
    fn nc_uri_without_host_name_is_refused_under_any_uri_constraint() {
        use crate::x509::GeneralName::{Dns, Uri};
        let cn = DistinguishedName::common_name("svc");
        for uri in [
            "https://10.0.0.1/",
            "https://[2001:db8::1]:443/",
            "mailto:alice@example.com",
            "urn:example:foo",
            "https:///nohost",
            "//example.com/no-scheme",
            "https:example.com/",
            "https:/example.com/",
            "https:\\\\example.com/",
            "https://example%2ecom/",
            "https://example.com../",
            "https://other.example\\x/",
        ] {
            let pm = nc_ext(&[Uri("example.com".into())], &[], true);
            assert_eq!(
                why(leaf_under(pm, &cn, &[Uri(uri.into())])),
                Fault::at(Reason::NameConstraint(NameForm::Uri), 0),
                "permitted: {uri}"
            );
            let ex = nc_ext(&[], &[Uri("example.com".into())], true);
            assert_eq!(
                why(leaf_under(ex, &cn, &[Uri(uri.into())])),
                Fault::at(Reason::NameConstraint(NameForm::Uri), 0),
                "excluded: {uri}"
            );
            let other = nc_ext(&[], &[Dns("example.com".into())], true);
            leaf_under(other, &cn, &[Uri(uri.into())])
                .unwrap_or_else(|e| panic!("unconstrained: {uri}: {e:?}"));
        }
        // A single label, and one that no host on the Internet has.
        for uri in ["spiffe://prod/ns/a", "spiffe://trust_domain.example/a"] {
            let ex = nc_ext(&[], &[Uri("example.com".into())], true);
            leaf_under(ex, &cn, &[Uri(uri.into())]).unwrap();
        }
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
            (Email(String::new()), &email, &dns, NameForm::Email),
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
            (Uri(String::new()), &uri, &dns, NameForm::Uri),
            (
                Uri("https://victim.example".into()),
                &uri,
                &dns,
                NameForm::Uri,
            ),
            (Uri("*.victim.example".into()), &uri, &dns, NameForm::Uri),
        ];
        let none: &[crate::x509::GeneralName] = &[];
        for (base, name, other, form) in cases {
            let one = core::slice::from_ref(&base);
            for (permitted, excluded) in [(none, one), (one, none)] {
                assert_eq!(
                    why(leaf_under(
                        nc_ext(permitted, excluded, true),
                        &cn,
                        core::slice::from_ref(name)
                    )),
                    Fault::at(Reason::NameConstraint(form), 0),
                    "{base:?}"
                );
                // Names of another form are none of its business.
                leaf_under(
                    nc_ext(permitted, excluded, true),
                    &cn,
                    core::slice::from_ref(other),
                )
                .unwrap_or_else(|e| panic!("{base:?}: {e:?}"));
            }
        }
    }

    /// Regression: the host of an `emailAddress` in the subject was checked in
    /// its ASCII form and compared as it was, so other characters for the same
    /// host escaped an excluded subtree.
    #[test]
    fn nc_non_ascii_mail_host_cannot_escape_excluded_subtree() {
        use crate::x509::GeneralName::{Dns, Email};
        use crate::x509::{CertSigner, cert::build_tbs_raw};
        use straumr_crypto::der::{encode_bit_string, encode_sequence, tag::UTF8_STRING};
        use straumr_crypto::ec::{BoxedEcdsaPrivateKey, CurveId};
        // The key of the intermediate, the second that `build_nc_chain` draws.
        let mut rng = crate::test_util::drbg(b"nc-forms", b"n");
        let mut draw = || BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let (_, int_key) = (draw(), draw());
        let signer = CertSigner::Ecdsa(&int_key);
        let int_name = DistinguishedName::common_name("nc-forms-int");
        // The attribute is an IA5String, and in one of those such a host is
        // malformed. In a string that has the characters it can be read.
        let under = |nc, email: &str| {
            let (root, int, leaf) = build_nc_chain(
                None,
                Some(nc),
                &int_name,
                &[],
                &DistinguishedName::common_name("leaf"),
                &[Dns("host.example".into())],
                &[],
            );
            let subject = raw_name(&[
                (oid::COMMON_NAME, UTF8_STRING, "leaf"),
                (oid::EMAIL_ADDRESS, UTF8_STRING, email),
            ]);
            let algorithm = signer.algorithm_identifier();
            let tbs = build_tbs_raw(
                3,
                &int_name.to_der(),
                &subject,
                &validity(),
                leaf.spki_der().unwrap(),
                &algorithm,
                &leaf.extensions().unwrap(),
            )
            .unwrap();
            let signature = encode_bit_string(&signer.sign(&tbs).unwrap());
            let leaf = encode_sequence(&[tbs, algorithm, signature].concat());
            verify_nc_chain(&root, &int, &Certificate::from_der(leaf).unwrap())
        };
        let nc = |excluded: &str| nc_ext(&[], &[Email(excluded.into())], true);
        under(nc("victim.example"), "a@other.example").unwrap();
        for (excluded, host) in [
            ("victim.example", "\u{ff56}ictim.example"),
            ("xn--bcher-kva.example", "b\u{fc}cher.example"),
            ("a_b.example", "a\u{ff3f}b.example"),
        ] {
            assert_eq!(
                ReferenceName::parse(host),
                ReferenceName::parse(excluded),
                "{host}"
            );
            assert_eq!(
                why(under(nc(excluded), &alloc::format!("a@{host}"))),
                Fault::at(Reason::NameConstraint(NameForm::Email), 0),
                "{host}"
            );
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
            let refused = Fault::at(Reason::NameConstraint(form), 0);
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
            Fault::at(Reason::NameConstraint(NameForm::Dns), 0)
        );
    }

    /// The bits of a unique identifier are equal or not. Nothing about them is in
    /// doubt, and they are not the text of the same bytes.
    #[test]
    fn unique_identifiers_are_compared_by_their_bits() {
        use straumr_crypto::der::{encode_oid, encode_sequence, encode_tlv, tag};
        let name = |tag_byte, value: &[u8]| {
            let atv = [
                encode_oid(oid::X500_UNIQUE_IDENTIFIER),
                encode_tlv(tag_byte, value),
            ];
            encode_sequence(&encode_tlv(tag::SET, &encode_sequence(&atv.concat())))
        };
        let names = [
            name(tag::BIT_STRING, &[0, 0x80]),
            name(tag::BIT_STRING, &[7, 0x80]),
            name(tag::BIT_STRING, b"\0AB"),
            name(tag::UTF8_STRING, b"AB"),
        ];
        for (i, a) in names.iter().enumerate() {
            for (j, b) in names.iter().enumerate() {
                for fail_closed in [true, false] {
                    assert_eq!(dn_in_subtree(a, b, fail_closed), i == j, "{i} {j}");
                }
                assert_eq!(name_key(a) == name_key(b), i == j, "{i} {j}");
            }
        }
        // Text that cannot be compared could be meant for anything, bits too.
        let lost = name(tag::UTF8_STRING, "\u{e000}".as_bytes());
        assert!(dn_in_subtree(&lost, &names[0], true));
        assert!(!dn_in_subtree(&lost, &names[0], false));
        // As text the case does not count.
        let lower = name(tag::PRINTABLE_STRING, b"ab");
        assert!(dn_in_subtree(&lower, &names[3], false));
        assert_eq!(name_key(&lower), name_key(&names[3]));
    }

    #[test]
    fn nc_uri_excluded_subtree() {
        use crate::x509::GeneralName::Uri;
        let nc = || nc_ext(&[], &[Uri(".blocked.example".into())], true);
        let cn = DistinguishedName::common_name("svc");
        assert_eq!(
            why(leaf_under(
                nc(),
                &cn,
                &[Uri("https://x.blocked.example/".into())]
            )),
            Fault::at(Reason::NameConstraint(NameForm::Uri), 0)
        );
        leaf_under(nc(), &cn, &[Uri("https://blocked.example/".into())]).unwrap();
        leaf_under(nc(), &cn, &[Uri("https://ok.example/".into())]).unwrap();
    }

    // ---- directoryName ----------------------------------------------------

    #[test]
    fn nc_directory_name_permitted_prefix_match() {
        use crate::x509::GeneralName::Dns;
        let nc = || nc_ext(&[corp_base()], &[], true);
        let san = [Dns("host.example".into())];
        // Longer subject with the constraint as RDN prefix: inside.
        let mut deep = corp_dn("host.example");
        deep.organizational_unit = Some("Eng".into());
        leaf_under(nc(), &deep, &san).unwrap();
        leaf_under(nc(), &corp_dn("host.example"), &san).unwrap();
        // The bare prefix itself is inside too.
        leaf_under(
            nc(),
            &DistinguishedName::new()
                .with_country("US")
                .with_organization("Corp"),
            &san,
        )
        .unwrap();
        // A differing RDN: outside.
        assert_eq!(
            why(leaf_under(
                nc(),
                &DistinguishedName::common_name("host.example")
                    .with_country("US")
                    .with_organization("Other"),
                &san
            )),
            Fault::at(Reason::NameConstraint(NameForm::Directory), 0)
        );
        // A subject shorter than the constraint cannot have it as prefix.
        assert_eq!(
            why(leaf_under(
                nc(),
                &DistinguishedName::new().with_country("US"),
                &san
            )),
            Fault::at(Reason::NameConstraint(NameForm::Directory), 0)
        );
        // A subject with only a CN - the shape every other test uses -
        // is outside as well.
        assert_eq!(
            why(leaf_under(
                nc(),
                &DistinguishedName::common_name("host.example"),
                &san
            )),
            Fault::at(Reason::NameConstraint(NameForm::Directory), 0)
        );
    }

    /// The RDN sequence is ordered: `O=Corp, C=US` is not a prefix of
    /// `C=US, O=Corp, CN=...`.
    #[test]
    fn nc_directory_name_rdn_order_matters() {
        use crate::x509::GeneralName::Dns;
        use straumr_crypto::der::{encode_tlv, tag};
        let swapped = raw_name(&[
            (oid::ORGANIZATION, tag::UTF8_STRING, "Corp"),
            (oid::COUNTRY, tag::PRINTABLE_STRING, "US"),
        ]);
        let nc = nc_ext_raw(&[encode_tlv(0xA4, &swapped)], &[], true);
        assert_eq!(
            why(leaf_under(
                nc,
                &corp_dn("host.example"),
                &[Dns("host.example".into())]
            )),
            Fault::at(Reason::NameConstraint(NameForm::Directory), 0)
        );
        // Sanity: the same RDNs in the subject's order do match.
        let ordered = raw_name(&[
            (oid::COUNTRY, tag::PRINTABLE_STRING, "US"),
            (oid::ORGANIZATION, tag::UTF8_STRING, "Corp"),
        ]);
        let nc = nc_ext_raw(&[encode_tlv(0xA4, &ordered)], &[], true);
        leaf_under(nc, &corp_dn("host.example"), &[Dns("host.example".into())]).unwrap();
    }

    /// RDN values are compared per RFC 5280 §7.1 / RFC 4518: the string
    /// type, case and whitespace runs do not matter. A PrintableString
    /// `O=Corp` constraint therefore admits the UTF8String `O=Corp` the
    /// crate's builder emits, and an `excluded` subtree cannot be dodged by
    /// re-encoding or re-casing the leaf's attribute.
    #[test]
    fn nc_directory_name_rdn_comparison_is_normalized() {
        use crate::x509::GeneralName::Dns;
        use straumr_crypto::der::{encode_tlv, tag};
        let san = [Dns("host.example".into())];
        let printable = raw_name(&[
            (oid::COUNTRY, tag::PRINTABLE_STRING, "US"),
            (oid::ORGANIZATION, tag::PRINTABLE_STRING, "Corp"),
        ]);
        let nc = nc_ext_raw(&[encode_tlv(0xA4, &printable)], &[], true);
        leaf_under(nc, &corp_dn("host.example"), &san).unwrap();
        // Permitted O=Corp still refuses O=Other.
        let nc = nc_ext_raw(&[encode_tlv(0xA4, &printable)], &[], true);
        assert_eq!(
            why(leaf_under(
                nc,
                &DistinguishedName::common_name("host.example")
                    .with_country("US")
                    .with_organization("Other"),
                &san
            )),
            Fault::at(Reason::NameConstraint(NameForm::Directory), 0)
        );

        // Excluded C=US, O=Victim in every encoding / case the leaf's
        // UTF8String `O=Victim` used to slip past.
        let victim = DistinguishedName::common_name("host.example")
            .with_country("US")
            .with_organization("Victim");
        for (t, org) in [
            (tag::UTF8_STRING, "Victim"),
            (tag::PRINTABLE_STRING, "Victim"),
            (tag::UTF8_STRING, "VICTIM"),
            (tag::PRINTABLE_STRING, "  victim "),
            (tag::IA5_STRING, "vIcTiM"),
        ] {
            let excluded = raw_name(&[
                (oid::COUNTRY, tag::PRINTABLE_STRING, "US"),
                (oid::ORGANIZATION, t, org),
            ]);
            let nc = nc_ext_raw(&[], &[encode_tlv(0xA4, &excluded)], true);
            assert_eq!(
                why(leaf_under(nc, &victim, &san)),
                Fault::at(Reason::NameConstraint(NameForm::Directory), 0),
                "excluded O={org:?} (tag {t:#x}) must catch the leaf"
            );
        }
        // An unrelated organization is still outside the excluded subtree.
        let excluded = raw_name(&[
            (oid::COUNTRY, tag::PRINTABLE_STRING, "US"),
            (oid::ORGANIZATION, tag::PRINTABLE_STRING, "Victims"),
        ]);
        let nc = nc_ext_raw(&[], &[encode_tlv(0xA4, &excluded)], true);
        leaf_under(nc, &victim, &san).unwrap();
    }

    #[test]
    fn nc_directory_name_unicode_preparation() {
        use crate::x509::GeneralName::Dns;
        use straumr_crypto::der::{encode_tlv, tag};
        let san = [Dns("host.example".into())];
        let org = raw_name(&[(oid::ORGANIZATION, tag::UTF8_STRING, "Café Straße")]);
        let subtree = [encode_tlv(0xa4, &org)];
        for spelling in [
            "Cafe\u{301} Straße",
            "Ca\u{ad}fé Stra\u{200d}ße",
            "ＣＡＦÉ\u{a0} STRASSE",
        ] {
            let dn = DistinguishedName::common_name("host.example").with_organization(spelling);
            leaf_under(nc_ext_raw(&subtree, &[], true), &dn, &san).unwrap();
            assert_eq!(
                why(leaf_under(nc_ext_raw(&[], &subtree, true), &dn, &san)),
                Fault::at(Reason::NameConstraint(NameForm::Directory), 0),
            );
        }
        let other = DistinguishedName::common_name("host.example").with_organization("Cafe Straße");
        leaf_under(nc_ext_raw(&[], &subtree, true), &other, &san).unwrap();
    }

    #[test]
    fn nc_directory_name_preparation_failure_is_indeterminate() {
        use straumr_crypto::der::tag;
        let org = |s| raw_name(&[(oid::ORGANIZATION, tag::UTF8_STRING, s)]);
        // Private, lost, never to be assigned, not assigned so far, and a
        // letter that nobody sees.
        for invalid in [
            "\u{e000}",
            "\u{fffd}",
            "\u{fdd0}",
            "\u{378}",
            "Corp\u{3164}",
        ] {
            for base in [invalid, "Corp"] {
                assert!(!dn_in_subtree(&org(invalid), &org(base), false));
                assert!(!dn_in_subtree(&org(base), &org(invalid), false));
                assert!(dn_in_subtree(&org(invalid), &org(base), true));
                assert!(dn_in_subtree(&org(base), &org(invalid), true));
            }
        }
        // SPACE followed by a combining mark belongs to the value.
        assert!(!dn_in_subtree(&org("a  \u{301}"), &org("a \u{301}"), true));
    }

    #[test]
    fn spellings_of_a_directory_value() {
        let same = |a: &str, b: &str| {
            let (a, b) = (normalize_dir_string(a), normalize_dir_string(b));
            a.is_some() && a == b
        };
        for (a, b) in [
            ("Straße", "STRASSE"),
            ("STRAẞE", "strasse"),
            ("ΟΔΟΣ", "οδος"),
            ("ΟΔΟΣ", "οδοσ"),
            // A dot of its own, and the letter that has one.
            ("İzmir", "i\u{307}zmir"),
            // Letters with capitals only once they are normalized.
            ("ﬁrma ℡", "FIRMA TEL"),
            ("\u{1d400}cme", "acme"),
            ("Å", "å"),
            // Separators of any kind, and what nobody sees.
            ("A\tB\u{2028}C\u{3000}D\u{85}E", " a b  c d e "),
            (
                "A\u{200b}\u{fe0f}\u{feff}\u{1806}\u{fffc}\u{e0020}B\u{7}",
                "ab",
            ),
            // Assigned after 2002: a letter with a capital, a currency, a pair
            // of cases in a script of its own.
            ("ȡ", "ȡ"),
            ("₿ank", "₿ANK"),
            ("\u{1e900}\u{1e901}", "\u{1e922}\u{1e923}"),
            ("株式会社\u{1f600}", "株式会社\u{1f600}"),
        ] {
            assert!(same(a, b), "{a:?} and {b:?}");
        }
        for (a, b) in [
            ("Dil", "Dıl"),
            ("DİL", "dil"),
            ("Corp", "Соrр"),
            ("Corp", "C orp"),
            ("a", "á"),
            ("₿ank", "Bank"),
        ] {
            assert!(!same(a, b), "{a:?} and {b:?}");
        }
    }

    /// Two names have one key if they are one name, however they are written, and
    /// a value that nobody can compare is only ever itself.
    #[test]
    fn one_name_has_one_key() {
        use straumr_crypto::der::{encode_oid, encode_sequence, encode_string, encode_tlv, tag};
        let name = |country: &str, t: u8, org: &str| {
            raw_name(&[
                (oid::COUNTRY, tag::PRINTABLE_STRING, country),
                (oid::ORGANIZATION, t, org),
            ])
        };
        let corp = name("US", tag::UTF8_STRING, "Corp CA");
        for same in [
            name("US", tag::PRINTABLE_STRING, "Corp CA"),
            name("us", tag::UTF8_STRING, "CORP CA"),
            name("US", tag::IA5_STRING, " corp   ca "),
        ] {
            assert_ne!(same, corp);
            assert_eq!(name_key(&same), name_key(&corp));
        }
        for other in [
            name("US", tag::UTF8_STRING, "Corp CB"),
            name("US", tag::UTF8_STRING, "CorpCA"),
            name("SE", tag::UTF8_STRING, "Corp CA"),
            raw_name(&[(oid::ORGANIZATION, tag::UTF8_STRING, "Corp CA")]),
            // The order of the RDNs is part of a name.
            raw_name(&[
                (oid::ORGANIZATION, tag::UTF8_STRING, "Corp CA"),
                (oid::COUNTRY, tag::PRINTABLE_STRING, "US"),
            ]),
            raw_name(&[]),
        ] {
            assert_ne!(name_key(&other), name_key(&corp));
        }

        // The order within an RDN is not, and follows the encoding.
        let pair = |values: [(Oid<'_>, &str); 2]| {
            let set = values.map(|(o, v)| {
                encode_sequence(&[encode_oid(o), encode_string(tag::UTF8_STRING, v)].concat())
            });
            encode_sequence(&encode_tlv(tag::SET, &set.concat()))
        };
        let (cn, org) = ((oid::COMMON_NAME, "Corp"), (oid::ORGANIZATION, "CA"));
        assert_eq!(name_key(&pair([cn, org])), name_key(&pair([org, cn])));
        let swapped = [(oid::COMMON_NAME, "CA"), (oid::ORGANIZATION, "Corp")];
        assert_ne!(name_key(&pair([cn, org])), name_key(&pair(swapped)));

        // A type that nobody knows, whatever the size of its arcs.
        let ids = oid::of_any_size();
        for id in &ids {
            let key = |text, t| name_key(&raw_name(&[(id.as_oid(), t, text)]));
            assert_eq!(
                key("Corp CA", tag::UTF8_STRING),
                key(" corp   ca ", tag::PRINTABLE_STRING)
            );
            let keys = ids
                .each_ref()
                .map(|other| name_key(&raw_name(&[(other.as_oid(), tag::UTF8_STRING, "Corp CA")])));
            let mine = key("Corp CA", tag::UTF8_STRING);
            assert_eq!(keys.iter().filter(|key| **key == mine).count(), 1);
        }

        // A value whose tag number is 31 or more is one of these, and its neighbours are read.
        let beside = |high: [u8; 4], cn| {
            let private = encode_oid(straumr_crypto::oid!(1, 2, 3, 4));
            let odd = encode_sequence(&[&private[..], &high].concat());
            let common = [
                encode_oid(oid::COMMON_NAME),
                encode_string(tag::UTF8_STRING, cn),
            ];
            let common = encode_sequence(&common.concat());
            encode_sequence(&[odd, common].map(|atv| encode_tlv(tag::SET, &atv)).concat())
        };
        let (one, two) = ([0x9f, 0x1f, 1, 1], [0x9f, 0x1f, 1, 2]);
        assert_eq!(
            name_key(&beside(one, "Corp")),
            name_key(&beside(one, "CORP"))
        );
        assert_ne!(
            name_key(&beside(one, "Corp")),
            name_key(&beside(two, "Corp"))
        );

        let lost = |s| name("US", tag::UTF8_STRING, s);
        assert_eq!(name_key(&lost("\u{e000}")), name_key(&lost("\u{e000}")));
        assert_ne!(name_key(&lost("\u{e000}")), name_key(&lost("\u{e001}")));
        assert_ne!(name_key(&lost("\u{e000}")), name_key(&lost("")));
        assert_eq!(name_key(&[1, 2, 3]), [1, 2, 3]);
    }

    /// One attribute that cannot be compared stands for one other, and not for
    /// two. What a CA can put into an RDN costs no search through all orders.
    #[test]
    fn attributes_of_an_rdn_are_paired_off() {
        let rdn = |values: &[&'static str]| -> Vec<Attribute<'static>> {
            let attribute = |v: &&'static str| {
                let (oid, value) = v.split_at(1);
                Attribute {
                    oid: Oid::from_body(oid.as_bytes()).unwrap(),
                    der: &[],
                    value: (value != "?").then(|| NameValue::Text(value.into())),
                }
            };
            values.iter().map(attribute).collect()
        };
        for (name, base, permitted, excluded) in [
            (&["1a", "1b"][..], &["1b", "1a"][..], true, true),
            (&["1a", "2b"], &["1b", "2a"], false, false),
            (&["1a", "1a"], &["1a", "1b"], false, false),
            (&["1?", "1a"], &["1a", "1b"], false, true),
            (&["1?", "1a"], &["1a", "1?"], false, true),
            (&["1?", "1a"], &["1?", "1b"], false, true),
            (&["1?", "1a"], &["1b", "1c"], false, false),
            (&["1?", "2a"], &["1b", "2b"], false, false),
            (&["1?", "2a"], &["1b", "2a"], false, true),
            (&["1?", "2a"], &["2?", "2a"], false, false),
            (&["1a"], &["1a", "1?"], false, false),
        ] {
            let (name, base) = (rdn(name), rdn(base));
            for (a, b) in [(&name, &base), (&base, &name)] {
                assert_eq!(rdn_matches(a, b, false), permitted);
                assert_eq!(rdn_matches(a, b, true), excluded);
            }
        }
        let name = rdn(&["1a", "1a", "1a", "1a", "1a", "1a", "1a", "1b"]);
        let base = rdn(&["1a", "1a", "1a", "1a", "1a", "1a", "1a", "1c"]);
        for _ in 0..100_000 {
            assert!(!rdn_matches(&name, &base, true));
        }
    }

    #[test]
    fn nc_directory_name_excluded_subtree() {
        use crate::x509::GeneralName::{DirectoryName, Dns};
        let blocked = DirectoryName(
            DistinguishedName::new()
                .with_country("US")
                .with_organization("Corp")
                .with_organizational_unit("Blocked")
                .to_name()
                .unwrap(),
        );
        let nc = || nc_ext(&[], core::slice::from_ref(&blocked), true);
        let san = [Dns("host.example".into())];
        let mut in_blocked = corp_dn("host.example");
        in_blocked.organizational_unit = Some("Blocked".into());
        assert_eq!(
            why(leaf_under(nc(), &in_blocked, &san)),
            Fault::at(Reason::NameConstraint(NameForm::Directory), 0)
        );
        let mut in_eng = corp_dn("host.example");
        in_eng.organizational_unit = Some("Eng".into());
        leaf_under(nc(), &in_eng, &san).unwrap();
        leaf_under(nc(), &corp_dn("host.example"), &san).unwrap();
        // Excluded wins over permitted.
        let both = nc_ext(&[corp_base()], core::slice::from_ref(&blocked), true);
        assert_eq!(
            why(leaf_under(both, &in_blocked, &san)),
            Fault::at(Reason::NameConstraint(NameForm::Directory), 0)
        );
    }

    /// directoryName SAN entries are names of the directoryName form too.
    #[test]
    fn nc_directory_name_applies_to_san_directory_names() {
        use crate::x509::GeneralName::{DirectoryName, Dns};
        let nc = || nc_ext(&[corp_base()], &[], true);
        let other = DirectoryName(
            DistinguishedName::common_name("alias")
                .with_country("US")
                .with_organization("Other")
                .to_name()
                .unwrap(),
        );
        let alias = DirectoryName(corp_dn("alias").to_name().unwrap());
        leaf_under(
            nc(),
            &corp_dn("host.example"),
            &[Dns("host.example".into()), alias],
        )
        .unwrap();
        assert_eq!(
            why(leaf_under(
                nc(),
                &corp_dn("host.example"),
                &[Dns("host.example".into()), other.clone()]
            )),
            Fault::at(Reason::NameConstraint(NameForm::Directory), 0)
        );
        let ex = nc_ext(&[], &[corp_base()], true);
        assert_eq!(
            why(leaf_under(
                ex,
                &DistinguishedName::common_name("host.example"),
                &[
                    Dns("host.example".into()),
                    DirectoryName(corp_dn("alias").to_name().unwrap())
                ]
            )),
            Fault::at(Reason::NameConstraint(NameForm::Directory), 0)
        );
    }

    /// An empty `Name` is an RDN-prefix of every name: permitted ⇒ every
    /// DN is inside, excluded ⇒ every non-empty subject is refused. An
    /// empty subject presents no directoryName-form name.
    #[test]
    fn nc_directory_name_empty_subtree_and_empty_subject() {
        use crate::x509::GeneralName::{DirectoryName, Dns};
        let san = [Dns("host.example".into())];
        let empty = || DirectoryName(DistinguishedName::new().to_name().unwrap());
        leaf_under(
            nc_ext(&[empty()], &[], true),
            &corp_dn("host.example"),
            &san,
        )
        .unwrap();
        assert_eq!(
            why(leaf_under(
                nc_ext(&[], &[empty()], true),
                &corp_dn("host.example"),
                &san
            )),
            Fault::at(Reason::NameConstraint(NameForm::Directory), 0)
        );
        // Empty subject under a permitted directoryName subtree: nothing to
        // constrain (the leaf still carries a dNSName, so the nameless-leaf
        // rule is not what decides here).
        leaf_under(
            nc_ext(&[corp_base()], &[], true),
            &DistinguishedName::new(),
            &san,
        )
        .unwrap();
        leaf_under(
            nc_ext(&[], &[empty()], true),
            &DistinguishedName::new(),
            &san,
        )
        .unwrap();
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
            Fault::at(Reason::NameConstraint(NameForm::Dns), 0)
        );
        assert_eq!(
            why(leaf_under(
                nc_ext(&[Email("example.com".into())], &[], false),
                &cn,
                &[Email("x@example.org".into())]
            )),
            Fault::at(Reason::NameConstraint(NameForm::Email), 0)
        );
        assert_eq!(
            why(leaf_under(
                nc_ext(&[], &[Uri(".blocked.example".into())], false),
                &cn,
                &[Uri("https://x.blocked.example/".into())]
            )),
            Fault::at(Reason::NameConstraint(NameForm::Uri), 0)
        );
        assert_eq!(
            why(leaf_under(
                nc_ext(&[corp_base()], &[], false),
                &cn,
                &[Dns("host.example".into())]
            )),
            Fault::at(Reason::NameConstraint(NameForm::Directory), 0)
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
                    encode_tlv(0xA4, &corp.to_der()),
                ],
                &[encode_tlv(0x87, &[0u8; 8]), encode_tlv(0x87, &[0u8; 32])],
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
            Fault::at(Reason::NameConstraint(NameForm::Dns), 0)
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
            Fault::at(Reason::NameConstraint(NameForm::Directory), 0)
        );
        // Any IP address is excluded.
        assert_eq!(
            why(leaf_under(
                tcsc(),
                &corp_dn("www.corp.example"),
                &[Dns("www.corp.example".into()), Ip([10, 1, 2, 3].into())]
            )),
            Fault::at(Reason::NameConstraint(NameForm::Ip), 0)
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
            Fault::at(Reason::NameConstraint(NameForm::Dns), 0)
        );
        // Without any SAN, the CN fallback still applies - "nc-leaf" is
        // outside `.good.example`.
        assert_eq!(
            why(leaf_under(nc(), &cn, &[])),
            Fault::at(Reason::NameConstraint(NameForm::Dns), 0)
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
            encode_context(0, &encode_string(tag::UTF8_STRING, value)),
        ]
        .concat();
        encode_context(0, &body)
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
                    Fault::at(Reason::NameConstraint(NameForm::Unsupported), 0)
                );
            }
        }
        // A different unsupported form in the SAN (registeredID) is not
        // what an otherName subtree constrains.
        let registered_id = straumr_crypto::der::encode_tlv(0x88, &[0x2b, 0x06, 0x01]);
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
        use crate::tls::{ReferenceName, StoreError, config::NameCheck, pki::platform_leaf};
        use crate::x509::{Extension, Fault as Broken, GeneralName::Dns};
        let host = Dns("host.example".into()).to_der();
        let cn = DistinguishedName::common_name("host.example");
        let reference = ReferenceName::parse("host.example").unwrap();
        let id = oid::SUBJECT_ALT_NAME;
        let unsupported = || Reason::UnsupportedCritical(id.into());
        let build = |root: Option<Extension>, int: Option<Extension>, leaf: &[Extension]| {
            let name = DistinguishedName::common_name("nc-forms-int");
            build_nc_chain(root, int, &name, &[], &cn, &[], leaf)
        };
        let registered_id = straumr_crypto::der::encode_tlv(0x88, &[0x2b, 6, 1]);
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
                    let read = Certificate::parse_der(leaf.to_der()).unwrap();
                    assert_eq!(read.subject_alt_names().unwrap(), ["host.example"]);
                    let verdict = verify_nc_chain(&root, &int, &leaf);
                    let expected = refused.clone().map(|reason| Fault::at(reason, 0));
                    assert_eq!(verdict.err().map(why_err), expected);
                    for check in [NameCheck::Required, NameCheck::Exempt] {
                        let verdict = platform_leaf(leaf.to_der(), &reference, check, false);
                        let reason = verdict.err().map(|error| error.reason().clone());
                        assert_eq!(reason, refused);
                    }
                    // A pin is refused as it is installed.
                    let added = |cert: &Certificate| {
                        let added = RootCertStore::new().add_der(cert.to_der().to_vec());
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
                    let expected = refused
                        .map(|reason| Fault::at(Reason::RejectedIssuerCandidate(reason.into()), 1));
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
                Fault::at(reason, 0)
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
            Fault::at(Reason::NameConstraint(NameForm::Email), 0)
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
            Fault::at(Reason::NameConstraint(NameForm::Directory), 1)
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
            Fault::at(Reason::NameConstraint(NameForm::Unsupported), 0)
        );
    }

    // ---- RFC 5280 §6.1.3 per-certificate rules ----------------------------------

    /// Only the leaf's commonName is ever used as a hostname, so only the
    /// leaf's CN is held to dNSName subtrees: a SAN-less intermediate with
    /// a display-name CN under a dNSName-constrained root validates.
    #[test]
    fn nc_intermediate_cn_is_not_a_dns_name() {
        use crate::x509::GeneralName::Dns;
        let nc = nc_ext(&[Dns(".corp.example".into())], &[], true);
        let (root, int, leaf) = build_nc_chain(
            Some(nc),
            None,
            &corp_dn("Corp Issuing CA 1"),
            &[],
            &corp_dn("host.corp.example"),
            &[Dns("host.corp.example".into())],
            &[],
        );
        verify_nc_chain(&root, &int, &leaf).unwrap();
        // An intermediate's actual dNSName SAN is still held to the subtree.
        let nc = nc_ext(&[Dns(".corp.example".into())], &[], true);
        let (root, int, leaf) = build_nc_chain(
            Some(nc),
            None,
            &corp_dn("Corp Issuing CA 1"),
            &[Dns("ca.other.example".into())],
            &corp_dn("host.corp.example"),
            &[Dns("host.corp.example".into())],
            &[],
        );
        assert_eq!(
            why(verify_nc_chain(&root, &int, &leaf)),
            Fault::at(Reason::NameConstraint(NameForm::Dns), 1)
        );
    }

    /// RFC 5280 §6.1.3(b): a self-issued certificate that is not the leaf is
    /// not checked against the name constraints. `root(NC) → int → int'
    /// (subject = issuer = int's name, new key, out-of-range SAN) → leaf`.
    #[test]
    fn nc_self_issued_intermediate_is_skipped() {
        use crate::x509::GeneralName::Dns;
        use crate::x509::{
            CertSigner, KeyUsageBits,
            extension::{
                basic_constraints, extended_key_usage, key_usage, name_constraints,
                subject_alt_name,
            },
        };
        use straumr_crypto::ec::{BoxedEcdsaPrivateKey, CurveId};
        let mut rng = crate::test_util::drbg(b"nc-self-issued", b"n");
        let root_key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let int_key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let int2_key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let leaf_key = BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let root_signer = CertSigner::Ecdsa(&root_key);
        let int_signer = CertSigner::Ecdsa(&int_key);
        let int2_signer = CertSigner::Ecdsa(&int2_key);
        let root_name = DistinguishedName::common_name("si-root");
        let int_name = DistinguishedName::common_name("si-int");
        let ca_exts = |extra: &[crate::x509::Extension]| {
            let mut v = alloc::vec![
                basic_constraints(true, None).unwrap(),
                key_usage(KeyUsageBits::KEY_CERT_SIGN | KeyUsageBits::CRL_SIGN).unwrap(),
            ];
            v.extend_from_slice(extra);
            v
        };
        let root = Certificate::self_signed_with_extensions(
            &root_signer,
            &root_name,
            &validity(),
            1,
            &ca_exts(&[name_constraints(&[Dns(".corp.example".into())], &[]).unwrap()]),
        )
        .unwrap();
        let int = Certificate::issue_with_extensions(
            &root_signer,
            &root_name,
            &int_name,
            &straumr_crypto::keys::AnyPublicKey::Ecdsa(int_key.public_key()),
            &validity(),
            2,
            &ca_exts(&[]),
        )
        .unwrap();
        // Self-issued re-key of `int`, carrying a dNSName outside the
        // root's subtree.
        let int2 = Certificate::issue_with_extensions(
            &int_signer,
            &int_name,
            &int_name,
            &straumr_crypto::keys::AnyPublicKey::Ecdsa(int2_key.public_key()),
            &validity(),
            3,
            &ca_exts(&[subject_alt_name(&[Dns("rekey.other.example".into())]).unwrap()]),
        )
        .unwrap();
        let leaf = Certificate::issue_with_extensions(
            &int2_signer,
            &int_name,
            &DistinguishedName::common_name("host.corp.example"),
            &straumr_crypto::keys::AnyPublicKey::Ecdsa(leaf_key.public_key()),
            &validity(),
            4,
            &[
                basic_constraints(false, None).unwrap(),
                key_usage(KeyUsageBits::DIGITAL_SIGNATURE).unwrap(),
                extended_key_usage(&[oid::ID_KP_SERVER_AUTH]).unwrap(),
                subject_alt_name(&[Dns("host.corp.example".into())]).unwrap(),
            ],
        )
        .unwrap();
        let mut store = RootCertStore::new();
        store.add_der(root.to_der().to_vec()).unwrap();
        let now = Time::utc(2026, 1, 1, 0, 0, 0);
        let chain = alloc::vec![
            leaf.to_der().to_vec(),
            int2.to_der().to_vec(),
            int.to_der().to_vec(),
        ];
        Verifier::new(
            &store,
            &CrlStore::new(),
            CheckTime::At(&now),
            &policy(),
            ChainPurpose::Server,
        )
        .verify(&chain)
        .unwrap();
        // The leaf below it is still governed by the root's constraint.
        let bad_leaf = Certificate::issue_with_extensions(
            &int2_signer,
            &int_name,
            &DistinguishedName::common_name("host.other.example"),
            &straumr_crypto::keys::AnyPublicKey::Ecdsa(leaf_key.public_key()),
            &validity(),
            5,
            &[
                basic_constraints(false, None).unwrap(),
                key_usage(KeyUsageBits::DIGITAL_SIGNATURE).unwrap(),
                extended_key_usage(&[oid::ID_KP_SERVER_AUTH]).unwrap(),
                subject_alt_name(&[Dns("host.other.example".into())]).unwrap(),
            ],
        )
        .unwrap();
        let chain = alloc::vec![
            bad_leaf.to_der().to_vec(),
            int2.to_der().to_vec(),
            int.to_der().to_vec(),
        ];
        assert_eq!(
            why(Verifier::new(
                &store,
                &CrlStore::new(),
                CheckTime::At(&now),
                &policy(),
                ChainPurpose::Server
            )
            .verify(&chain)),
            Fault::at(Reason::NameConstraint(NameForm::Dns), 0)
        );
    }

    #[test]
    fn rollover_and_alternate_issuers_keep_independent_path_state() {
        use crate::x509::{CertSigner, extension::*};
        use straumr_crypto::ec::{BoxedEcdsaPrivateKey, CurveId};
        let mut rng = crate::test_util::drbg(b"policy-rollover", b"n");
        let mut key = || BoxedEcdsaPrivateKey::try_generate(CurveId::P256, &mut rng).unwrap();
        let root = key();
        let old = key();
        let new = key();
        let host = key();
        let root = CertSigner::Ecdsa(&root);
        let old = CertSigner::Ecdsa(&old);
        let new = CertSigner::Ecdsa(&new);
        let root_name = DistinguishedName::common_name("Root");
        let ca = DistinguishedName::common_name("Issuing CA");
        let root_cert = Certificate::self_signed_with_extensions(
            &root,
            &root_name,
            &validity(),
            1,
            &[basic_constraints(true, Some(1)).unwrap()],
        )
        .unwrap();
        let mut roots = RootCertStore::new();
        roots.add_der(root_cert.to_der().to_vec()).unwrap();
        let upper = Certificate::issue_with_extensions(
            &root,
            &root_name,
            &ca,
            &old.public_key(),
            &validity(),
            2,
            &[
                basic_constraints(true, Some(0)).unwrap(),
                policy_constraints(Some(2), None).unwrap(),
            ],
        )
        .unwrap();
        let issue = |serial, subject: &DistinguishedName, extra: &[crate::x509::Extension]| {
            let mut exts = alloc::vec![basic_constraints(true, None).unwrap()];
            exts.extend_from_slice(extra);
            Certificate::issue_with_extensions(
                &old,
                &ca,
                subject,
                &new.public_key(),
                &validity(),
                serial,
                &exts,
            )
            .unwrap()
        };
        let strict = issue(3, &ca, &[policy_constraints(Some(0), None).unwrap()]);
        let rollover = issue(4, &ca, &[]);
        assert!(rollover.is_self_issued().unwrap());
        assert!(!is_self_signed(&rollover, &policy()));
        let leaf = |issuer| {
            Certificate::issue_with_extensions(
                &new,
                issuer,
                &DistinguishedName::common_name("host.example"),
                &CertSigner::Ecdsa(&host).public_key(),
                &validity(),
                5,
                &[basic_constraints(false, None).unwrap()],
            )
            .unwrap()
            .to_der()
            .to_vec()
        };
        let mut chain = alloc::vec![leaf(&ca), upper.to_der().to_vec(), strict.to_der().to_vec()];
        assert_eq!(
            why(Verifier::new(
                &roots,
                &CrlStore::new(),
                CheckTime::Skip,
                &policy(),
                ChainPurpose::Server
            )
            .verify(&chain)),
            Fault::from(Reason::Policy)
        );
        // Same subject and key, different policy. Both pathLen constraints
        // are exhausted. Only a self-issued rollover can still succeed.
        chain.push(rollover.to_der().to_vec());
        Verifier::new(
            &roots,
            &CrlStore::new(),
            CheckTime::Skip,
            &policy(),
            ChainPurpose::Server,
        )
        .verify(&chain)
        .unwrap();
        let other = DistinguishedName::common_name("Other CA");
        let ordinary = issue(6, &other, &[]);
        let chain = [
            leaf(&other),
            ordinary.to_der().to_vec(),
            upper.to_der().to_vec(),
        ];
        assert_eq!(
            why(Verifier::new(
                &roots,
                &CrlStore::new(),
                CheckTime::Skip,
                &policy(),
                ChainPurpose::Server
            )
            .verify(&chain)),
            Fault::at(Reason::PathLen, 1)
        );
    }

    // ---- matcher unit tests ---------------------------------------------------------

    #[test]
    fn host_in_subtree_semantics() {
        assert!(super::host_in_subtree("example.com", &"example.com".into()));
        assert!(super::host_in_subtree("EXAMPLE.com", &"example.COM".into()));
        assert!(!super::host_in_subtree(
            "a.example.com",
            &"example.com".into()
        ));
        assert!(!super::host_in_subtree(
            "example.com",
            &".example.com".into()
        ));
        assert!(super::host_in_subtree(
            "a.example.com",
            &".example.com".into()
        ));
        assert!(super::host_in_subtree(
            "a.b.example.com",
            &".example.com".into()
        ));
        assert!(!super::host_in_subtree(
            "notexample.com",
            &".example.com".into()
        ));
        assert!(!super::host_in_subtree("", &".example.com".into()));
        assert!(!super::host_in_subtree("example.com", &"".into()));
        // A single trailing dot on either side is the same host.
        assert!(super::host_in_subtree(
            "example.com.",
            &"example.com".into()
        ));
        assert!(super::host_in_subtree(
            "example.com",
            &"example.com.".into()
        ));
        assert!(super::host_in_subtree(
            "a.example.com.",
            &".example.com".into()
        ));
        assert!(!super::host_in_subtree(
            "example.com.",
            &".example.com".into()
        ));
    }

    #[test]
    fn email_in_subtree_semantics() {
        assert!(super::email_in_subtree(
            "a@example.com",
            &"example.com".into()
        ));
        assert!(super::email_in_subtree(
            "a@x.example.com",
            &".example.com".into()
        ));
        assert!(super::email_in_subtree(
            "a@example.com",
            &"a@EXAMPLE.com".into()
        ));
        assert!(!super::email_in_subtree(
            "A@example.com",
            &"a@example.com".into()
        ));
        assert!(!super::email_in_subtree(
            "b@example.com",
            &"a@example.com".into()
        ));
        assert!(!super::email_in_subtree("a", &"example.com".into()));
        assert!(!super::email_in_subtree("a", &"a@example.com".into()));
        // The domain part is what follows the LAST '@'.
        assert!(super::email_in_subtree(
            "\"a@b\"@example.com",
            &"example.com".into()
        ));
        assert!(!super::email_in_subtree("a@b@evil.example", &"b".into()));
        // A trailing dot on the domain part does not escape a subtree; the
        // local part stays case-sensitive.
        assert!(super::email_in_subtree(
            "a@victim.example.",
            &"victim.example".into()
        ));
        assert!(super::email_in_subtree(
            "a@x.victim.example.",
            &".victim.example".into()
        ));
        assert!(super::email_in_subtree(
            "a@Victim.Example.",
            &"a@victim.example".into()
        ));
        assert!(super::email_in_subtree(
            "a@victim.example",
            &"a@victim.example.".into()
        ));
        assert!(!super::email_in_subtree(
            "A@victim.example.",
            &"a@victim.example".into()
        ));
        assert!(super::uri_in_subtree(
            "https://victim.example./x",
            &"victim.example".into()
        ));
        assert!(super::uri_in_subtree(
            "https://a.victim.example.:443/",
            &".victim.example".into()
        ));
    }

    /// Regression: an rfc822Name / URI whose host carries a trailing dot
    /// used to slip past an excluded host subtree.
    #[test]
    fn nc_trailing_dot_email_and_uri_cannot_escape_excluded_subtree() {
        use crate::x509::GeneralName::{Email, Uri};
        let cn = DistinguishedName::common_name("mail");
        let nc = || nc_ext(&[], &[Email("victim.example".into())], true);
        assert_eq!(
            why(leaf_under(nc(), &cn, &[Email("a@victim.example.".into())])),
            Fault::at(Reason::NameConstraint(NameForm::Email), 0)
        );
        leaf_under(nc(), &cn, &[Email("a@other.example.".into())]).unwrap();
        let nc = || nc_ext(&[], &[Uri("victim.example".into())], true);
        assert_eq!(
            why(leaf_under(
                nc(),
                &cn,
                &[Uri("https://victim.example./".into())]
            )),
            Fault::at(Reason::NameConstraint(NameForm::Uri), 0)
        );
        leaf_under(nc(), &cn, &[Uri("https://other.example./".into())]).unwrap();
    }

    #[test]
    fn uri_host_extraction() {
        assert_eq!(
            super::uri_host("https://example.com/p", true),
            Some("example.com")
        );
        assert_eq!(
            super::uri_host("https://example.com", true),
            Some("example.com")
        );
        assert_eq!(
            super::uri_host("https://example.com?x", true),
            Some("example.com")
        );
        assert_eq!(
            super::uri_host("https://example.com#x", true),
            Some("example.com")
        );
        assert_eq!(
            super::uri_host("https://u:p@example.com:8443/", true),
            Some("example.com")
        );
        assert_eq!(
            super::uri_host("ldap://Example.COM:389/dc=x", true),
            Some("Example.COM")
        );
        assert_eq!(super::uri_host("https://10.0.0.1/", true), None);
        assert_eq!(super::uri_host("https://[::1]/", true), None);
        assert_eq!(super::uri_host("https://[::1]:8443/", true), None);
        assert_eq!(super::uri_host("mailto:a@example.com", true), None);
        assert_eq!(super::uri_host("urn:isbn:123", true), None);
        assert_eq!(super::uri_host("https:///path", true), None);
        assert_eq!(super::uri_host("//example.com/", true), None);
        assert_eq!(super::uri_host("example.com", true), None);
        assert_eq!(super::uri_host("1http://example.com/", true), None);
        assert_eq!(
            super::uri_host("https://example.com@evil.example/", true),
            Some("evil.example")
        );
        // A backslash ends the authority under WHATWG, not under RFC 3986.
        let ambiguous = "https://evil.example\\@victim.example/";
        assert_eq!(super::uri_host(ambiguous, true), Some("evil.example"));
        assert_eq!(super::uri_host(ambiguous, false), Some("victim.example"));
    }

    /// Regression: `https://evil.example\@victim.example/` was read with
    /// host `victim.example` only, while WHATWG clients connect to
    /// `evil.example`. Both readings are now evaluated, failing closed: an
    /// excluded subtree for either host is hit, and a permitted subtree must
    /// cover both.
    #[test]
    fn nc_uri_backslash_authority_fails_closed() {
        use crate::x509::GeneralName::Uri;
        let cn = DistinguishedName::common_name("uri");
        let ambiguous = || [Uri("https://evil.example\\@victim.example/".into())];
        for excluded in ["evil.example", "victim.example"] {
            let nc = nc_ext(&[], &[Uri(excluded.into())], true);
            assert_eq!(
                why(leaf_under(nc, &cn, &ambiguous())),
                Fault::at(Reason::NameConstraint(NameForm::Uri), 0),
                "excluded {excluded}"
            );
        }
        for permitted in ["evil.example", "victim.example"] {
            let nc = nc_ext(&[Uri(permitted.into())], &[], true);
            assert_eq!(
                why(leaf_under(nc, &cn, &ambiguous())),
                Fault::at(Reason::NameConstraint(NameForm::Uri), 0),
                "permitted {permitted}"
            );
        }
        let nc = nc_ext(&[Uri(".example".into())], &[], true);
        leaf_under(nc, &cn, &ambiguous()).unwrap();
    }

    #[test]
    fn dn_in_subtree_semantics() {
        use straumr_crypto::der::tag;
        let c = (oid::COUNTRY, tag::PRINTABLE_STRING, "US");
        let o = (oid::ORGANIZATION, tag::UTF8_STRING, "Corp");
        let cn = (oid::COMMON_NAME, tag::UTF8_STRING, "x");
        let full = raw_name(&[c, o, cn]);
        for fc in [false, true] {
            assert!(super::dn_in_subtree(&full, &raw_name(&[c, o]), fc));
            assert!(super::dn_in_subtree(&full, &raw_name(&[c]), fc));
            assert!(super::dn_in_subtree(&full, &raw_name(&[c, o, cn]), fc));
            assert!(super::dn_in_subtree(&full, &raw_name(&[]), fc));
            assert!(!super::dn_in_subtree(&full, &raw_name(&[o, c]), fc));
            assert!(!super::dn_in_subtree(&full, &raw_name(&[o]), fc));
            assert!(!super::dn_in_subtree(
                &raw_name(&[c]),
                &raw_name(&[c, o]),
                fc
            ));
            assert!(!super::dn_in_subtree(&raw_name(&[]), &raw_name(&[c]), fc));
            // Normalized value comparison: string type, case, whitespace.
            let o2 = (oid::ORGANIZATION, tag::PRINTABLE_STRING, " CORP ");
            assert!(super::dn_in_subtree(&full, &raw_name(&[c, o2]), fc));
            let o3 = (oid::ORGANIZATION, tag::UTF8_STRING, "Co rp");
            assert!(!super::dn_in_subtree(&full, &raw_name(&[c, o3]), fc));
            // Same value under a different attribute type: no match.
            let ou = (oid::ORGANIZATIONAL_UNIT, tag::UTF8_STRING, "Corp");
            assert!(!super::dn_in_subtree(&full, &raw_name(&[c, ou]), fc));
        }
        // Not a Name on either side: no match for permitted, match for
        // excluded (fail closed both ways).
        assert!(!super::dn_in_subtree(&[0x30, 0x01], &raw_name(&[c]), false));
        assert!(!super::dn_in_subtree(&full, &[0x04, 0x00], false));
        assert!(super::dn_in_subtree(&[0x30, 0x01], &raw_name(&[c]), true));
        assert!(super::dn_in_subtree(&full, &[0x04, 0x00], true));
        // A value that does not decode as a directory string (invalid
        // UTF-8 here) under the constrained attribute type.
        let bad = {
            use straumr_crypto::der::{encode_oid, encode_sequence, encode_tlv};
            let c_rdn = encode_tlv(
                tag::SET,
                &encode_sequence(
                    &[
                        encode_oid(oid::COUNTRY),
                        encode_tlv(tag::PRINTABLE_STRING, b"US"),
                    ]
                    .concat(),
                ),
            );
            let o_rdn = encode_tlv(
                tag::SET,
                &encode_sequence(
                    &[
                        encode_oid(oid::ORGANIZATION),
                        encode_tlv(tag::UTF8_STRING, &[0xff, 0xfe]),
                    ]
                    .concat(),
                ),
            );
            straumr_crypto::der::encode_sequence(&[c_rdn, o_rdn].concat())
        };
        assert!(!super::dn_in_subtree(&bad, &raw_name(&[c, o]), false));
        assert!(super::dn_in_subtree(&bad, &raw_name(&[c, o]), true));
        // ...but only under the same attribute type.
        let ou = (oid::ORGANIZATIONAL_UNIT, tag::UTF8_STRING, "Corp");
        assert!(!super::dn_in_subtree(&bad, &raw_name(&[c, ou]), true));
    }
}
