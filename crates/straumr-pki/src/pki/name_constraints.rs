//! RFC 5280 name constraint evaluation on the selected path.
use super::error::{CertificateReason, NameForm};
#[cfg(test)]
use crate::CertificateError as Error;
use crate::x509::presented::{ComparableHost, MailboxParts, PresentedDns, UriAuthority};
use crate::x509::{DnsSubtree, EmailSubtree, HostSubtree, cert::CertFields};
#[cfg(test)]
use crate::x509::{NameValue, name::canonical::*};
use alloc::{string::String, vec::Vec};
#[cfg(test)]
use straumr_crypto::der::Oid;

use crate::pki::profile::ChainPurpose;

struct Names<'a> {
    subject: &'a crate::x509::Name,
    san: &'a crate::x509::extension::SubjectAltNames<'a>,
    legacy_server: bool,
    candidates: &'a [String],
    fallback: &'a [String],
}

impl<'a> Names<'a> {
    fn select(cert: &'a CertFields<'a>, leaf: Option<ChainPurpose>) -> Self {
        let legacy_server = leaf == Some(ChainPurpose::Server) && !cert.san.present();
        Self {
            subject: cert.subject(),
            san: &cert.san,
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
        self.san.len() + 1 + self.candidates.len() + self.fallback.len()
    }
}

/// Apply the very same subtree comparisons to an unsigned grant. `server` is whether a path
/// could end in it as a server, where a common name counts without a subjectAltName.
pub(crate) fn permits_grant(
    subject: &crate::x509::Name,
    san: &crate::x509::extension::SubjectAltNames<'_>,
    server: bool,
    nc: &crate::x509::NameConstraints,
) -> bool {
    // Not among the names below, so nothing there would find it outside.
    if san.unread_directory
        && [&nc.permitted, &nc.excluded]
            .iter()
            .any(|s| !s.directory.is_empty())
    {
        return false;
    }
    let (common, emails) = subject.identities();
    let legacy_server = server && !san.present();
    let names = Names {
        subject,
        san,
        legacy_server,
        candidates: if legacy_server { &common } else { &[] },
        fallback: if san.emails.is_empty() { &emails } else { &[] },
    };
    let cost = nc
        .permitted
        .comparison_cost()
        .saturating_add(nc.excluded.comparison_cost());
    names.cost().saturating_mul(cost) <= super::VERIFY_LIMITS.comparisons
        && enforce_constraints_on_cert(names, &[nc]).is_ok()
}

/// Charge all comparisons on this edge to the shared search budget.
pub(super) fn check_names(
    cert: &CertFields<'_>,
    in_scope: &[&crate::x509::NameConstraints],
    leaf: Option<ChainPurpose>,
    work: &mut super::search::work::Comparisons,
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
///     directoryName entry, matched by RDN prefix (`CanonicalName::is_within`).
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
        subject,
        san,
        candidates,
        fallback,
        legacy_server,
    }: Names<'_>,
    active: &[&crate::x509::NameConstraints],
) -> Result<(), CertificateReason> {
    let ips = &san.ips;
    let hosts = core::cell::OnceCell::new();
    let mail = core::cell::OnceCell::new();
    let forms = san.forms;

    // Conservatively constrain legacy CN assertions without authenticating them.
    let common_names: Vec<_> = candidates
        .iter()
        .map(String::as_str)
        .filter_map(|cn| crate::x509::general_name::dns_san_name(cn.as_bytes()).ok())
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
            (!subject.is_empty())
                .then_some(subject)
                .into_iter()
                .chain(san.directory.iter())
                .map(crate::x509::Name::canonical)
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
    // Comparing literally (`dns_matches("*.example.com",
    // "secure.example.com")` is false, because "*" is just a label) let the
    // standard "delegate example.com but not secure.example.com" pattern be
    // defeated: a leaf with `SAN = *.example.com` passed both the permitted
    // and excluded checks and then authenticated `secure.example.com` via
    // `dns_names_match`. Normalise the wildcard to the subtree it covers.
    //
    // The permitted-subtree direction below needs no such treatment: a
    // wildcard is permitted only when its literal suffix already sits inside
    // a permitted base, which is the conservative answer.
    let excluded_dns_hit = |name: PresentedDns<&'_ str>, base: &DnsSubtree| {
        matches!(base, DnsSubtree::Invalid)
            || dns_matches(name, base)
            || match base {
                DnsSubtree::Any | DnsSubtree::Invalid => true,
                DnsSubtree::Domain(domain) | DnsSubtree::Subdomains(domain) => {
                    name.wildcard_covers(domain)
                }
            }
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
                    .map(MailboxParts::parse)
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
                        .map(|uri| uri_names_host(uri))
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
            let base = base.canonical();
            directories()
                .iter()
                .any(|name| name.is_within(&base).unwrap_or(true))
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
                .all(|n| pm.dns.iter().any(|b| dns_matches(n, b)))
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
                .all(|n| pm.email.iter().any(|b| email_matches(n, b)))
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
            let bases: Vec<_> = pm
                .directory
                .iter()
                .map(crate::x509::Name::canonical)
                .collect();
            if !directories().iter().all(|name| {
                bases
                    .iter()
                    .any(|base| name.is_within(base).unwrap_or(false))
            }) {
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
/// sides first - see in the host constructor.
fn dns_matches(name: PresentedDns<&'_ str>, base: &DnsSubtree) -> bool {
    match base {
        DnsSubtree::Any => true,
        DnsSubtree::Domain(domain) => name.within(domain),
        DnsSubtree::Subdomains(suffix) => name.has_suffix(suffix),
        DnsSubtree::Invalid => false,
    }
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
/// (in the host constructor), so `a@victim.example.` cannot escape an
/// excluded `victim.example`.
fn host_matches(host: ComparableHost<'_>, base: &HostSubtree) -> bool {
    match base {
        HostSubtree::Exact(name) => host.equals(name),
        HostSubtree::Subdomains(suffix) => host.below(suffix),
        HostSubtree::Invalid => false,
    }
}

/// True if the rfc822Name `mailbox` falls within the rfc822Name subtree
/// `base` per RFC 5280 §4.2.1.10. `base` is either a full mailbox
/// (`user@example.com`: exact match, the domain part compared
/// case-insensitively and the local part verbatim, as RFC 5321 §2.4 leaves
/// local-part case to the receiving host; a single trailing dot on either
/// domain is ignored) or a host / leading-dot domain
/// applied to the mailbox's domain part ([`host_matches`]). A name
/// without an `@` has no domain part and matches no subtree.
fn email_matches(
    MailboxParts {
        local,
        host: domain,
    }: MailboxParts<'_>,
    base: &EmailSubtree,
) -> bool {
    match base {
        EmailSubtree::Mailbox {
            local: user,
            domain: host,
        } => local == user && domain.equals(host),
        EmailSubtree::Host(base) => host_matches(domain, base),
    }
}

/// Whether `mailbox` falls within the `excluded` rfc822Name subtree `base`,
/// which excludes every mailbox if it cannot be read.
fn email_excluded_hit(mailbox: MailboxParts<'_>, base: &EmailSubtree) -> bool {
    matches!(base, EmailSubtree::Host(HostSubtree::Invalid)) || email_matches(mailbox, base)
}

/// The host that `uri` names, for either reading of a `\` in its authority. RFC 5280 §4.2.1.10:
/// "The constraint MUST be specified as a fully qualified domain name"; a
/// URI whose host is an IP address can therefore match no host-name subtree.
/// Name-constraint checks evaluate both readings ([`uri_in_subtree`], [`uri_excluded_hit`]).
/// Neither the userinfo nor the port matters here, whatever is in them.
fn uri_host(uri: &str, backslash_ends_authority: bool) -> Option<&str> {
    UriAuthority::parse(uri, backslash_ends_authority).map(|authority| authority.host)
}

type UriHosts<'a> = [ComparableHost<'a>; 2];

/// Both interpretations must name comparable hosts. Escaped separators
/// could otherwise hide a name from excluded subtrees.
fn uri_names_host(uri: &str) -> Option<UriHosts<'_>> {
    let read = |mode| ComparableHost::parse(uri_host(uri, mode)?);
    Some([read(true)?, read(false)?])
}

/// True if the host component of `uri` falls within the URI subtree `base`
/// (a host or leading-dot domain, [`host_matches`]). A URI with no host
/// name component ([`uri_host`]) matches no subtree. Used for `permitted`
/// subtrees, so it fails closed: when a `\` makes the host ambiguous, both
/// readings must fall within `base`.
fn uri_in_subtree(uri: &UriHosts<'_>, base: &HostSubtree) -> bool {
    uri.iter().all(|host| host_matches(*host, base))
}

/// Whether `uri` falls within the `excluded` URI subtree `base`. Fails
/// closed: it is a hit when *either* reading of an ambiguous (`\`-bearing)
/// authority falls within `base` (see [`uri_host`]); without a backslash the
/// two readings coincide and this is [`uri_in_subtree`]. A `base` that cannot
/// be read excludes every URI.
fn uri_excluded_hit(uri: &UriHosts<'_>, base: &HostSubtree) -> bool {
    matches!(base, HostSubtree::Invalid) || uri.iter().any(|host| host_matches(*host, base))
}

/// A legacy CN that constraints must cover, never an authenticated identity.
#[cfg(test)]
pub(super) fn cn_is_plausible_dns_name(cn: &str) -> bool {
    crate::x509::general_name::dns_san_name(cn.as_bytes()).is_ok()
}

#[cfg(test)]
mod tests;

#[cfg(test)]
fn dns_in_subtree(name: &str, base: &DnsSubtree) -> bool {
    PresentedDns::parse(name).is_ok_and(|n| dns_matches(n, base))
}
#[cfg(test)]
fn host_in_subtree(name: &str, base: &HostSubtree) -> bool {
    ComparableHost::parse(name).is_some_and(|n| host_matches(n, base))
}
#[cfg(test)]
fn email_in_subtree((local, host): (&str, &str), base: &EmailSubtree) -> bool {
    ComparableHost::parse(host)
        .is_some_and(|host| email_matches(MailboxParts { local, host }, base))
}
