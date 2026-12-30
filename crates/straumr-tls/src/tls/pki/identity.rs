//! TLS reference identities and SAN matching.

use crate::ident::{DnsName, ReferenceName, strip_trailing_dot};
use crate::x509::cert::SubjectAltNames;

use super::error::{CertificateReason, Fault};

#[path = "public_suffix.rs"]
mod public_suffix;
pub use public_suffix::registry_suffix;

impl SubjectAltNames<'_> {
    /// These are the names of the peer's own certificate.
    pub(crate) fn verify_hostname(&self, host: &ReferenceName) -> Result<(), Fault> {
        let matched = match host {
            ReferenceName::Ip(ip) => self.ips.contains(ip),
            ReferenceName::Dns(name) => dns_names_match(&self.dns, name),
        };
        if matched {
            Ok(())
        } else {
            Err(Fault::at(
                CertificateReason::NameMismatch,
                crate::tls::ChainIndex(0),
            ))
        }
    }
}

pub(super) struct PresentedDns<'a>(&'a str);

impl<'a> PresentedDns<'a> {
    pub(super) fn new(name: &'a str) -> Self {
        Self(strip_trailing_dot(name))
    }

    pub(super) fn wildcard_suffix(&self) -> Option<&'a str> {
        self.0.strip_prefix("*.")
    }
}

/// Whether one of the dNSNames `patterns` of a certificate is for `host`, whatever the case of
/// its letters. A pattern may have a wildcard for the leftmost label (`*.example.com` matches
/// `a.example.com` but not `example.com` or `a.b.example.com`), and one trailing dot
/// ([`strip_trailing_dot`]).
///
/// Of a pattern nothing else needs to be asked, as `host` is a normalized name: it has no
/// empty label, no trailing dot and no look of an address, and what equals it has
/// none either. An address belongs in the iPAddress names and is matched there.
fn dns_names_match(patterns: &[&str], host: &DnsName) -> bool {
    let name = host.as_str();
    let rest = name.split_once('.').map(|(_, rest)| rest);
    let mut wildcards_refused = false;
    patterns.iter().any(|pattern| {
        let pattern = PresentedDns::new(pattern);
        // RFC 6125 §6.4.3: the wildcard is all of the leftmost label (`f*.example.com` is
        // none) and covers exactly one.
        let Some(suffix) = pattern.wildcard_suffix() else {
            return pattern.0.eq_ignore_ascii_case(name);
        };
        let Some(rest) = rest.filter(|rest| rest.eq_ignore_ascii_case(suffix)) else {
            return false;
        };
        // Refuse a wildcard over a public suffix (CA/B Forum BR §3.2.2.6),
        // as browsers do: `*.com` and `*.co.uk` cover nothing. The host
        // must not be a public suffix either, which catches the children
        // of a PSL wildcard rule (`*.kawasaki.jp` over `foo.kawasaki.jp`),
        // and not an exception to one: the public suffix of
        // `city.kawasaki.jp` is `kawasaki.jp`, the wildcard's remainder.
        // Together these are Chromium's rule: the host's registry, ICANN
        // section only, must be shorter than the wildcard's remainder.
        //
        // That remainder is always `rest`, so the answer is the same for every wildcard, and
        // a certificate with many of them has the list searched once.
        wildcards_refused = wildcards_refused || registry_suffix(host).len() >= rest.len();
        !wildcards_refused
    })
}

/// One pattern against a host as somebody wrote it. A text that is no host matches nothing.
#[cfg(test)]
pub(super) fn dns_name_matches(pattern: &str, host: &str) -> bool {
    matches!(ReferenceName::parse(host), Ok(ReferenceName::Dns(host))
        if dns_names_match(&[pattern], &host))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ident::looks_like_ip_literal;
    use crate::test_util::rsa_test_key_a;
    use crate::tls::pki::name_constraints::cn_is_plausible_dns_name;
    use crate::tls::pki::test_support::*;
    use crate::tls::refusal::expect::Reason;
    use crate::x509::{Certificate, DistinguishedName};
    #[test]
    fn hostname_san_and_cn() {
        let rsa_key = rsa_test_key_a();
        let any_key = straumr_crypto::keys::AnyPrivateKey::Rsa(rsa_key.clone());
        // SAN cert: matches SAN entries (incl. wildcard), ignores CN.
        let san_cert = Certificate::self_signed_with_sans(
            &any_key,
            &DistinguishedName::common_name("ignored"),
            &validity(),
            1,
            crate::x509::DeclaredRole::EndEntity,
            &["example.com", "*.svc.example.com"],
        )
        .unwrap();
        let names = san_cert.sans().unwrap();
        for host in ["example.com", "api.svc.example.com"] {
            names
                .verify_hostname(&ReferenceName::parse(host).unwrap())
                .unwrap();
        }
        // A CN is ignored. A wildcard must consume exactly one label.
        for host in [
            "ignored",
            "other.com",
            "svc.example.com",
            "a.b.svc.example.com",
        ] {
            assert_eq!(
                names.verify_hostname(&ReferenceName::parse(host).unwrap()),
                Err(Fault::at(Reason::NameMismatch, crate::tls::ChainIndex(0))),
                "{host}"
            );
        }

        // RFC 9525 never authenticates a common name.
        let cn_cert = Certificate::self_signed(
            &rsa_key,
            &DistinguishedName::common_name("host.example"),
            &validity(),
            2,
            crate::x509::DeclaredRole::EndEntity,
        )
        .unwrap();
        for host in ["HOST.example", "wrong.example"] {
            assert_eq!(
                cn_cert
                    .sans()
                    .unwrap()
                    .verify_hostname(&ReferenceName::parse(host).unwrap()),
                Err(Fault::at(Reason::NameMismatch, crate::tls::ChainIndex(0))),
                "{host}"
            );
        }
    }

    /// A certificate whose subjectAltName carries only `iPAddress`
    /// entries has an empty dNSName list, but the extension IS present - so
    /// RFC 6125 §6.4.4 and the CA/Browser Forum BRs forbid falling back to
    /// the commonName. Otherwise a legitimately issued IP-only certificate
    /// (private/internal CAs routinely validate only the SAN for IP
    /// issuance) with `CN=login.bank.example` would authenticate that host.
    #[test]
    fn hostname_ip_only_san_does_not_fall_back_to_cn() {
        use crate::x509::{
            CertSigner, GeneralName, KeyUsageBits,
            extension::{basic_constraints, key_usage, subject_alt_name},
        };
        let rsa_key = rsa_test_key_a();
        let signer = CertSigner::Rsa(&rsa_key);
        let exts = [
            basic_constraints(crate::x509::DeclaredRole::EndEntity),
            key_usage(KeyUsageBits::DIGITAL_SIGNATURE).unwrap(),
            // SAN present, but with no dNSName at all.
            subject_alt_name(&[GeneralName::Ip([203, 0, 113, 5].into())]).unwrap(),
        ];
        let cert = Certificate::self_signed_with_extensions(
            &signer,
            &DistinguishedName::common_name("login.bank.example"),
            &validity(),
            1,
            &exts,
        )
        .unwrap();

        // The misleading CN must NOT authenticate the hostname.
        assert!(
            cert.sans()
                .unwrap()
                .verify_hostname(&ReferenceName::parse("login.bank.example").unwrap())
                .is_err()
        );
        // The iPAddress SAN still works for the IP-literal reference identifier.
        cert.sans()
            .unwrap()
            .verify_hostname(&ReferenceName::parse("203.0.113.5").unwrap())
            .unwrap();
        // The same address as a mapped one is of another family.
        for other in ["203.0.113.6", "::ffff:203.0.113.5"] {
            let refused = cert
                .sans()
                .unwrap()
                .verify_hostname(&ReferenceName::parse(other).unwrap())
                .unwrap_err();
            assert_eq!(
                refused,
                Fault::at(Reason::NameMismatch, crate::tls::ChainIndex(0)),
                "{other}"
            );
        }

        // Same for an rfc822Name-only SAN: present ⇒ CN ignored.
        let email_exts = [
            basic_constraints(crate::x509::DeclaredRole::EndEntity),
            key_usage(KeyUsageBits::DIGITAL_SIGNATURE).unwrap(),
            subject_alt_name(&[GeneralName::Email("ops@bank.example".into())]).unwrap(),
        ];
        let email_cert = Certificate::self_signed_with_extensions(
            &signer,
            &DistinguishedName::common_name("login.bank.example"),
            &validity(),
            2,
            &email_exts,
        )
        .unwrap();
        assert!(
            email_cert
                .sans()
                .unwrap()
                .verify_hostname(&ReferenceName::parse("login.bank.example").unwrap())
                .is_err()
        );
    }

    /// Regression: the labels were once read with `str::parse::<u32>`, which
    /// accepts a leading zero and a `+` sign, so the reference identifier
    /// `"010.0.0.1"` matched an iPAddress SAN of 10.0.0.1 - while
    /// `inet_aton` reads `010` as octal and resolves it to 8.0.0.1. Such
    /// non-canonical forms must match no SAN at all, yet still be kept out
    /// of SNI like any IP literal.
    #[test]
    fn non_canonical_ipv4_host_matches_nothing() {
        use crate::x509::{
            CertSigner, GeneralName, KeyUsageBits,
            extension::{basic_constraints, key_usage, subject_alt_name},
        };

        let parse_ipv4 = |host: &str| match crate::ident::ReferenceName::parse(host) {
            Ok(crate::ident::ReferenceName::Ip(core::net::IpAddr::V4(ip))) => Some(ip.octets()),
            _ => None,
        };
        assert_eq!(parse_ipv4("10.0.0.1"), Some([10, 0, 0, 1]));
        assert_eq!(parse_ipv4("0.0.0.0"), Some([0, 0, 0, 0]));
        assert_eq!(parse_ipv4("255.255.255.255"), Some([255; 4]));
        assert_eq!(parse_ipv4("192.0.2.100"), Some([192, 0, 2, 100]));
        for bad in [
            "010.0.0.1",
            "10.0.0.01",
            "00.0.0.0",
            "+10.0.0.1",
            "10.+0.0.1",
            "-1.0.0.1",
            "256.0.0.1",
            "1000.0.0.1",
            "0010.0.0.1",
            "10.0.0",
            "10.0.0.1.1",
            "10..0.1",
            "10.0.0.1.",
            " 10.0.0.1",
            "0x0a.0.0.1",
            "",
        ] {
            assert_eq!(parse_ipv4(bad), None, "{bad:?}");
        }

        let rsa_key = rsa_test_key_a();
        let signer = CertSigner::Rsa(&rsa_key);
        let cert = Certificate::self_signed_with_extensions(
            &signer,
            &DistinguishedName::common_name("ip.example"),
            &validity(),
            1,
            &[
                basic_constraints(crate::x509::DeclaredRole::EndEntity),
                key_usage(KeyUsageBits::DIGITAL_SIGNATURE).unwrap(),
                subject_alt_name(&[
                    GeneralName::Ip([10, 0, 0, 1].into()),
                    GeneralName::Ip([8, 0, 0, 1].into()),
                ])
                .unwrap(),
            ],
        )
        .unwrap();
        cert.sans()
            .unwrap()
            .verify_hostname(&ReferenceName::parse("10.0.0.1").unwrap())
            .unwrap();
        cert.sans()
            .unwrap()
            .verify_hostname(&ReferenceName::parse("8.0.0.1").unwrap())
            .unwrap();
        for bad in ["010.0.0.1", "+10.0.0.1", "10.0.0.01", "::ffff:010.0.0.1"] {
            assert!(ReferenceName::parse(bad).is_err(), "{bad:?}");
        }
        // Still IP-shaped, so still never sent as SNI.
        assert!(looks_like_ip_literal("10.0.0.1"));
        assert!(looks_like_ip_literal("010.0.0.1"));
        assert!(looks_like_ip_literal("::1"));
        assert!(!looks_like_ip_literal("ip.example"));
    }

    /// A wildcard over a public suffix covers nothing; one over a
    /// registrable domain, or a private-section suffix, still matches.
    #[test]
    fn wildcard_over_public_suffix_matches_nothing() {
        for (pattern, host) in [
            ("*.com", "example.com"),
            ("*.intranet", "host.intranet"),
            ("*.1.2.3", "4.1.2.3"),
            ("w*.example.com", "www.example.com"),
            ("www.*.example.com", "www.a.example.com"),
            ("*.example.com", "a.b.example.com"),
            ("*", "example"),
            ("*..example.com", "a.example.com"),
            ("*.example.com..", "a.example.com"),
            ("*.example.com", ".example.com"),
            // A pattern is not mapped, only the host.
            ("*.b\u{fc}cher.example", "www.b\u{fc}cher.example"),
            ("mail-internal.example", "mail_internal.example"),
            ("*.my-zone.example", "www.my_zone.example"),
        ] {
            assert!(!dns_name_matches(pattern, host), "{pattern} {host}");
        }
        // Multi-label suffixes are known only from the list: without the
        // `public-suffix` feature these wildcards match, which is the one
        // thing turning it off costs.
        for (pattern, host) in [
            ("*.co.uk", "example.co.uk"),
            ("*.CO.UK", "Example.co.uk"),
            ("*.kawasaki.jp", "foo.kawasaki.jp"),
            ("*.kawasaki.jp", "City.kawasaki.jp"),
        ] {
            assert_eq!(
                dns_name_matches(pattern, host),
                !cfg!(feature = "public-suffix"),
                "{pattern} {host}"
            );
        }
        for (pattern, host) in [
            ("*.example.co.uk", "www.example.co.uk"),
            ("*.example.com", "www.example.com"),
            ("*.city.kawasaki.jp", "www.city.kawasaki.jp"),
            ("city.kawasaki.jp", "city.kawasaki.jp"),
            ("*.github.io", "user.github.io"),
            ("*.EXAMPLE.COM.", "A.Example.Com."),
            ("*.xn--bcher-kva.example", "www\u{3002}b\u{fc}cher.example"),
            ("example.co.uk", "example.co.uk"),
            ("mail_internal.example", "Mail_Internal.example"),
            ("*.example.com", "mail_internal.example.com"),
            ("*.my_zone.example", "www.my_zone.example"),
        ] {
            assert!(dns_name_matches(pattern, host), "{pattern} {host}");
        }
    }

    /// A wildcard that is refused hides no other name, wherever that is in the list.
    #[test]
    fn a_refused_wildcard_costs_the_other_names_nothing() {
        let Ok(ReferenceName::Dns(host)) = ReferenceName::parse("example.com") else {
            panic!("a DNS name");
        };
        for (patterns, expected) in [
            (&["*.com", "*.COM."][..], false),
            (&["*.com", "example.com"], true),
            (&["example.com", "*.com"], true),
            (&["*.com", "other.com", "*.example.com", "*.com"], false),
            (&[], false),
        ] {
            assert_eq!(dns_names_match(patterns, &host), expected, "{patterns:?}");
        }
    }

    /// Reject numeric IP aliases and empty labels in both patterns and hosts.
    #[test]
    fn dns_matcher_refuses_inet_aton_forms_and_empty_labels() {
        for host in ["10.1", "2130706433", "0x7f.1", "0x7f000001", "127.0.1"] {
            assert!(looks_like_ip_literal(host), "{host:?}");
            assert!(!dns_name_matches(host, host), "{host:?}");
        }
        assert!(!looks_like_ip_literal("1password.com"));
        assert!(!looks_like_ip_literal("123.example"));
        assert!(dns_name_matches("1password.com", "1password.com"));
        assert!(dns_name_matches("123.example", "123.example"));
        assert!(dns_name_matches("victim.com", "victim.com."));
        assert!(!dns_name_matches("victim.com..", "victim.com.."));
        assert!(!dns_name_matches("victim.com", "victim.com.."));
        assert!(!dns_name_matches("a..victim.com", "a..victim.com"));
        assert!(!cn_is_plausible_dns_name("victim.com.."));
        assert!(!cn_is_plausible_dns_name("10.1"));

        // A CN-only leaf (no SAN) whose CN is an IP short form authenticates
        // neither the short form nor any IP.
        let cn_leaf = Certificate::self_signed(
            &rsa_test_key_a(),
            &DistinguishedName::common_name("10.1"),
            &validity(),
            3,
            crate::x509::DeclaredRole::EndEntity,
        )
        .unwrap();
        assert!(ReferenceName::parse("10.1").is_err());
        assert!(
            cn_leaf
                .sans()
                .unwrap()
                .verify_hostname(&ReferenceName::parse("10.0.0.1").unwrap())
                .is_err()
        );
    }

    /// dns_name_matches must refuse IP-literal patterns and IP-literal
    /// hosts (RFC 6125 §6.5.2 - IPs belong in iPAddress SAN, not dNSName /
    /// CN). The unit test asserts the refusal at both the pattern and
    /// host slots, including the IPv4-mapped-IPv6 form.
    #[test]
    fn dns_matcher_refuses_ip_pattern_or_host() {
        // Pattern is IPv4 → no match, even when host equals pattern byte-for-byte.
        assert!(!super::dns_name_matches("10.0.0.1", "10.0.0.1"));
        // Host is IPv4 → no match against any pattern.
        assert!(!super::dns_name_matches("example.com", "10.0.0.1"));
        assert!(!super::dns_name_matches("*.example.com", "10.0.0.1"));
        // IPv6 either side → no match.
        assert!(!super::dns_name_matches("::1", "::1"));
        assert!(!super::dns_name_matches("2001:db8::1", "2001:db8::1"));
        assert!(!super::dns_name_matches(
            "::ffff:10.0.0.1",
            "::ffff:10.0.0.1"
        ));
        // Sanity: normal hostnames still match.
        assert!(super::dns_name_matches("example.com", "example.com"));
        assert!(super::dns_name_matches("*.example.com", "host.example.com"));
        // Wildcard refuses a deeper host.
        assert!(!super::dns_name_matches("*.example.com", "a.b.example.com"));
        // Wildcard refuses the bare apex.
        assert!(!super::dns_name_matches("*.example.com", "example.com"));
        // Partial wildcard (`f*.example.com`) is not stripped → literal
        // compare → no match against `foo.example.com`.
        assert!(!super::dns_name_matches(
            "f*.example.com",
            "foo.example.com"
        ));
        // A single trailing dot on either side denotes the same name.
        assert!(super::dns_name_matches("example.com", "example.com."));
        assert!(super::dns_name_matches("example.com.", "example.com"));
        assert!(super::dns_name_matches(
            "*.example.com.",
            "host.example.com"
        ));
        assert!(super::dns_name_matches(
            "*.example.com",
            "host.example.com."
        ));
        assert!(!super::dns_name_matches("example.com.", "other.com"));
        // A wildcard must leave at least two labels: `*.com` must not
        // authenticate an entire TLD.
        assert!(!super::dns_name_matches("*.com", "example.com"));
        assert!(!super::dns_name_matches("*.com.", "example.com"));
        assert!(!super::dns_name_matches("*.", "example"));
    }
}
