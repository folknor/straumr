//! Whether a DNS name is a public suffix, for refusing wildcards over one.
//!
//! The CA/Browser Forum Baseline Requirements (§3.2.2.6) forbid wildcards
//! whose remainder is a registry-controlled or public suffix, and browsers
//! refuse to match them: `*.co.uk` must not cover `example.co.uk`. The
//! rules come from the ICANN section of the Public Suffix List, embedded as
//! generated data in `public_suffix_list.rs` (MPL-2.0, see NOTICE) and
//! regenerated with `public_suffix_list.py` beside it. Nothing is fetched at
//! run time.
//!
//! The list is compiled in only with the `public-suffix` feature, on by
//! default. Without it only the implicit `*` rule is left: every single
//! label is a public suffix, so `*.com` and `*.intranet` still cover
//! nothing, but a multi-label suffix is not known, and a wildcard one level
//! above it (`*.co.uk` over `example.co.uk`, `*.kawasaki.jp` over
//! `foo.kawasaki.jp`) then matches. The other wildcard rules in
//! `identity::dns_name_matches` do not depend on the list and stay.

#[cfg(feature = "public-suffix")]
#[path = "public_suffix_list.rs"]
mod list;

use crate::ident::DnsName;

/// The registry-controlled suffix of this DNS name under the ICANN rules.
/// For example, both city.kawasaki.jp and its children have the suffix
/// kawasaki.jp. Private rules are excluded. Without the public-suffix
/// feature only the final label is known.
#[must_use]
pub fn registry_suffix(name: &DnsName) -> &str {
    let mut candidate = name.as_str();
    #[cfg(feature = "public-suffix")]
    let mut longest = None;
    while let Some((_, parent)) = candidate.split_once('.') {
        #[cfg(feature = "public-suffix")]
        {
            let found = |table: &[&str], key: &str| table.binary_search(&key).is_ok();
            if found(list::EXCEPTION, candidate) {
                return parent;
            }
            if longest.is_none() && (found(list::EXACT, candidate) || found(list::WILDCARD, parent))
            {
                longest = Some(candidate);
            }
        }
        candidate = parent;
    }
    #[cfg(feature = "public-suffix")]
    if let Some(suffix) = longest {
        return suffix;
    }
    candidate
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ident::ReferenceName;

    fn dns(input: &str) -> DnsName {
        let Some(ReferenceName::Dns(name)) = ReferenceName::parse(input) else {
            panic!("invalid test name {input}");
        };
        name
    }

    fn is_public_suffix(input: &str) -> bool {
        let name = dns(input);
        registry_suffix(&name) == name.as_str()
    }

    #[cfg(feature = "public-suffix")]
    #[test]
    fn tables_are_sorted_for_binary_search() {
        for table in [list::EXACT, list::WILDCARD, list::EXCEPTION] {
            assert!(table.windows(2).all(|w| w[0] < w[1]));
        }
    }

    /// The table's provenance is stated three times: in its generated
    /// header, in the generator's pin and in the crate's NOTICE. They must
    /// agree. Regenerating the table itself is not part of the build: the
    /// upstream input is not vendored, since the table is already that data
    /// in matchable form, and only the generator's `--check` with the
    /// recorded input compares the two.
    #[test]
    fn provenance_agrees_with_notice_and_generator() {
        let table = include_str!("public_suffix_list.rs").replace("\r\n", "\n");
        let header = |key: &str| {
            table
                .lines()
                .find_map(|line| line.strip_prefix(key))
                .unwrap_or_else(|| panic!("no {key:?} in the table header"))
                .trim()
        };
        let (_, data) = table.split_once("\n\n").unwrap();
        let actual: alloc::string::String = crate::hash::sha256(data.as_bytes())
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        assert_eq!(header("// Table SHA-256:"), actual);
        let revision = header("// publicsuffix/list revision:");
        let digest = header("// Input SHA-256:");
        assert_eq!(revision.len(), 40);
        assert_eq!(digest.len(), 64);
        let notice = include_str!("../../../NOTICE");
        assert!(
            notice.contains(&format!("commit {revision}")),
            "NOTICE revision"
        );
        assert!(notice.contains(digest), "NOTICE digest");
        // A checkout may turn the line ends into CRLF (Git on Windows does).
        let generator = include_str!("public_suffix_list.py").replace("\r\n", "\n");
        let pin = format!("\"{digest}\":\n        \"{revision}\"");
        assert!(generator.contains(&pin), "generator pin");
    }

    #[cfg(not(feature = "public-suffix"))]
    #[test]
    fn implicit_rule_only_without_the_list() {
        for suffix in ["com", "uk", "intranet", "xn--p1ai"] {
            assert!(is_public_suffix(suffix), "{suffix}");
        }
        for name in ["co.uk", "example.com", "foo.kawasaki.jp", "github.io"] {
            assert!(!is_public_suffix(name), "{name}");
        }
    }

    #[cfg(feature = "public-suffix")]
    #[test]
    fn psl_algorithm() {
        assert_eq!(registry_suffix(&dns("PC.City.Kawasaki.JP.")), "kawasaki.jp");
        assert_eq!(registry_suffix(&dns("example.公司.cn")), "xn--55qx5d.cn");
        for suffix in [
            "com",
            "uk",
            "co.uk",
            "CO.UK",
            "com.au",
            "foo.kawasaki.jp",
            "intranet",
            "xn--p1ai",
        ] {
            assert!(is_public_suffix(suffix), "{suffix}");
        }
        for registrable in [
            "example.com",
            "example.co.uk",
            // Only `*.kawasaki.jp` is listed, not the name itself.
            "kawasaki.jp",
            "city.kawasaki.jp",
            "foo.bar.kawasaki.jp",
            // Private-section entries are not refused: their operators
            // serve their own subdomains with such wildcards.
            "github.io",
            "herokuapp.com",
        ] {
            assert!(!is_public_suffix(registrable), "{registrable}");
        }
    }
}
