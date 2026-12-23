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

/// Whether `name` (ASCII, any case, no trailing dot) is itself a public
/// suffix under the PSL algorithm: an exception rule says it is not, an
/// exact rule or a wildcard over its parent says it is, and any single
/// label is one by the implicit `*` rule, known TLD or not.
///
/// Only the ICANN section is consulted: private-section names such as
/// `github.io` are not public suffixes here. Without the `public-suffix`
/// feature only the implicit rule is left and every multi-label name is
/// reported as not a public suffix, so a caller that must not reach one
/// (`co.uk`, `ca.us`) needs its own refusal when the feature is off.
#[cfg(feature = "public-suffix")]
#[must_use]
pub fn is_public_suffix(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    let found = |table: &[&str], key: &str| table.binary_search(&key).is_ok();
    if found(list::EXCEPTION, &name) {
        return false;
    }
    if found(list::EXACT, &name) {
        return true;
    }
    match name.split_once('.') {
        Some((_, parent)) => found(list::WILDCARD, parent),
        None => true,
    }
}

/// Whether an exception rule names `name` (ASCII, any case, no trailing dot).
/// Its public suffix is then its parent (`kawasaki.jp` for
/// `city.kawasaki.jp`), which [`is_public_suffix`] cannot tell when it is asked
/// about the parent alone: only a wildcard below that is on the list.
#[cfg(feature = "public-suffix")]
pub(super) fn is_exception(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    list::EXCEPTION.binary_search(&name.as_str()).is_ok()
}

/// Without the list there are no exceptions to know of.
#[cfg(not(feature = "public-suffix"))]
pub(super) fn is_exception(_name: &str) -> bool {
    false
}

/// Without the list, only the implicit `*` rule: a single label is a public
/// suffix, any longer name is not. See the module docs for what this loses.
#[cfg(not(feature = "public-suffix"))]
#[must_use]
pub fn is_public_suffix(name: &str) -> bool {
    !name.contains('.')
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let table = include_str!("public_suffix_list.rs");
        let header = |key: &str| {
            table
                .lines()
                .find_map(|line| line.strip_prefix(key))
                .unwrap_or_else(|| panic!("no {key:?} in the table header"))
                .trim()
        };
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
