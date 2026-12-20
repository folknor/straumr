//! Whether a DNS name is a public suffix, for refusing wildcards over one.
//!
//! The CA/Browser Forum Baseline Requirements (§3.2.2.6) forbid wildcards
//! whose remainder is a registry-controlled or public suffix, and browsers
//! refuse to match them: `*.co.uk` must not cover `example.co.uk`. The
//! rules come from the ICANN section of the Public Suffix List, embedded as
//! generated data in `public_suffix_list.rs` (MPL-2.0, see NOTICE) and
//! regenerated with `public_suffix_list.py` beside it. Nothing is fetched at
//! run time.

#[path = "public_suffix_list.rs"]
mod list;

/// Whether `name` (ASCII, any case, no trailing dot) is itself a public
/// suffix under the PSL algorithm: an exception rule says it is not, an
/// exact rule or a wildcard over its parent says it is, and any single
/// label is one by the implicit `*` rule, known TLD or not.
pub(crate) fn is_public_suffix(name: &str) -> bool {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tables_are_sorted_for_binary_search() {
        for table in [list::EXACT, list::WILDCARD, list::EXCEPTION] {
            assert!(table.windows(2).all(|w| w[0] < w[1]));
        }
    }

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
