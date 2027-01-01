//! PAC uses the addresses without TCP ports.
use std::net::IpAddr;
pub(super) use straumr_host::dns::Unresolved;

pub(in crate::pac::script) type Found = Result<Vec<IpAddr>, Unresolved>;

pub(in crate::pac::script) fn lookup(name: &str) -> Found {
    // No name has a zero byte. For a dial that is a mistake of this side, but a script that
    // asks has its answer, which is kept. Otherwise it would be loaded and asked for anew
    // each time.
    if name.contains('\0') {
        return Err(Unresolved::Missing);
    }
    straumr_host::dns::lookup(name, 0)
        .map(|list| list.into_iter().map(|addr| addr.ip()).collect())
        .map_err(|error| error.kind())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn the_resolver_of_the_system_knows_this_host() {
        straumr_test_support::require_loopback_lookup();
        let found = lookup("localhost").unwrap();
        assert!(found.iter().any(IpAddr::is_loopback), "{found:?}");
    }

    #[test]
    fn what_cannot_be_a_name_is_missing() {
        assert_eq!(lookup("a\0b"), Err(Unresolved::Missing));
    }
}
