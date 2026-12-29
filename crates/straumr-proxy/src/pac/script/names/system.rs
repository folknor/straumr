//! What the system's resolver says of a name. The standard library drops the code of a
//! lookup that failed on Unix, and with it whether the name is missing or nobody could say.
use std::net::IpAddr;

pub(in crate::pac::script) type Found = Result<Vec<IpAddr>, Unresolved>;

/// Why there is no address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unresolved {
    /// There is no such name, or it has no address.
    Missing,
    /// Nobody knows: no name server answered, or one that did had a failure or refused to
    /// say. Asked later it can be another answer.
    ForNow,
    /// This host lacked something for the lookup.
    Local,
    TooMany,
}

#[cfg(unix)]
pub(in crate::pac::script) use unix::lookup;

#[cfg(not(unix))]
pub(in crate::pac::script) fn lookup(name: &str) -> Found {
    use std::net::ToSocketAddrs;
    match (name, 0).to_socket_addrs() {
        Ok(found) => bounded(found.map(|address| address.ip())),
        Err(error) => Err(of_error(&error)),
    }
}

#[cfg(any(not(unix), test))]
fn bounded(found: impl Iterator<Item = IpAddr>) -> Found {
    let limit = crate::tuning::pac::DNS_ADDRESSES;
    let addresses: Vec<_> = found.take(limit + 1).collect();
    if addresses.len() > limit {
        Err(Unresolved::TooMany)
    } else {
        Ok(addresses)
    }
}

#[test]
fn excess_addresses_never_yield_a_partial_answer() {
    let limit = crate::tuning::pac::DNS_ADDRESSES;
    let all = std::iter::repeat(IpAddr::from([127, 0, 0, 1]));
    assert_eq!(bounded(all.clone().take(limit)).unwrap().len(), limit);
    assert_eq!(bounded(all), Err(Unresolved::TooMany));
}

/// Of the standard library where it keeps the code, as on Windows. Without one nothing tells
/// the reasons apart.
#[cfg(any(not(unix), test))]
pub(super) fn of_error(error: &std::io::Error) -> Unresolved {
    const WSAHOST_NOT_FOUND: i32 = 11001;
    const WSANO_DATA: i32 = 11004;
    if straumr_time::tcp::exhausted(error) {
        return Unresolved::Local;
    }
    match error.raw_os_error() {
        Some(WSAHOST_NOT_FOUND | WSANO_DATA) => Unresolved::Missing,
        _ => Unresolved::ForNow,
    }
}

#[cfg(unix)]
#[allow(unsafe_code)]
mod unix {
    use super::{Found, IpAddr, Unresolved};
    use std::{
        ffi::{CString, c_int},
        io, mem, ptr,
    };

    /// As the standard library asks, whose order of the addresses this keeps.
    ///
    /// glibc says of a process that may open nothing more that the name does not exist, since
    /// it could not read its settings or ask anybody. What was refused is still in `errno`
    /// then. POSIX gives that a meaning only for `EAI_SYSTEM`, so this is evidence and no
    /// promise. A missing name is kept, and a script that was loaded with it goes on with it, so
    /// that a shortage taken for one sends requests the wrong way unseen. A missing name that
    /// is taken for a shortage fails one evaluation, says so, and is asked for again.
    pub(in crate::pac::script) fn lookup(name: &str) -> Found {
        // No name has a zero byte.
        let Ok(name) = CString::new(name) else {
            return Err(Unresolved::Missing);
        };
        // SAFETY: it is made of integers and pointers, for which zero is a value.
        let mut hints: libc::addrinfo = unsafe { mem::zeroed() };
        // Each address once, and not for each type of socket.
        hints.ai_socktype = libc::SOCK_STREAM;
        let mut first = ptr::null_mut();
        errno::set_errno(errno::Errno(0));
        // SAFETY: the name ends with a zero byte, the hints have no pointers, and all of
        // them live until this returns.
        let code = unsafe { libc::getaddrinfo(name.as_ptr(), ptr::null(), &hints, &mut first) };
        // Before any other call, which could leave a code of its own.
        let left = io::Error::last_os_error();
        if code != 0 {
            return Err(of_failure(code, &left));
        }
        let list = List(first);
        let mut found = Vec::new();
        let mut next = list.0;
        // SAFETY: the system made the list, which ends with null and lives as long as `list`.
        while let Some(entry) = unsafe { next.as_ref() } {
            // SAFETY: the entry is one of that list.
            found.extend(unsafe { address(entry) });
            if found.len() > crate::tuning::pac::DNS_ADDRESSES {
                return Err(Unresolved::TooMany);
            }
            next = entry.ai_next;
        }
        Ok(found)
    }

    struct List(*mut libc::addrinfo);
    impl Drop for List {
        fn drop(&mut self) {
            // Not every system takes null.
            if !self.0.is_null() {
                // SAFETY: it is of `getaddrinfo`, and nothing of it is used after this.
                unsafe { libc::freeaddrinfo(self.0) };
            }
        }
    }

    /// # Safety
    /// The address of the entry has to be there with the length that the entry says.
    unsafe fn address(entry: &libc::addrinfo) -> Option<IpAddr> {
        let holds = |size: usize| {
            !entry.ai_addr.is_null() && usize::try_from(entry.ai_addrlen).is_ok_and(|n| n >= size)
        };
        match entry.ai_family {
            libc::AF_INET if holds(size_of::<libc::sockaddr_in>()) => {
                let socket = entry.ai_addr.cast::<libc::sockaddr_in>();
                // SAFETY: the family says what it is, and it is long enough. Only the address is
                // read, since nobody promises that the padding was written.
                let address = unsafe { ptr::read_unaligned(&raw const (*socket).sin_addr.s_addr) };
                // It is in the order of the network.
                Some(IpAddr::from(address.to_ne_bytes()))
            }
            libc::AF_INET6 if holds(size_of::<libc::sockaddr_in6>()) => {
                let socket = entry.ai_addr.cast::<libc::sockaddr_in6>();
                // SAFETY: as above.
                let address =
                    unsafe { ptr::read_unaligned(&raw const (*socket).sin6_addr.s6_addr) };
                Some(IpAddr::from(address))
            }
            _ => None,
        }
    }

    /// Whatever the code is, a shortage of this host goes before it.
    pub(super) fn of_failure(code: c_int, left: &io::Error) -> Unresolved {
        if straumr_time::tcp::exhausted(left) {
            Unresolved::Local
        } else {
            of_code(code)
        }
    }

    /// Only what says that there is no name counts as that. For a code that nobody here knows
    /// the name is asked for again.
    fn of_code(code: c_int) -> Unresolved {
        match code {
            libc::EAI_NONAME => Unresolved::Missing,
            // Not every system has a code for a name without an address.
            #[cfg(any(
                target_os = "linux",
                target_os = "android",
                target_vendor = "apple",
                target_os = "netbsd",
                target_os = "openbsd",
                target_os = "solaris",
                target_os = "illumos",
                target_os = "aix",
                target_os = "haiku",
                target_os = "hurd",
                target_os = "redox",
                target_os = "cygwin"
            ))]
            libc::EAI_NODATA => Unresolved::Missing,
            libc::EAI_MEMORY | libc::EAI_SYSTEM => Unresolved::Local,
            // `EAI_AGAIN`, and `EAI_FAIL` for a server that refuses to answer.
            _ => Unresolved::ForNow,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;

    /// Asked directly, so that no clock ends the wait.
    #[test]
    fn the_resolver_of_the_system_knows_this_host() {
        straumr_test_support::require_loopback_lookup();
        let found = lookup("localhost").unwrap();
        assert!(found.iter().any(IpAddr::is_loopback), "{found:?}");
    }

    #[test]
    fn literals_and_invalid_names() {
        assert_eq!(lookup("192.0.2.7"), Ok(vec![[192, 0, 2, 7].into()]));
        let v6: std::net::Ipv6Addr = "2001:db8::1:2".parse().unwrap();
        assert_eq!(lookup("2001:db8::1:2"), Ok(vec![v6.into()]));
        assert_eq!(lookup("a\0b"), Err(Unresolved::Missing));
    }

    #[test]
    fn a_name_is_missing_only_if_the_system_says_so() {
        use Unresolved::{ForNow, Local, Missing};
        #[cfg(unix)]
        for (code, expected) in [
            (libc::EAI_NONAME, Missing),
            (libc::EAI_AGAIN, ForNow),
            (libc::EAI_FAIL, ForNow),
            (libc::EAI_MEMORY, Local),
            (libc::EAI_SYSTEM, Local),
            (i32::MAX, ForNow),
        ] {
            // Lookups leave the first four behind, whatever comes of them.
            for left in [0, libc::ENOENT, libc::EAGAIN, libc::ENETUNREACH] {
                let left = io::Error::from_raw_os_error(left);
                assert_eq!(unix::of_failure(code, &left), expected, "{code} {left}");
            }
            for left in [libc::EMFILE, libc::ENFILE, libc::ENOMEM] {
                let left = io::Error::from_raw_os_error(left);
                assert_eq!(unix::of_failure(code, &left), Local, "{code} {left}");
            }
        }
        #[cfg(any(target_os = "linux", target_vendor = "apple"))]
        {
            let nothing = io::Error::from_raw_os_error(0);
            assert_eq!(unix::of_failure(libc::EAI_NODATA, &nothing), Missing);
        }
        for (error, expected) in [
            (io::Error::from_raw_os_error(11001), Missing),
            // No name server answered.
            (io::Error::from_raw_os_error(11002), ForNow),
            (io::Error::from_raw_os_error(11003), ForNow),
            (io::Error::from_raw_os_error(11004), Missing),
            (io::ErrorKind::OutOfMemory.into(), Local),
            (io::Error::other("no such name"), ForNow),
        ] {
            assert_eq!(of_error(&error), expected, "{error:?}");
        }
    }
}
