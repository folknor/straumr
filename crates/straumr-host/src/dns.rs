//! What the system's resolver says of a name. The standard library drops the code of a
//! lookup that failed on Unix, and with it whether the name is missing or nobody could say.
use std::{fmt, io, net::SocketAddr};

/// Count before deduplication. No consumer may act on a partial result.
pub use crate::tuning::MAX_ADDRESSES;

/// Why there is no address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unresolved {
    /// There is no such name, or it has no address.
    Missing,
    /// Nobody knows: no name server answered, or one that did had a failure or refused to
    /// say. Asked later it can be another answer.
    Unknown,
    /// This host lacked something for the lookup.
    Local,
    TooMany,
}

/// A failed lookup with its original cause. Only an explicit negative
/// answer can establish that there is no address for the name.
pub enum LookupError {
    Missing(io::Error),
    Unknown(io::Error),
    Local(io::Error),
    TooMany,
}
impl LookupError {
    #[must_use]
    pub fn kind(&self) -> Unresolved {
        match self {
            Self::Missing(_) => Unresolved::Missing,
            Self::Unknown(_) => Unresolved::Unknown,
            Self::Local(_) => Unresolved::Local,
            Self::TooMany => Unresolved::TooMany,
        }
    }
    fn io(&self) -> Option<&io::Error> {
        match self {
            Self::Missing(e) | Self::Unknown(e) | Self::Local(e) => Some(e),
            Self::TooMany => None,
        }
    }
}
impl fmt::Display for LookupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.kind() {
            Unresolved::Local => "local lookup failure",
            Unresolved::Missing => "name has no address",
            Unresolved::Unknown => "resolver could not answer",
            Unresolved::TooMany => "too many addresses",
        })
    }
}
impl fmt::Debug for LookupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (name, error) = match self {
            Self::Missing(e) => ("Missing", e),
            Self::Unknown(e) => ("Unknown", e),
            Self::Local(e) => ("Local", e),
            Self::TooMany => return f.write_str("TooMany"),
        };
        f.debug_tuple(name)
            .field(&straumr_base::Shown::new(error))
            .finish()
    }
}
impl std::error::Error for LookupError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.io()?)
    }
}
impl straumr_base::QuotesNobody for LookupError {}

type Found = Result<Vec<SocketAddr>, LookupError>;

/// Blocking system lookup. The caller supplies the port and owns admission and deadlines.
pub fn lookup(name: &str, port: u16) -> Found {
    #[cfg(not(unix))]
    if name.as_bytes().contains(&0) {
        return Err(LookupError::Local(io::ErrorKind::InvalidInput.into()));
    }
    #[cfg(unix)]
    return unix::lookup(name, port);
    #[cfg(not(unix))]
    {
        use std::net::ToSocketAddrs;
        bounded((name, port).to_socket_addrs().map_err(windows_error)?)
    }
}

fn bounded(found: impl Iterator<Item = SocketAddr>) -> Found {
    let addresses: Vec<_> = found.take(MAX_ADDRESSES + 1).collect();
    if addresses.len() > MAX_ADDRESSES {
        Err(LookupError::TooMany)
    } else if addresses.is_empty() {
        // A successful call without a usable family is no negative answer.
        Err(LookupError::Unknown(io::ErrorKind::InvalidData.into()))
    } else {
        Ok(addresses)
    }
}

#[cfg(any(not(unix), test))]
fn windows_error(error: io::Error) -> LookupError {
    const WSAHOST_NOT_FOUND: i32 = 11001;
    const WSANO_DATA: i32 = 11004;
    if crate::tcp::exhausted(&error)
        || matches!(
            error.kind(),
            io::ErrorKind::PermissionDenied | io::ErrorKind::InvalidInput
        )
    {
        return LookupError::Local(error);
    }
    match error.raw_os_error() {
        Some(WSAHOST_NOT_FOUND | WSANO_DATA) => LookupError::Missing(error),
        _ => LookupError::Unknown(error),
    }
}

/// The Unix resolver code and, for EAI_SYSTEM or a resource shortage, the OS error.
#[cfg(unix)]
pub struct ResolverFailure {
    pub code: i32,
    pub system: Option<io::Error>,
}
#[cfg(unix)]
impl fmt::Debug for ResolverFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let system = self.system.as_ref();
        f.debug_struct("ResolverFailure")
            .field("code", &self.code)
            .field(
                "system",
                &system.map(|error| straumr_base::Shown::new(error)),
            )
            .finish()
    }
}
#[cfg(unix)]
impl fmt::Display for ResolverFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "system resolver error {}", self.code)
    }
}
#[cfg(unix)]
impl std::error::Error for ResolverFailure
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.system.as_ref()?)
    }
}
#[cfg(unix)]
impl straumr_base::QuotesNobody for ResolverFailure {}

#[cfg(unix)]
#[allow(unsafe_code)]
mod unix {
    use super::{Found, LookupError, ResolverFailure, SocketAddr, bounded};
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
    pub(super) fn lookup(name: &str, port: u16) -> Found {
        let name = CString::new(name)
            .map_err(|_| LookupError::Local(io::ErrorKind::InvalidInput.into()))?;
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
            return Err(of_failure(code, left));
        }
        let list = List(first);
        let mut next = list.0;
        bounded(
            std::iter::from_fn(|| {
                // SAFETY: the list ends with null and remains live until bounded returns.
                let entry = unsafe { next.as_ref()? };
                next = entry.ai_next;
                // SAFETY: the entry is one of that list.
                Some(unsafe { address(entry, port) })
            })
            .flatten(),
        )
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
    unsafe fn address(entry: &libc::addrinfo, port: u16) -> Option<SocketAddr> {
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
                Some((address.to_ne_bytes(), port).into())
            }
            libc::AF_INET6 if holds(size_of::<libc::sockaddr_in6>()) => {
                let socket = entry.ai_addr.cast::<libc::sockaddr_in6>();
                // SAFETY: as above.
                let address =
                    unsafe { ptr::read_unaligned(&raw const (*socket).sin6_addr.s6_addr) };
                // SAFETY: the same complete sockaddr_in6 holds the scope and flow.
                let scope = unsafe { ptr::read_unaligned(&raw const (*socket).sin6_scope_id) };
                // SAFETY: as above.
                let flow = unsafe { ptr::read_unaligned(&raw const (*socket).sin6_flowinfo) };
                Some(std::net::SocketAddrV6::new(address.into(), port, flow, scope).into())
            }
            _ => None,
        }
    }

    /// Whatever the code is, a shortage of this host goes before it.
    pub(super) fn of_failure(code: c_int, left: io::Error) -> LookupError {
        let system = (code == libc::EAI_SYSTEM || crate::tcp::exhausted(&left)).then_some(left);
        let cause = ResolverFailure { code, system };
        if let Some(os) = &cause.system {
            return LookupError::Local(io::Error::new(os.kind(), cause));
        }
        let missing =
            |failure| LookupError::Missing(io::Error::new(io::ErrorKind::NotFound, failure));
        match code {
            libc::EAI_NONAME => missing(cause),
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
            libc::EAI_NODATA => missing(cause),
            libc::EAI_MEMORY => {
                LookupError::Local(io::Error::new(io::ErrorKind::OutOfMemory, cause))
            }
            // `EAI_AGAIN`, and `EAI_FAIL` for a server that refuses to answer.
            _ => LookupError::Unknown(io::Error::other(cause)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;

    #[test]
    fn literals_and_invalid_names() {
        for ip in ["192.0.2.7", "2001:db8::1:2"] {
            assert_eq!(
                lookup(ip, 443).unwrap(),
                [SocketAddr::new(ip.parse().unwrap(), 443)]
            );
        }
        assert!(
            matches!(lookup("a\0b", 80), Err(LookupError::Local(e)) if e.kind() == io::ErrorKind::InvalidInput)
        );
    }

    #[cfg(unix)]
    #[test]
    fn invalid_input_never_inherits_an_old_shortage() {
        errno::set_errno(errno::Errno(libc::EMFILE));
        assert!(
            matches!(lookup("a\0b", 80), Err(LookupError::Local(e)) if e.kind() == io::ErrorKind::InvalidInput && e.raw_os_error().is_none())
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn scoped_ipv6_keeps_the_interface_and_port() {
        assert_eq!(
            lookup("fe80::1%7", 8443).unwrap(),
            ["[fe80::1%7]:8443".parse::<SocketAddr>().unwrap()]
        );
    }

    #[test]
    fn excess_addresses_never_yield_a_partial_answer() {
        let all = std::iter::repeat(SocketAddr::from(([127, 0, 0, 1], 80)));
        assert_eq!(
            bounded(all.clone().take(MAX_ADDRESSES)).unwrap().len(),
            MAX_ADDRESSES
        );
        assert!(matches!(bounded(all), Err(LookupError::TooMany)));
        assert!(matches!(
            bounded(std::iter::empty()),
            Err(LookupError::Unknown(_))
        ));
    }

    #[test]
    fn a_name_is_missing_only_if_the_system_says_so() {
        use Unresolved::{Local, Missing, Unknown};
        #[cfg(unix)]
        for (code, expected) in [
            (libc::EAI_NONAME, Missing),
            (libc::EAI_AGAIN, Unknown),
            (libc::EAI_FAIL, Unknown),
            (libc::EAI_MEMORY, Local),
            (libc::EAI_SYSTEM, Local),
            (i32::MAX, Unknown),
        ] {
            // Lookups leave the first four behind, whatever comes of them.
            for left in [0, libc::ENOENT, libc::EAGAIN, libc::ENETUNREACH] {
                assert_eq!(
                    unix::of_failure(code, io::Error::from_raw_os_error(left)).kind(),
                    expected,
                    "{code} {left}"
                );
            }
            for left in [libc::EMFILE, libc::ENFILE, libc::ENOBUFS, libc::ENOMEM] {
                let left = io::Error::from_raw_os_error(left);
                let error = unix::of_failure(code, left);
                assert_eq!(error.kind(), Local);
                let pair = error
                    .io()
                    .unwrap()
                    .get_ref()
                    .unwrap()
                    .downcast_ref::<ResolverFailure>()
                    .unwrap();
                assert_eq!(pair.code, code);
                assert!(crate::tcp::exhausted(pair.system.as_ref().unwrap()));
            }
        }
        #[cfg(any(target_os = "linux", target_vendor = "apple"))]
        {
            let nothing = io::Error::from_raw_os_error(0);
            assert_eq!(unix::of_failure(libc::EAI_NODATA, nothing).kind(), Missing);
        }
        for (error, expected) in [
            (io::Error::from_raw_os_error(11001), Missing),
            // No name server answered.
            (io::Error::from_raw_os_error(11002), Unknown),
            (io::Error::from_raw_os_error(11003), Unknown),
            (io::Error::from_raw_os_error(11004), Missing),
            (io::ErrorKind::OutOfMemory.into(), Local),
            (io::Error::other("no such name"), Unknown),
        ] {
            assert_eq!(windows_error(error).kind(), expected);
        }
    }
}
