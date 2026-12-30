//! Correlation numbers are opaque. Only the namespaces that must interleave
//! share an allocator.
use std::{fmt, num::NonZeroU64, sync::atomic::AtomicU64};

macro_rules! numbers {
    ($counter:ident: $($name:ident),+) => {
        static $counter:AtomicU64=AtomicU64::new(0);
        $(
            #[derive(Clone,Copy,PartialEq,Eq,PartialOrd,Ord,Hash)]
            pub struct $name(NonZeroU64);
            impl $name {
                pub fn next()->Self { Self(crate::allocate(&$counter)) }
                pub const fn get(self)->u64 { self.0.get() }
            }
            impl fmt::Display for $name {
                fn fmt(&self,f:&mut fmt::Formatter<'_>)->fmt::Result {fmt::Display::fmt(&self.0,f)}
            }
            impl fmt::Debug for $name {
                fn fmt(&self,f:&mut fmt::Formatter<'_>)->fmt::Result {fmt::Debug::fmt(&self.0,f)}
            }
        )+
    }
}
numbers!(KEY_LOGS: KeyLogId);
numbers!(SERVERS: ServerId);
numbers!(CONNECTIONS: ConnectionId);
#[cfg(test)]
impl ConnectionId {
    pub(crate) const MAX: Self = Self(NonZeroU64::MAX);
}
numbers!(SESSIONS: SessionId);
#[cfg(test)]
impl SessionId {
    pub(crate) const TEST: Self = Self(NonZeroU64::MIN);
}
numbers!(CHECKS: JudgementId, SearchId);

/// Zero-based position of a certificate sent by the peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChainIndex(pub usize);
/// Zero-based position of the entry that carried a staple.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct OcspIndex(pub usize);
/// Zero-based position among configured revocation lists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CrlIndex(pub usize);

/// Zero-based issuer number within a single search.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IssuerOrdinal(pub usize);
/// Zero-based position among additional platform anchors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtraRootIndex(pub usize);
numbers!(RACES: RaceId);
numbers!(IDENTITIES: IdentityGeneration);
numbers!(DISCOVERIES: DiscoveryGeneration);
numbers!(BINDINGS: BindingId);
numbers!(HELPERS: HelperId);
numbers!(WAITS: WaitId);
numbers!(SCOPES: ScopeId);

#[cfg(test)]
impl HelperId {
    pub(crate) const TEST: Self = Self(NonZeroU64::MIN);
}

macro_rules! positions {
    ($(#[$attr:meta])* $name:ident: $raw:ty $(=> $primitive:ty)?) => {
        $(#[$attr])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name($raw);
        impl $name {
            pub const fn new(value: $raw) -> Self { Self(value) }
            positions!(@get $raw $(=> $primitive)?);
        }
        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { fmt::Display::fmt(&self.0, f) }
        }
    };
    (@get $raw:ty) => { pub const fn get(self) -> $raw { self.0 } };
    (@get $raw:ty => $primitive:ty) => { pub const fn get(self) -> $primitive { self.0.get() } };
}
positions!(
    /// Zero-based change within an SFTP session. An upload keeps its opening change.
    #[derive(Default)]
    ChangeId: u64
);
positions!(
    /// SFTP request number on the wire. Zero is a valid request.
    #[derive(Default)]
    RequestId: u32
);
positions!(
    /// Zero-based position among nonempty bypass entries.
    BypassIndex: usize
);
positions!(
    /// Zero-based candidate within a WPAD source.
    CandidateIndex: usize
);
positions!(
    /// Zero-based position in a PAC result.
    PacEntryIndex: usize
);
positions!(
    /// One-based position in a race between addresses.
    AddressOrdinal: std::num::NonZeroUsize => usize
);
positions!(
    /// One-based port selection attempt for one address.
    PortAttempt: std::num::NonZeroUsize => usize
);
positions!(
    /// One-based position of a request on its connection.
    RequestOrdinal: NonZeroU64 => u64
);

/// Zero-based listener number. A server can start at an application-chosen offset.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ListenerId(pub usize);
impl fmt::Display for ListenerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// Operating system process number. This can be reused after exit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ProcessId(pub u32);
