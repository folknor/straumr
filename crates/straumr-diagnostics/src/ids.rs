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
impl ConnectionId {
    /// Inherit an application-assigned number. Zero means the caller has none.
    pub const fn inherited(id: u64) -> Option<Self> {
        match NonZeroU64::new(id) {
            Some(id) => Some(Self(id)),
            None => None,
        }
    }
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
