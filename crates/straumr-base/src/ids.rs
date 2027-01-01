//! Correlation numbers are opaque. Only the namespaces that must interleave
//! share an allocator.
use std::{fmt, num::NonZeroU64, sync::atomic::AtomicU64};

macro_rules! numbers {
    ($counter:ident: $($name:ident),+) => {
        static $counter:Numbers=Numbers::new();
        $(
            #[derive(Clone,Copy,PartialEq,Eq,PartialOrd,Ord,Hash)]
            pub struct $name(NonZeroU64);
            impl $name {
                pub fn next()->Self { Self($counter.issue("diagnostic identifiers exhausted")) }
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
numbers!(SESSIONS: SessionId);
numbers!(CHECKS: JudgementId, SearchId);

numbers!(RACES: RaceId);
numbers!(IDENTITIES: IdentityGeneration);
numbers!(DISCOVERIES: DiscoveryGeneration);
numbers!(BINDINGS: BindingId);
numbers!(HELPERS: HelperId);
numbers!(WAITS: WaitId);
numbers!(SCOPES: ScopeId);
numbers!(TRANSPORTS: TransportId);

/// Define a distinct wire number or position in the crate that owns it.
#[macro_export]
macro_rules! positions {
    ($(#[$attr:meta])* $name:ident: $raw:ty $(=> $primitive:ty)?) => {
        $(#[$attr])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name($raw);
        impl $name {
            /// Wrap a position.
            pub const fn new(value: $raw) -> Self { Self(value) }
            $crate::positions!(@get $raw $(=> $primitive)?);
        }
        impl ::core::fmt::Display for $name {
            fn fmt(&self, f: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result { ::core::fmt::Display::fmt(&self.0, f) }
        }
    };
    (@get $raw:ty) => { #[doc = "The numeric position."] pub const fn get(self) -> $raw { self.0 } };
    (@get $raw:ty => $primitive:ty) => { #[doc = "The numeric position."] pub const fn get(self) -> $primitive { self.0.get() } };
}
/// A connection that a client dials, from its first step on. The number and the purpose belong
/// together and go to everything that is told of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ClientConnection {
    /// No other connection of the process has it, those of a server included.
    pub id: ConnectionId,
    pub purpose: ClientPurpose,
}

impl ClientConnection {
    /// One more connection. Its number and its purpose come from nowhere else.
    #[doc(hidden)]
    pub fn next(purpose: ClientPurpose) -> Self {
        Self {
            id: ConnectionId::next(),
            purpose,
        }
    }
}

/// Whose client dials. That holds for all connections of a client, also after a redirect, and
/// does not say what a single request is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ClientPurpose {
    /// The application's, a WebSocket and a connector that it calls itself included. It is this
    /// also if the application uses it for proxies, as in a reader of settings of its own.
    Application,
    /// The one with which straumr-proxy fetches a PAC script, or looks for one at an address that it
    /// has guessed. The origin of such a connection is the server of the script. Windows and
    /// macOS can fetch it themselves, and nothing is told of that.
    PacScript,
}

/// A namespace of non-recycled identities. Also used for stamps that
/// order events across threads, so issuance is sequentially consistent.
#[doc(hidden)]
#[derive(Debug, Default)]
pub struct Numbers(AtomicU64);

impl Numbers {
    pub const fn new() -> Self {
        Self::after(0)
    }

    /// Start a fresh namespace with the first given number of values reserved.
    pub const fn after(last: u64) -> Self {
        Self(AtomicU64::new(last))
    }

    /// Exhaustion is permanent even if the panic is caught.
    pub fn issue(&self, exhausted: &'static str) -> NonZeroU64 {
        self.try_issue().expect(exhausted)
    }

    /// Last reserved or issued number. A namespace starting at zero
    /// counts issuance attempts that obtained a number.
    pub fn last(&self) -> u64 {
        self.0.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// For bookkeeping that must not unwind, even during destruction.
    pub fn issue_or_abort(&self) -> NonZeroU64 {
        self.try_issue().unwrap_or_else(|| std::process::abort())
    }

    /// None permanently once exhausted.
    pub fn try_issue(&self) -> Option<NonZeroU64> {
        use std::sync::atomic::Ordering::SeqCst;
        let previous = self
            .0
            .try_update(SeqCst, SeqCst, |n| n.checked_add(1))
            .ok()?;
        NonZeroU64::new(previous + 1)
    }
}

#[test]
fn exhausted_numbers_never_restart() {
    let last = Numbers::after(u64::MAX - 1);
    assert_eq!(last.last(), u64::MAX - 1);
    assert_eq!(last.issue("full").get(), u64::MAX);
    for _ in 0..2 {
        assert!(std::panic::catch_unwind(|| last.issue("full")).is_err());
        assert_eq!(last.last(), u64::MAX);
        assert_eq!(last.try_issue(), None);
    }
}
