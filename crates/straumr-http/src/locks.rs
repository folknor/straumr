//! The order in which the locks of this crate are taken. Every lock is of one of these classes.
//!
//! No code of others runs with one of them held, and nothing of theirs is dropped: the waker of a
//! caller, the cause of an error, the reader of a body, a connector and what it has made. It could
//! come back for the same lock. Two tasks of the crate's own are excepted: that of a connection is
//! woken with locks held, and the waker of a dial's attendant is kept and let go under the gate's.
//!
//! With debug assertions, [`Ranked`] ends the process where a lock is taken with one held that is
//! not named here, and [`nothing_locked`](straumr_base::nothing_locked) where code of others
//! is about to run with any held.
use straumr_base::{Rank, Ranked};

/// Each class with all that may be held when one of its locks is taken, and those come first. That
/// is what this crate does, and not all that would be free of a deadlock: a new way to take two
/// locks at a time is to be thought about, and written down here.
macro_rules! classes {
    ($($(#[$about:meta])* $class:ident: $lock:ident under [$($held:ident),*];)*) => {
        /// For a bit that no other class has.
        #[derive(Clone, Copy)]
        enum Number {
            $($(#[$about])* $class,)*
        }
        $(
            $(#[$about])*
            pub(crate) enum $class {}
            $(#[$about])*
            impl Rank for $class {
                const NAME: &'static str = stringify!($class);
                const BIT: u32 = 1 << Number::$class as u32;
                const UNDER: u32 = 0 $(| $held::BIT)*;
            }
            $(#[$about])*
            pub(crate) type $lock<T> = Ranked<T, $class>;
        )*
    };
}

classes! {
    /// The load of roots that is current for a policy.
    Roots: RootsLock under [];
    /// A value that is waited for.
    Later: LaterLock under [Roots];
    /// Who gets a place to run work that blocks.
    Places: PlacesLock under [];
    /// All connections of a client.
    #[cfg(feature = "high-level-client")]
    Pool: PoolLock under [];
    /// Whose turn it is to dial.
    #[cfg(feature = "high-level-client")]
    Gate: GateLock under [Pool];
    /// The number of connections of a client.
    #[cfg(feature = "high-level-client")]
    Slots: SlotsLock under [Pool];
    /// All that decides about one connection. A slot only asks whether that is leaving.
    #[cfg(feature = "high-level-client")]
    Capacity: CapacityLock under [Pool, Slots];
    /// How far one exchange is. The pool makes a place, and never looks at its stage.
    #[cfg(feature = "high-level-client")]
    Stage: StageLock under [Capacity];
    /// The callers that wait for a place on a route.
    #[cfg(feature = "high-level-client")]
    Waiting: WaitingLock under [Pool, Capacity, Stage];
    /// What is known of one exchange.
    #[cfg(feature = "high-level-client")]
    Progress: ProgressLock under [Pool, Capacity, Stage];
    /// What requests are told that come too late for a connection.
    #[cfg(feature = "high-level-client")]
    LastWord: LastWordLock under [Capacity];
    /// What the task of a connection has for one caller.
    #[cfg(feature = "high-level-client")]
    Pipe: PipeLock under [];
    /// What is dropped at the end of a connection.
    #[cfg(feature = "high-level-client")]
    Bin: BinLock under [];
    /// One dial under way.
    #[cfg(feature = "high-level-client")]
    Dial: DialLock under [];
    /// How a read of a blocking reader failed. It is only taken apart.
    #[cfg(all(feature = "high-level-client", feature = "blocking"))]
    Read: ReadLock under [];
}
