//! The order in which the locks of this crate are taken. Every lock is of one of these classes.
//!
//! With debug assertions, [`Ranked`](straumr_base::Ranked) ends the process where a lock is taken
//! with one held that is not named here, and [`nothing_locked`](straumr_base::nothing_locked) where
//! code of others is about to run with any held.
straumr_base::lock_classes! {
    /// What a thread has for a task.
    #[cfg(any(feature = "tokio", feature = "futures-io"))]
    Promised: PromisedLock under [];
    /// Which threads there are, for what they work, and how many checks nobody waits for.
    /// A task gives the place of its check back with its promise.
    #[cfg(any(feature = "tokio", feature = "futures-io"))]
    Crew: CrewLock under [Promised];
    /// What a key log has to write and what came of it. Its writer is out of it whenever that runs.
    KeyLog: KeyLogLock under [];
}
