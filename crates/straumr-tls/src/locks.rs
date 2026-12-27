//! The order in which the locks of this crate are taken. Every lock is of one of these classes,
//! but for two that are held for what others do, and say so.
//!
//! With debug assertions, [`Ranked`](straumr_base::Ranked) ends the process where a lock is taken
//! with one held that is not named here, and [`nothing_locked`](straumr_base::nothing_locked) where
//! code of others is about to run with any held.
straumr_base::lock_classes! {
    /// The threads without work.
    Crew: CrewLock under [];
    /// What a thread has for a task.
    Promised: PromisedLock under [];
    /// How many checks there are. A task gives its place back with its promise.
    Checks: ChecksLock under [Promised];
}
