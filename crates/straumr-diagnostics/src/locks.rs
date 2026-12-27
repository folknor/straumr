//! The order in which the locks of this crate are taken. Every lock is of one of these classes.
//!
//! With debug assertions, [`Ranked`](straumr_base::Ranked) ends the process where a lock is taken
//! with one held that is not named here, and [`nothing_locked`](straumr_base::nothing_locked) where
//! code of others is about to run with any held.
straumr_base::lock_classes! {
    /// The events of a scope that are not told yet.
    #[cfg(feature = "observer")]
    Gathered: GatheredLock under [];
    /// What a thread is to have that may not start.
    Handover: HandoverLock under [];
    /// The processes that nobody has taken over yet.
    Arrivals: ArrivalsLock under [];
    /// What is to be told of processes.
    Mail: MailLock under [];
}
