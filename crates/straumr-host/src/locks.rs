//! The order in which the locks of this crate are taken. Every lock is of one of these classes.
//!
//! With debug assertions, [`Ranked`](straumr_base::Ranked) ends the process where a lock is taken
//! with one held that is not named here, and [`nothing_locked`](straumr_base::nothing_locked) where
//! code of others is about to run with any held.
straumr_base::lock_classes! {
    #[cfg(feature = "tokio")]
    Sources: SourcesLock under [];
    /// The sleeps of the system's clock.
    Timers: TimersLock under [];
    /// Nothing. Whoever is woken by its waker alone sleeps on it, and wakers can come from anywhere.
    Alone: AloneLock under [];
    /// What has woken a stream whose calls wait.
    #[cfg(feature = "blocking")]
    Woken: WokenLock under [];
    /// The processes that nobody has taken over yet.
    #[cfg(any(feature = "process", test))]
    Arrivals: ArrivalsLock under [];
    /// What is to be told of processes.
    #[cfg(any(feature = "process", test))]
    Mail: MailLock under [];
}
