//! The order in which the locks of this crate are taken. Every lock is of one of these classes.
//!
//! With debug assertions, [`Ranked`](straumr_base::Ranked) ends the process where a lock is taken
//! with one held that is not named here, and [`nothing_locked`](straumr_base::nothing_locked) where
//! code of others is about to run with any held.
straumr_base::lock_classes! {
    /// The task that waits for a dial.
    #[cfg(all(feature = "dial", feature = "tokio"))]
    Dialing: DialingLock under [];
    /// What has woken a stream whose calls wait.
    #[cfg(feature = "dial")]
    Woken: WokenLock under [];
    /// The connection that two halves share, while neither polls it.
    #[cfg(feature = "tokio")]
    Parked: ParkedLock under [];
    /// Which half waits. It is told together with what becomes of the connection.
    #[cfg(feature = "tokio")]
    Slots: SlotsLock under [Parked];
}
