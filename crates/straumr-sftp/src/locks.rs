//! The order in which the locks of this crate are taken. Every lock is of one of these classes.
//!
//! With debug assertions, [`Ranked`](straumr_base::Ranked) ends the process where a lock is taken
//! with one held that is not named here, and [`nothing_locked`](straumr_base::nothing_locked) where
//! code of others is about to run with any held.
straumr_base::lock_classes! {
    /// What the threads of a blocking session share with its caller.
    Pipes: PipesLock under [];
    /// What is known of the process of a session.
    Known: KnownLock under [];
    /// That process, which is asked while nobody else may.
    #[cfg(feature = "tokio")]
    Child: ChildLock under [Known];
    /// Which failures the observer is being told of.
    Reports: ReportsLock under [Pipes, Known];
    /// The files that were dropped open.
    Dropped: DroppedLock under [];
    /// The gates of the local files.
    #[cfg(feature = "tokio")]
    Gates: GatesLock under [];
}
