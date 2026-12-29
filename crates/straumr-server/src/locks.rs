//! The order in which the locks of this crate are taken. Every lock is of one of these classes,
//! but for one that is held for what others do, and says so.
//!
//! With debug assertions, [`Ranked`](straumr_base::Ranked) ends the process where a lock is taken
//! with one held that is not named here, and [`nothing_locked`](straumr_base::nothing_locked) where
//! code of others is about to run with any held.
straumr_base::lock_classes! {
    /// Who waits for a stop.
    StopLine: StopLineLock under [];
    /// The waker of one of them.
    StopPlace: StopPlaceLock under [];
    /// What a session has yet to send.
    #[cfg(feature = "web")]
    Outbox: OutboxLock under [];
    /// The connections of a server, and whether it stops. The time that the output of a session
    /// has left depends on that.
    Registry: RegistryLock under [#[cfg(feature = "web")] Outbox];
    /// What wakes the accept loop.
    AcceptWake: AcceptWakeLock under [];
    /// What wakes the handlers that wait for their clients too, while none of them has it.
    Bells: BellsLock under [];
    /// The answer that a handler waits for.
    Answer: AnswerLock under [];
    /// What is called at a stop.
    #[cfg(feature = "web")]
    OnStop: OnStopLock under [];
    /// What is called for a connection that has to make room.
    #[cfg(feature = "web")]
    OnEvict: OnEvictLock under [];
    /// What a connection is at.
    PhaseNow: PhaseLock under [];
    /// The calls that a stub has had.
    #[cfg(feature = "stub")]
    Calls: CallsLock under [];
    /// How many calls a stub has yet to get.
    #[cfg(feature = "stub")]
    Counts: CountsLock under [];
    /// What an acceptor serves.
    #[cfg(feature = "tls")]
    Offers: OffersLock under [];
    /// Who has a place under a limit, and who waits for one.
    #[cfg(feature = "web")]
    Turns: TurnsLock under [];
    /// Manual queue time is sampled in FIFO order. Callbacks run unlocked.
    #[cfg(feature="web")]
    QueueTime: QueueTimeLock under [Turns];
    /// The connections that wait on the poller.
    #[cfg(feature = "web")]
    Table: TableLock under [];
    /// The sockets that `poll` watches.
    #[cfg(all(
        feature = "web",
        any(
            test,
            not(any(
                target_os = "linux",
                target_os = "android",
                target_os = "macos",
                target_os = "ios",
                target_os = "freebsd",
                target_os = "netbsd",
                target_os = "openbsd",
                target_os = "dragonfly"
            ))
        )
    ))]
    Watched: WatchedLock under [Table];
    /// Whether the poller is to look again.
    #[cfg(feature = "web")]
    Rung: RungLock under [Table];
    /// What a connection asks for as it gives its thread back.
    #[cfg(feature = "web")]
    Asked: AskedLock under [];
    /// What a stream of HTTP/2 and its connection have for each other.
    #[cfg(feature = "web")]
    Mail: MailLock under [];
    /// The streams that have something for their connection.
    #[cfg(feature = "web")]
    Bell: BellLock under [];
    /// How far an upload is. A stream asks whether it has been answered.
    #[cfg(feature = "web")]
    Upload: UploadLock under [Mail];
    /// The workers of a reply.
    #[cfg(feature = "web")]
    Writers: WritersLock under [];
    /// The threads without work. A waker gives one to whoever it wakes.
    Spare: SpareLock under [#[cfg(feature = "web")] Table];
    /// Whether the system refuses threads.
    Refusing: RefusingLock under [];
    /// The block between a worker and the reader of its reply.
    #[cfg(feature = "web")]
    Block: BlockLock under [];
    /// The encoders that no reply uses.
    #[cfg(feature = "compression")]
    Encoders: EncodersLock under [];
    /// The trailers of a reply.
    #[cfg(feature = "web")]
    Trailers: TrailersLock under [];
}
