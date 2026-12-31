//! The order in which the locks of this crate are taken. Every lock is of one of these classes.
//!
//! With debug assertions, [`Ranked`](straumr_base::Ranked) ends the process where a lock is taken
//! with one held that is not named here, and [`nothing_locked`](straumr_base::nothing_locked) where
//! code of others is about to run with any held.
straumr_base::lock_classes! {
    /// Selection of a shared trust initialization attempt. No I/O while held.
    #[cfg(feature = "system-trust")]
    TrustLoad: TrustLoadLock under [];
    /// What blocking work is admitted by.
    Admission: AdmissionLock under [];
    /// What one resolver or script has for that work.
    Owned: OwnedLock under [Admission];
    /// What came of work on a thread of its own.
    Outcome: OutcomeLock under [];
    /// The forwarded request whose head can go out on a stream.
    #[cfg(feature = "http-connector")]
    Writing: WritingLock under [];
    /// All logins.
    Logins: LoginsLock under [];
    /// One of them.
    Login: LoginLock under [Logins];
    /// What a login knows of the proxy's nonces.
    Nonces: NoncesLock under [Logins, Login];
    /// The proxies that did not answer.
    Down: DownLock under [];
    /// The work of one route.
    Job: JobLock under [];
    /// Whether an attempt is still told what is waited on.
    Term: TermLock under [];
    /// One attempt, including waits reported by its network.
    Waiting: WaitingLock under [Term];
    /// The settings that were read last.
    Settings: SettingsLock under [];
    /// What there is one of for each network. Nothing of others runs while it is held.
    PerNetwork: PerNetworkLock under [];
    /// The engines that a change of the network is told to.
    Engines: EnginesLock under [];
    /// What there is to tell of the settings.
    News: NewsLock under [];
    /// The scripts that are kept.
    #[cfg(feature = "pac")]
    Scripts: ScriptsLock under [];
    /// The lists of routes that connections have.
    #[cfg(feature = "http-connector")]
    Ways: WaysLock under [];
    /// The lookups that wait for WinHTTP.
    #[cfg(windows)]
    WinHttp: WinHttpLock under [];
}
