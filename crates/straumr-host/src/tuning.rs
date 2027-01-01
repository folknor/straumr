//! Wait budgets and platform bounds. Unit rounding stays in the OS adapters.
//!
//! Each is declared and explained here alone. Those that others may know are exported from here by
//! the module they belong to.
use std::time::Duration;

/// How many addresses a lookup may give, counted before duplicates go. No consumer may act on a
/// partial result.
#[cfg(feature = "dns")]
pub const MAX_ADDRESSES: usize = 64;

/// How often a wait that nothing may wake looks for a reason to end, such as room in a socket that
/// the system tells nobody of.
pub const SAMPLE: Duration = Duration::from_millis(100);

/// How long a client waits for an answer once it can send nothing any more. The peer can have
/// said why, in a refusal or a goodbye that is still on its way. But the failure is known
/// by then, and a caller that has turned all its times off is to hear of it too.
///
/// HTTP can renew this allowance once the answer has started. WebSocket
/// opening counts from the failed write, capped by its opening deadline.
/// An open WebSocket starts on the first receive needing input. Neither
/// WebSocket wait renews. The protocol decides when it can still use an answer.
#[cfg(feature = "stream")]
pub const LAST_ANSWER_TIME: Duration = Duration::from_secs(1);

/// How long to wait after the system has refused the thread that keeps the time.
pub(crate) const THREAD_RETRY: Duration = Duration::from_millis(100);
/// How long a poll waits by itself while there is no thread to do it.
pub(crate) const FALLBACK_POLL: Duration = Duration::from_millis(1);
/// [`Pacing::SOCKET`](crate::stream::transport::Pacing::SOCKET).
#[cfg(feature = "stream")]
pub(crate) const PACE: Duration = Duration::from_millis(10);
/// [`Pacing::LAYERED`](crate::stream::transport::Pacing::LAYERED).
#[cfg(feature = "stream")]
pub(crate) const LAYERED_PACE: Duration = Duration::from_millis(1);
/// [`Budget::LIMIT`](crate::stream::Budget::LIMIT).
#[cfg(feature = "stream")]
pub(crate) const ATTEMPTS: usize = 64;

/// Idle time before the system probes the peer of a TCP connection, unless the application says
/// otherwise.
#[cfg(feature = "tcp")]
pub const DEFAULT_TCP_KEEPALIVE: Duration = Duration::from_secs(60);

/// Two consecutive immediate readiness misses trigger a pause.
#[cfg(feature = "stream")]
pub(crate) const MISSES: u8 = 2;
/// The longest wait at a time. Shutting a socket down ends no wait for it on
/// Windows, so whoever waits there has to look up now and then.
#[cfg(feature = "socket")]
pub(crate) const WAIT_STEP: Duration = if cfg!(windows) {
    SAMPLE
} else {
    straumr_base::time::MAX_WAIT
};
/// Bound what Winsock can accept before the next deadline check.
#[cfg(feature = "socket")]
pub(crate) const SEND_SLICE: usize = if cfg!(windows) { 1 << 16 } else { usize::MAX };
/// [`DrainBudget`](crate::socket::DrainBudget): long enough for an answer to arrive, and for the
/// peer to stop sending over it.
#[cfg(feature = "socket")]
pub(crate) const DRAIN_TIME: Duration = Duration::from_secs(1);
#[cfg(feature = "socket")]
pub(crate) const DRAIN_BYTES: usize = 1024 * 1024;
/// How often an interrupted read of a Unix socket on async-io is made again at once. After that it
/// is left to the next poll, so that timers have their turn.
#[cfg(all(unix, feature = "async-io-socket"))]
pub(crate) const READS: usize = 16;
/// Apply the Linux ceiling on all platforms.
#[cfg(feature = "tcp")]
pub(crate) const KEEPALIVE_MAX: Duration = Duration::from_secs(32_767);
/// What the system counts the idle time in.
#[cfg(feature = "tcp")]
pub(crate) const KEEPALIVE_TICK: Duration = if cfg!(windows) {
    Duration::from_millis(1)
} else {
    Duration::from_secs(1)
};
/// The kernel has a signed number of milliseconds for `TCP_USER_TIMEOUT`.
#[cfg(feature = "tcp")]
pub(crate) const USER_TIMEOUT_MAX: Duration = Duration::from_millis(i32::MAX as u64);
#[cfg(feature = "tcp")]
pub(crate) const USER_TIMEOUT_TICK: Duration = Duration::from_millis(1);
#[cfg(all(windows, feature = "tcp"))]
pub(crate) const PROBE_INTERVAL: Duration = Duration::from_secs(1);

/// Linux keeps this many bytes of a name, and `ps`, `top` and debuggers show no more.
pub(crate) const SHOWN: usize = 15;

#[cfg(any(test, feature = "process"))]
pub(crate) mod process {
    use super::Duration;
    use std::num::NonZeroU32;
    use straumr_base::time::Backoff;
    /// The longest pause between two looks at a child that somebody waits for.
    pub const LIVE_POLL_MAX: Duration = Duration::from_millis(50);
    #[derive(Clone, Copy)]
    pub(crate) struct Policy {
        pub(crate) first: Duration,
        /// Each pause is longer than the one before by this part of it.
        pub(crate) part: NonZeroU32,
        pub(crate) ceiling: Duration,
        pub(crate) reporter_retry: Duration,
        pub(crate) warn: Duration,
        pub(crate) capacity: usize,
    }
    impl Policy {
        /// Between the looks at one child that nobody waits for any more.
        pub(crate) fn pauses(self) -> Backoff {
            Backoff::new(self.first, self.ceiling, self.part)
        }
    }
    pub(crate) const PRODUCTION: Policy = Policy {
        first: Duration::from_millis(1),
        // They double.
        part: NonZeroU32::MIN,
        ceiling: Duration::from_secs(1),
        reporter_retry: Duration::from_secs(1),
        warn: Duration::from_secs(5),
        capacity: 256,
    };
    const _: () = assert!(PRODUCTION.capacity > 0);
}

/// The one paragraph, or item of a list, of a document that has `text`. So what is asked of it is not
/// answered by another that happens to have the same words.
///
/// These checks are unit tests since an integration test cannot see the settings. That the package has no
/// such document takes nothing away: its tests need the unpublished test crates as well.
#[cfg(test)]
pub(crate) fn paragraph_with<'a>(document: &'a str, text: &str) -> &'a str {
    let (before, _) = document.split_once(text).expect("the document has it");
    let start = ["\n\n", "\n- "].iter().filter_map(|end| before.rfind(end));
    let rest = &document[start.max().map_or(0, |at| at + 1)..];
    let end = ["\n\n", "\n- "]
        .iter()
        .filter_map(|end| rest[1..].find(end));
    &rest[..end.min().map_or(rest.len(), |at| at + 1)]
}

#[test]
fn settings_sampling() {
    assert_eq!(SAMPLE, Duration::from_millis(100));
    let paragraph = paragraph_with(
        include_str!("../../../docs/timeouts-and-errors.md"),
        "every tenth of a second, and the write fails with `BrokenPipe`",
    );
    assert!(
        paragraph.contains("Put the socket into one of these"),
        "{paragraph}"
    );
    #[cfg(feature = "socket")]
    assert_eq!(
        crate::socket::first(&[0; 65537]).len(),
        if cfg!(windows) { 65536 } else { 65537 }
    );
}
