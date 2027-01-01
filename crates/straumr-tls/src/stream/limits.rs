//! Driver budgets, polling and worker lifetimes.
use crate::tls::limits::{
    MAX_FRAGMENT, MAX_PENDING_PLAINTEXT, MAX_PLAINTEXT_FRAGMENT, MAX_QUIET_BYTES, RECORD_HEADER_LEN,
};
use core::{num::NonZeroU32, time::Duration};
/// Bytes a driver asks the transport for per read. There is room for the longest record, so that
/// one which is there as a whole can come in one read and need no longer buffer than itself.
pub(crate) const DRIVER_READ_CHUNK: usize = RECORD_HEADER_LEN + MAX_FRAGMENT;

/// Maximum plaintext bytes accepted per driver write after draining prior output.
/// The peer's record size limit can split this chunk across many records.
pub(crate) const DRIVER_WRITE_CHUNK: usize = MAX_PLAINTEXT_FRAGMENT;

/// Wire bytes a session may have been fed before a driver that waits for a
/// signer stops listening to the peer meanwhile. A TLS 1.3 server may send
/// application data by then, which nobody can take yet. The transport holds
/// back the rest, and so an end of the peer behind it is not heard. The total of the
/// session counts, so it holds for one that was fed before a driver had it. What
/// is read during the wait is not charged to [`MAX_QUIET_BYTES`]: how much the
/// rest of the handshake may take must not depend on how long the signer took. A client whose
/// server has shown a chain near [`crate::tls::limits::MAX_CERTIFICATE_MESSAGE`] does not listen at all.
pub(crate) const SIGNER_LISTEN_BYTES: usize = 512 * 1024;

/// How long a driver first waits before it asks again a signer that has no readiness to wait
/// for. The waits grow by [`SIGNER_PAUSE_PART`].
pub(crate) const SIGNER_FIRST_PAUSE: Duration = Duration::from_micros(50);

/// The longest of these waits.
pub(crate) const SIGNER_LONGEST_PAUSE: Duration = Duration::from_millis(10);

/// Each of these waits is longer than the one before by an eighth. Every handshake pays for how
/// late a signature is found, which this keeps to an eighth of the time that the signer took,
/// and 50 microseconds. Where they double it is up to the whole of that time. The price is
/// more questions: about nine and not six while a signer works for a millisecond.
pub(crate) const SIGNER_PAUSE_PART: NonZeroU32 = NonZeroU32::new(8).unwrap();

#[cfg(any(feature = "tokio", feature = "futures-io"))]
pub(crate) use asynchronous::*;
#[cfg(any(feature = "tokio", feature = "futures-io"))]
mod asynchronous {
    use core::time::Duration;
    /// Reads on an open connection.
    pub(crate) const READS: usize = 32;
    /// Handshake transitions, including waits for a signer.
    pub(crate) const STEPS: usize = 32;
    /// Successful writes, even when each takes only a single byte.
    pub(crate) const WRITES: usize = 32;
    /// Immediate retries per direction in an open poll or handshake step.
    pub(crate) const RETRIES: usize = 32;
    /// Consecutive deferred polls while searching for the peer's last input.
    pub(crate) const LOSS_POLLS: usize = 32;
    /// The threads of the process for verifiers that block, waited for or not, and for waits
    /// for the descriptor of a signer, with their wakes and the threads without work. It bounds
    /// the damage if every check hangs at the same moment and all the handshakes are given up
    /// together. It is not to be met in good times, since whoever comes next is refused and does
    /// not queue: a verifier that makes a handshake of its own would wait for a place that only it
    /// can free.
    pub(crate) const CREW_THREADS: usize = 1024;

    /// So many of [`CREW_THREADS`] are kept for checks, and as many for signer waits, so that a
    /// device that stalls leaves room to verify peers and a verifier that hangs leaves room to
    /// wait for signatures. Either can have all the others: a server with a slow device has a
    /// wait for each handshake, and nothing else for these threads to do.
    pub(crate) const GUARANTEED_THREADS: usize = 64;

    /// With this many of them at work for handshakes that were given up, no other begins, which
    /// ends a row of attempts much sooner. More can come of those that have begun, up to all
    /// that are not kept for signer waits.
    pub(crate) const ABANDONED_VERIFIER_THREADS: usize = 64;

    /// After a refusal for a worker limit that was told, how long the next ones are
    /// only counted.
    pub(crate) const WORKER_REFUSALS_QUIET: Duration = Duration::from_secs(60);

    /// Keep only a small reserve after a burst of handshakes.
    pub(crate) const CREW_IDLE: usize = 32;

    /// How long a thread that has verified a peer or waited for a signer stays for more work
    /// before it ends.
    pub(crate) const IDLE_THREAD: Duration = Duration::from_secs(5);
    // Checks that nobody waits for are refused before all the threads are taken by them.
    const _: () = {
        assert!(GUARANTEED_THREADS > 0);
        assert!(2 * GUARANTEED_THREADS <= CREW_THREADS);
        assert!(ABANDONED_VERIFIER_THREADS < CREW_THREADS - GUARANTEED_THREADS);
    };
}
// All that can be read before a handshake is done fits into the engine.
const _: () = assert!(
    SIGNER_LISTEN_BYTES + DRIVER_READ_CHUNK + MAX_QUIET_BYTES.max() < MAX_PENDING_PLAINTEXT.max()
);
#[test]
fn guide_signer() {
    use std::time::Duration;
    use straumr_test_support::guide::{GUIDE, contains_in};
    let handbook = include_str!("../../HANDSHAKE.md");
    assert_eq!(SIGNER_LISTEN_BYTES % 1024, 0);
    contains_in(
        handbook,
        "While an external signer works",
        &format!("{} KiB, since", SIGNER_LISTEN_BYTES / 1024),
    );
    let mut signer = crate::SignerPause::default();
    let longest = SIGNER_LONGEST_PAUSE;
    let mut expected = SIGNER_FIRST_PAUSE;
    while expected < longest {
        assert_eq!(signer.pause(), expected);
        expected += expected / SIGNER_PAUSE_PART.get();
    }
    assert_eq!(signer.pause(), longest);
    assert_eq!(signer.pause(), longest);
    let first = SIGNER_FIRST_PAUSE.as_micros();
    let last = longest.as_millis();
    let part = SIGNER_PAUSE_PART.get();
    contains_in(
        GUIDE,
        "| Signer polling |",
        &format!(
            "| Signer polling | {first} µs to {last} ms | Without a descriptor the driver waits {first} µs before asking again. Each pause grows by 1/{part} up to {last} ms. |"
        ),
    );
    let _ = crate::tls::Readiness::wait_timeout as fn(&crate::tls::Readiness, Duration) -> _;
    contains_in(
        GUIDE,
        "On a blocking transport",
        "`Readiness::wait_timeout(straumr_base::time::Timeout::Off)` waits indefinitely for the signer.",
    );
}
