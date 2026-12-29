//! Driver budgets, polling and worker lifetimes.
use super::{MAX_FRAGMENT, MAX_PLAINTEXT_FRAGMENT, RECORD_HEADER_LEN};
use core::{num::NonZeroU32, time::Duration};
/// Reads on an open connection.
#[cfg(any(feature = "tokio", feature = "futures-io"))]
pub(crate) const READS: usize = 32;
/// Handshake transitions, including waits for a signer.
#[cfg(any(feature = "tokio", feature = "futures-io"))]
pub(crate) const STEPS: usize = 32;
/// Successful writes, even when each takes only a single byte.
#[cfg(any(feature = "tokio", feature = "futures-io"))]
pub(crate) const WRITES: usize = 32;
/// Immediate retries per direction in an open poll or handshake step.
#[cfg(any(feature = "tokio", feature = "futures-io"))]
pub(crate) const RETRIES: usize = 32;
/// Consecutive deferred polls while searching for the peer's last input.
#[cfg(any(feature = "tokio", feature = "futures-io"))]
pub(crate) const LOSS_POLLS: usize = 32;
/// Bytes a driver asks the transport for per read. There is room for the longest record, so that
/// one which is there as a whole can come in one read and need no longer buffer than itself.
pub(crate) const DRIVER_READ_CHUNK: usize = RECORD_HEADER_LEN + MAX_FRAGMENT;

/// Plaintext a driver accepts per write call: one record, so a slow peer
/// holds the writer back after at most one record of new output.
pub(crate) const DRIVER_WRITE_CHUNK: usize = MAX_PLAINTEXT_FRAGMENT;

/// Wire bytes a session may have been fed before a driver that waits for a
/// signer stops listening to the peer meanwhile. A TLS 1.3 server may send
/// application data by then, which nobody can take yet. The transport holds
/// back the rest, and so an end of the peer behind it is not heard. The total of the
/// session counts, so it holds for one that was fed before a driver had it. What
/// is read during the wait is not charged to [`super::MAX_QUIET_BYTES`]: how much the
/// rest of the handshake may take must not depend on how long the signer took. A client whose
/// server has shown a chain near [`super::MAX_CERTIFICATE_MESSAGE`] does not listen at all.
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

/// The threads of the process that may be at work for verifiers that block, waited for or
/// not. It bounds the damage if every check hangs at the same moment and all the
/// handshakes are given up together. It is not to be met in good times, since whoever comes
/// next is refused and does not queue: a verifier that makes a handshake of its own would
/// wait for a place that only it can free.
#[cfg(any(feature = "tokio", feature = "futures-io"))]
pub(crate) const VERIFIER_THREADS: usize = 1024;

/// With this many of them at work for handshakes that were given up, no other begins, which
/// ends a row of attempts much sooner. More can come of those that have begun, up to
/// [`VERIFIER_THREADS`].
#[cfg(any(feature = "tokio", feature = "futures-io"))]
pub(crate) const ABANDONED_VERIFIER_THREADS: usize = 64;

/// After a refusal for one of these two limits that was told, how long the next ones are
/// only counted.
#[cfg(any(feature = "tokio", feature = "futures-io"))]
pub(crate) const VERIFIER_REFUSALS_QUIET: Duration = Duration::from_secs(60);

/// Includes signer waits, callbacks and idle threads as well as verifiers.
#[cfg(any(feature = "tokio", feature = "futures-io"))]
pub(crate) const CREW_THREADS: usize = 1024;
/// Keep only a small reserve after a burst of handshakes.
#[cfg(any(feature = "tokio", feature = "futures-io"))]
pub(crate) const CREW_IDLE: usize = 32;

/// How long a thread that has verified a peer or waited for a signer stays for more work
/// before it ends.
#[cfg(any(feature = "tokio", feature = "futures-io"))]
pub(crate) const IDLE_THREAD: Duration = Duration::from_secs(5);
