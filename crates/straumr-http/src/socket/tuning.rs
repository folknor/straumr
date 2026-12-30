//! Shared defaults for socket users and high-level clients.
use std::{num::NonZeroUsize, time::Duration};

pub use straumr_time::tcp::DEFAULT_TCP_KEEPALIVE;
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_ATTEMPT_DELAY: Duration = Duration::from_millis(250);
pub(crate) const DEFAULT_LOOKUPS: usize = 16;

/// Per running service queue and per shared load, independent of worker capacity.
pub(crate) const WAITERS: usize = 1024;
/// Addresses retained per resolution.
pub(super) use straumr_time::dns::MAX_ADDRESSES as ANSWERS;
/// Concurrent attempts per dial.
pub(super) const LIVE: usize = 8;
/// New attempts per poll, including immediate failures.
pub(super) const STARTS: usize = 8;

/// How often an interrupted read is made again at once. After that it is left to the next
/// poll, so that timers have their turn.
#[cfg(all(unix, feature = "blocking"))]
pub(crate) const READS: usize = 16;

/// How many sockets are tried for one address before an unusable port is a
/// failure.
pub(super) const PORT_TRIES: NonZeroUsize = NonZeroUsize::new(3).unwrap();

/// How many loads there can be at a time in the process. Nothing ends one that hangs, and a
/// program can make a policy for each of its clients. If all of them hang, others wait.
pub(crate) const LOADS: usize = 16;

/// Wake Windows polling after enqueuing a wait, see reactor::Rearm.
#[cfg(feature = "blocking")]
pub(super) const REARM: Duration = Duration::from_millis(1);

/// One scheduling turn for gate admission, dial help, waiting for room
/// and accepting a stream offer. Keeping these equal lets each layer give
/// a stalled caller the same chance before another caller takes over.
/// A completed dial can wait through several such turns up to [`HANDOVER_TIME`].
#[cfg(feature = "high-level-client")]
pub(crate) const OFFER_TIME: std::time::Duration = std::time::Duration::from_millis(50);
/// How long a dial that its caller did not see to the end is there for the next one. Nobody
/// looks after the connection meanwhile. Each caller that is not polled either costs it an
/// [`OFFER_TIME`].
#[cfg(feature = "high-level-client")]
pub(crate) const HANDOVER_TIME: std::time::Duration = std::time::Duration::from_secs(1);
/// The paths of one origin whose route is remembered, and the longest of them. The route of any
/// other is asked for with each request.
#[cfg(feature = "high-level-client")]
pub(crate) const KNOWN_PATHS: usize = 256;
#[cfg(feature = "high-level-client")]
pub(crate) const KNOWN_PATH_BYTES: usize = 1024;

// One poll's worth of work also bounds the interval between deadline
// checks when a transport repeatedly yields partway through a poll.
#[cfg(feature = "high-level-client")]
pub(crate) const PUMP_STEPS_PER_POLL: usize = 32;
/// The time that a connection has to close its transport, and before that to tell the
/// peer why it failed if it did. In that case it reads meanwhile, but no more than
/// this, so that the system does not throw the reason away with a reset.
#[cfg(feature = "high-level-client")]
pub(crate) const FAREWELL_TIME: std::time::Duration = std::time::Duration::from_secs(1);
#[cfg(feature = "high-level-client")]
pub(crate) const FAREWELL_BYTES: usize = 1024 * 1024;

#[cfg(feature = "high-level-client")]
pub(crate) const SHUTDOWN_STEPS: usize = 32;
