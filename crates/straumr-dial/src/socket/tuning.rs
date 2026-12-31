//! Defaults and bounds of lookups, dials and loads of roots.
use std::{num::NonZeroUsize, time::Duration};

pub use straumr_host::tcp::DEFAULT_TCP_KEEPALIVE;
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_ATTEMPT_DELAY: Duration = Duration::from_millis(250);
pub(crate) const DEFAULT_LOOKUPS: usize = 16;

/// Per running service queue and per shared load, independent of worker capacity.
pub(crate) const WAITERS: usize = 1024;
/// Addresses retained per resolution.
pub(super) use straumr_host::dns::MAX_ADDRESSES as ANSWERS;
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

#[test]
fn the_guide_of_the_client_has_the_bounds_of_loads() {
    let guide = include_str!("../../../straumr-http/README.md");
    for claim in [
        format!("and {LOADS} loads"),
        format!("all {LOADS} loads hang"),
    ] {
        straumr_test_support::guide::contains_once(guide, &claim);
    }
}
