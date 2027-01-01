use std::time::Duration;

/// How much more of a peer is read, and thrown away, by a server that has written its last
/// answer and not read everything that the peer sends. A socket that is closed with bytes
/// unread resets, and the peer may lose the answer over it. The driver counts both down
/// itself, and knows when there is anything to wait for.
#[derive(Debug, Clone, Copy)]
pub struct DrainBudget {
    pub timeout: Duration,
    pub bytes: usize,
}
impl DrainBudget {
    /// What the servers of HTTP and WebSocket begin with.
    pub const DEFAULT: Self = Self {
        timeout: crate::tuning::DRAIN_TIME,
        bytes: crate::tuning::DRAIN_BYTES,
    };
}
