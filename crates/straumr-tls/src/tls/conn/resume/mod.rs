//! Resumption policy shared by both engines of each role.
pub(super) mod client;
pub(super) mod server;
pub(super) mod ticket12;
pub(super) mod ticket13;

#[cfg(test)]
pub(crate) struct FixedClock(pub Option<u64>);

#[cfg(test)]
impl crate::tls::Clock for FixedClock {
    fn unix_seconds(&self) -> Option<u64> {
        self.0
    }
    fn monotonic(&self) -> std::time::Instant {
        std::time::Instant::now()
    }
}
