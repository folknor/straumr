//! Driver budgets grouped by the component that spends them.
pub(crate) mod pool {
    /// How long an idle connection beyond [`IdlePool::max_per_host`](crate::IdlePool::max_per_host)
    /// is there for the next burst of requests. Without this each burst dials for all but those few,
    /// however close it comes behind the last.
    pub(crate) const EXCESS_TIME: std::time::Duration = std::time::Duration::from_secs(1);
    /// How long the scheduler holds ready work for a caller that is not polled.
    /// A completed dial can wait through several such turns up to [`HANDOVER_TIME`].
    pub(crate) const OFFER_TIME: std::time::Duration = std::time::Duration::from_millis(50);
    /// How long a dial that its caller did not see to the end is there for the next one. Nobody
    /// looks after the connection meanwhile. Each caller that is not polled either costs it an
    /// [`OFFER_TIME`].
    pub(crate) const HANDOVER_TIME: std::time::Duration = std::time::Duration::from_secs(1);
    /// The paths of one origin whose route is remembered, and the longest of them. The route of any
    /// other is asked for with each request.
    pub(crate) const KNOWN_PATHS: usize = 256;
    pub(crate) const KNOWN_PATH_BYTES: usize = 1024;
}
pub(crate) mod session {
    // One poll's worth of work also bounds the interval between deadline
    // checks when a transport repeatedly yields partway through a poll.
    pub(crate) const PUMP_STEPS_PER_POLL: usize = 32;
    /// The time that a connection has to close its transport, and before that to tell the
    /// peer why it failed if it did. In that case it reads meanwhile, but no more than
    /// this, so that the system does not throw the reason away with a reset.
    pub(crate) const FAREWELL_TIME: std::time::Duration = std::time::Duration::from_secs(1);
    pub(crate) const FAREWELL_BYTES: usize = 1024 * 1024;

    pub(crate) const SHUTDOWN_STEPS: usize = 32;
}
