/// Bound the queue and the total work added to one synchronous key log
/// call, even if each write queues another line.
pub(super) const KEY_LOG_BATCH_EXTRA: usize = 64;
/// Interrupted writes retried per line, including a recovery separator.
pub(super) const KEY_LOG_RETRIES: usize = 8;
