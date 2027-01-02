//! The settings of a session.

mod invalid;
pub use invalid::{InvalidConfig, RequiredBy, Setting, SettingFault};

use std::time::Duration;

use straumr_base::time::Clock;

use crate::limits::{self, MAX_TIMEOUT};
use crate::model::{ReadLength, WriteLength};
use crate::proto::Request;
use crate::session::LimitNegotiation;

/// A session timeout, positive and at most one day. One that ends past what the
/// clock can represent ends at its last instant.
///
/// It cannot be turned off, unlike the deadline that `set_deadline` gives a whole session,
/// which [`Timeout::Off`](straumr_base::time::Timeout::Off) removes. Each of these is the
/// budget of one wait for the other side of the protocol, and such a wait has to end by itself:
/// a server that says nothing is not told apart from one that is gone. `ssh` is given
/// [`SessionOptions::connect_timeout`] in seconds, too. The deadline is a cap over those that
/// it can shorten. Neither ends a wait for something else: for a local reader or writer that
/// blocks, for the observer of the diagnostics, or on a clock that stands still.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionTimeout(Duration);

impl SessionTimeout {
    /// Validate a configured duration.
    pub fn new(duration: Duration) -> Result<Self, InvalidConfig> {
        Self::checked(duration)
            .ok_or_else(|| InvalidConfig::new(Setting::Timeout, SettingFault::OutOfRange))
    }
    const fn checked(duration: Duration) -> Option<Self> {
        if duration.is_zero() || duration.as_nanos() > MAX_TIMEOUT.as_nanos() {
            None
        } else {
            Some(Self(duration))
        }
    }

    /// The duration to apply to this phase.
    pub fn get(self) -> Duration {
        self.0
    }
}

/// A nonzero SSH port.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Port(std::num::NonZeroU16);
impl Port {
    /// Reject port zero at construction.
    pub fn new(value: u16) -> Result<Self, InvalidConfig> {
        std::num::NonZeroU16::new(value)
            .map(Self)
            .ok_or_else(|| InvalidConfig::new(Setting::Port, SettingFault::OutOfRange))
    }
    /// The port number.
    pub fn get(self) -> u16 {
        self.0.get()
    }
}
macro_rules! transfer_setting {
    ($name:ident, $number:ty, $max:expr) => {
        /// Validated transfer setting for [`SessionOptions`].
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub struct $name($number);

        impl $name {
            /// Largest supported value.
            pub const MAX: $number = $max;

            /// Accept values from one through the maximum, inclusive.
            pub const fn new(value: $number) -> Option<Self> {
                if value > 0 && value <= Self::MAX {
                    Some(Self(value))
                } else {
                    None
                }
            }

            /// Configured upper bound.
            pub fn get(self) -> $number {
                self.0
            }
        }
    };
}

transfer_setting!(ChunkSize, u32, limits::MAX_CHUNK);
transfer_setting!(TransferWindow, usize, limits::MAX_WINDOW);

/// Ceilings of one transfer, as [`transfer_limits`](crate::Sftp::transfer_limits) gives
/// them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct TransferLimits {
    /// Bytes asked for in one read request.
    pub read_bytes: crate::model::ReadLength,
    /// Upper bound on data bytes per WRITE. The actual handle may reduce
    /// this further. Zero means no positive write fits.
    pub write_bytes: crate::model::WriteLength,
    /// Requests in flight.
    pub requests: TransferWindow,
}

/// Limits that hold for a whole session.
///
/// ```
/// use straumr_sftp::{ChunkSize, SessionOptions, TransferWindow};
/// use std::time::Duration;
/// let options = SessionOptions::default();
/// assert!(options.clock.is_none());
/// assert_eq!(options.connect_timeout.get(), Duration::from_secs(30));
/// assert_eq!(options.idle_timeout.get(), Duration::from_secs(60));
/// assert_eq!(options.shutdown_timeout.get(), Duration::from_secs(5));
/// assert_eq!(options.last_words_timeout.get(), Duration::from_secs(2));
/// assert_eq!(options.chunk_size.get(), 32_768);
/// assert_eq!(options.window.get(), 64);
/// assert_eq!(options.max_entries.get(), 1_000_000);
/// assert_eq!(options.max_listing_bytes.get(), 256 * 1024 * 1024);
/// assert!(ChunkSize::new(0).is_none());
/// assert!(ChunkSize::new(ChunkSize::MAX).is_some());
/// assert!(ChunkSize::new(ChunkSize::MAX + 1).is_none());
/// assert!(TransferWindow::new(0).is_none());
/// assert!(TransferWindow::new(513).is_none());
/// ```
#[derive(Clone)]
pub struct SessionOptions {
    /// The clock that every limit of the session is measured and waited for on.
    /// With `None`, the default, it is the driver's own: the system's, or that of
    /// the Tokio runtime in which connecting begins.
    ///
    /// A blocking session needs a clock whose sleeps end while its thread waits.
    /// That of a Tokio runtime does so only if another thread runs the runtime.
    ///
    /// `ssh` uses real time for its network timeout derived from `connect_timeout`.
    /// A blocking reader or writer cannot be interrupted by this clock.
    /// Tokio uses runtime timers to poll for child exit on every platform
    /// and to retry stderr reads on Windows. Pausing runtime time can delay
    /// those polls even while the session clock advances.
    pub clock: Option<straumr_base::Shared<dyn Clock>>,
    /// Where the random part of a temporary name comes from, for an atomic upload.
    /// Defaults to the system's [`straumr_base::entropy::OsRng`].
    pub entropy: straumr_base::entropy::SharedEntropy,
    /// Time allowed from the call until the session can be used. It covers
    /// the network connection, the key exchange and the login. Starting the
    /// process counts too but cannot be interrupted. Must be positive and at
    /// most one day.
    /// Defaults to 30 seconds.
    pub connect_timeout: SessionTimeout,
    /// How long to wait without progress once connected. Progress is a complete
    /// reply or output accepted by the transport. A server that sends a reply
    /// one byte at a time makes none. Time spent in a local source or sink is free, and
    /// so is time between operations. An operation whose future is dropped has
    /// used up what it waited.
    /// Defaults to 60 seconds.
    pub idle_timeout: SessionTimeout,
    /// Time allowed to flush output and wait for the peer during close.
    /// Defaults to 5 seconds.
    pub shutdown_timeout: SessionTimeout,
    /// During SSH shutdown this caps the wait after channel EOF.
    /// Time allowed to collect process status and stderr after a pipe closes. Of
    /// stderr that went to a file of yours there is nothing to collect.
    /// Defaults to 2 seconds.
    pub last_words_timeout: SessionTimeout,
    /// Bytes per read and write request.
    /// Defaults to 32 KiB. The maximum is [`ChunkSize::MAX`]. Each direction falls
    /// back to a ceiling of 32 KiB without a reported limit. Server limits
    /// can lower it further. See [`transfer_limits`](crate::Sftp::transfer_limits).
    pub chunk_size: ChunkSize,
    /// Limit on in-flight reads or writes per transfer. Defaults to 64,
    /// maximum 512. Reads of unknown length start with one request.
    pub window: TransferWindow,
    /// How many entries one directory listing may have. Defaults to 1,000,000.
    /// The scan allows two extra entries for `.` and `..` across all replies.
    pub max_entries: crate::model::EntryLimit,
    /// Byte budget per listing, default 256 MiB. Counts returned entry
    /// structures, filenames, extended attribute records and their names
    /// and data. Excludes spare capacity and allocator overhead.
    pub max_listing_bytes: crate::model::ListingBytes,
}

impl std::fmt::Debug for SessionOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionOptions")
            .field("connect_timeout", &self.connect_timeout)
            .field("idle_timeout", &self.idle_timeout)
            .field("shutdown_timeout", &self.shutdown_timeout)
            .field("last_words_timeout", &self.last_words_timeout)
            .field("chunk_size", &self.chunk_size)
            .field("window", &self.window)
            .field("max_entries", &self.max_entries)
            .field("max_listing_bytes", &self.max_listing_bytes)
            .finish_non_exhaustive()
    }
}

impl Default for SessionOptions {
    fn default() -> Self {
        Self {
            clock: None,
            entropy: straumr_base::entropy::SharedEntropy::default(),
            connect_timeout: SessionTimeout(limits::CONNECT),
            idle_timeout: SessionTimeout(limits::IDLE),
            shutdown_timeout: SessionTimeout(limits::SHUTDOWN),
            last_words_timeout: SessionTimeout(limits::LAST_WORDS),
            chunk_size: ChunkSize(limits::DEFAULT_CHUNK),
            window: TransferWindow(limits::DEFAULT_WINDOW),
            max_entries: crate::model::EntryLimit::new(limits::DEFAULT_MAX_ENTRIES),
            max_listing_bytes: crate::model::ListingBytes::new(limits::LISTING_BYTES),
        }
    }
}

impl TransferLimits {
    /// What holds with these options after the server has said this of its limits.
    pub(crate) fn of(negotiated: &LimitNegotiation, options: &SessionOptions) -> Self {
        let limits = negotiated.reported();
        let bound = |n: Option<u64>| {
            u32::try_from(n.unwrap_or(u64::from(limits::UNSTATED_LIMIT)))
                .unwrap_or(u32::MAX)
                .min(options.chunk_size.get())
        };
        Self {
            read_bytes: ReadLength::new(bound(limits.read.map(|n| n.get().get()))),
            write_bytes: WriteLength::new(
                Request::write_room(limits.packet_budget(), 0)
                    .min(bound(limits.write.map(|n| n.get().get())) as usize),
            ),
            requests: options.window,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The constants are put into the types without a check.
    #[test]
    fn the_defaults_are_valid() {
        let options = SessionOptions::default();
        for timeout in [
            options.connect_timeout,
            options.idle_timeout,
            options.shutdown_timeout,
            options.last_words_timeout,
        ] {
            assert_eq!(SessionTimeout::checked(timeout.get()), Some(timeout));
        }
        assert_eq!(
            ChunkSize::new(options.chunk_size.get()),
            Some(options.chunk_size)
        );
        assert_eq!(
            TransferWindow::new(options.window.get()),
            Some(options.window)
        );
    }

    #[test]
    fn a_timeout_is_positive_and_at_most_a_day() {
        let tick = Duration::from_nanos(1);
        let day = MAX_TIMEOUT;
        for valid in [tick, day] {
            assert_eq!(SessionTimeout::new(valid).unwrap().get(), valid);
        }
        for invalid in [Duration::ZERO, day + tick, Duration::MAX] {
            assert!(matches!(
                SessionTimeout::new(invalid),
                Err(error) if error.setting() == Setting::Timeout
                    && error.fault() == SettingFault::OutOfRange
            ));
        }
    }
}
