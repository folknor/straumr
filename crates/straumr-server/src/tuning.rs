//! The numbers and times of this crate that somebody has chosen: the defaults of all settings,
//! and what no setting changes. In the rest of the crate a constant that is a number or a time
//! comes from a format or a system, or is part of the gzip encoder, whose own numbers are in
//! `web/compress/`. `brokkr.toml` checks that by its form.
//!
//! What the HTTP engines go by is in `straumr-http-core`: its `Limits` and `h2::conn::Config`
//! have defaults and ranges. How often a wait looks for a reason to end, and how long a socket
//! is left alone that says it is ready and is not, are `SAMPLE` and
//! `Pacing::SOCKET` of straumr-host, and [`MAX_WAIT`] is how far ahead a timer is armed.
//!
//! Two values that are equal here have nothing to do with each other unless one is made from
//! the other.

use std::time::Duration;
#[cfg(any(feature = "web", feature = "tls"))]
use straumr_base::time::MAX_WAIT;

pub(crate) const DEFAULT_COLLECTION: crate::BodyLimit = crate::BodyLimit(1024 * 1024);

/// Total budget for connecting and accepting a Windows wake socket.
#[cfg(any(windows, test))]
pub(crate) const WAKE_SETUP: Duration = Duration::from_secs(1);

// The defaults of `TransportConfig`. Its `read_slice` is `SAMPLE`.

pub(crate) const DEFAULT_USER_TIMEOUT_FLOOR: Duration = Duration::from_secs(90);
pub(crate) const DEFAULT_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
pub(crate) const DEFAULT_LINGER_TIMEOUT: Duration =
    straumr_host::socket::DrainBudget::DEFAULT.timeout;
pub(crate) const DEFAULT_LINGER_BYTES: usize = straumr_host::socket::DrainBudget::DEFAULT.bytes;

// Those of `HeadTimeouts`, and in `ExchangeConfig::streaming`.

pub(crate) const DEFAULT_HEAD_TIMEOUT: Duration = Duration::from_secs(10);
pub(crate) const STREAMING_HEAD_TIMEOUT: Duration = Duration::from_secs(30);
pub(crate) const STREAMING_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

// Those of `Admission`.

pub(crate) const DEFAULT_MAX_CONNECTIONS: usize = 256;
pub(crate) const DEFAULT_MAX_PENDING: usize = 16;
pub(crate) const DEFAULT_ADMISSION_TIMEOUT: Duration = Duration::from_secs(5);
pub(crate) const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
pub(crate) const DEFAULT_HEAD_GRACE: Duration = Duration::from_secs(2);
pub(crate) const DEFAULT_ACCEPT_RETRY: Duration = Duration::from_millis(25);
pub(crate) const DEFAULT_DRAIN_TIMEOUT: Duration = Duration::from_secs(30);

// Shared default for callback and web servers and for `Threads`.

pub(crate) const DEFAULT_WORKER_IDLE_TIMEOUT: Duration = Duration::from_secs(10);

// Those of `blocking::Config`.

pub(crate) const DEFAULT_BODY_TIMEOUT: Duration = Duration::from_secs(30);
pub(crate) const DEFAULT_DISCONNECT_POLL: Duration = Duration::from_millis(5);

/// For a read on a connection that was taken over, and for either direction of a
/// standalone TLS stream. A web transport supplies its own write budget. It is as long as a
/// timer can be, but is a limit all the same.
#[cfg(any(feature = "web", feature = "tls"))]
pub(crate) const DEFAULT_TAKEN_OVER_TIMEOUT: Duration = MAX_WAIT;

#[cfg(any(feature = "web", feature = "tls"))]
#[derive(Clone, Copy)]
pub(crate) struct StreamTimeouts {
    pub(crate) read: straumr_base::time::Timeout,
    pub(crate) write: straumr_base::time::Timeout,
}

#[cfg(any(feature = "web", feature = "tls"))]
impl StreamTimeouts {
    #[cfg(feature = "tls")]
    pub(crate) fn standalone() -> Self {
        Self {
            read: straumr_base::time::Timeout::After(DEFAULT_TAKEN_OVER_TIMEOUT),
            write: straumr_base::time::Timeout::After(DEFAULT_TAKEN_OVER_TIMEOUT),
        }
    }

    #[cfg(feature = "web")]
    pub(crate) fn upgraded(transport: &crate::TransportConfig) -> Self {
        Self {
            read: straumr_base::time::Timeout::After(DEFAULT_TAKEN_OVER_TIMEOUT),
            write: transport.write_timeout,
        }
    }
}

#[cfg(all(test, feature = "tls"))]
#[test]
fn guide_standalone_stream_timeouts() {
    let limits = StreamTimeouts::standalone();
    assert_eq!(limits.read, straumr_base::time::Timeout::After(MAX_WAIT));
    assert_eq!(limits.write, straumr_base::time::Timeout::After(MAX_WAIT));
}

#[cfg(all(test, feature = "web"))]
#[test]
fn guide_upgraded_stream_timeouts() {
    let transport = crate::TransportConfig {
        write_timeout: straumr_base::time::Timeout::After(Duration::from_secs(17)),
        ..crate::TransportConfig::default()
    };
    let limits = StreamTimeouts::upgraded(&transport);
    assert_eq!(limits.read, straumr_base::time::Timeout::After(MAX_WAIT));
    assert_eq!(limits.write, transport.write_timeout);
}

/// The number of complete calls retained by the stub by default.
#[cfg(feature = "stub")]
pub const DEFAULT_RETAINED_CALLS: usize = 64;

// Without a setting.

/// Bytes of progress per timeout interval.
pub const PROGRESS_BYTES: usize = 16 * 1024;
/// Bytes per response block.
pub const BLOCK: usize = 16 * 1024;
/// Socket reads one disconnect probe may spend on a peer that keeps sending.
pub(crate) const PROBE_READS: usize = 16;
/// Bytes that one read takes of input that nobody wants.
pub(crate) const DISCARD_BLOCK: usize = 4096;
/// The least that a wait takes which comes to nothing, or a thread would spin. Here a wait can
/// also be over early because a stream of the application waits in shorter steps than it may.
pub(crate) const PAUSE: Duration = straumr_host::stream::transport::Pacing::LAYERED.length();
/// How soon a socket is looked at again that says it is ready and is not.
#[cfg(feature = "web")]
pub(crate) const PACE: Duration = straumr_host::stream::transport::Pacing::SOCKET.length();
/// How often the bytes that wake an accept loop are read in a row. Churn cannot delay accepting
/// or servicing connections for longer.
pub(crate) const WAKE_READS: usize = 64;
/// Bytes that one of these reads takes.
pub(crate) const WAKE_READ: usize = 64;
/// The spare ones that a server keeps of what wakes a handler that waits for its client too. Making
/// one is dear on Windows alone, and each is a descriptor or two that nobody uses.
pub(crate) const SPARE_BELLS: usize = 32;
/// How long stub shutdown may take before reporting the current wait.
#[cfg(feature = "stub")]
pub(crate) const STUB_SILENCE: Duration = Duration::from_secs(10);

#[cfg(feature = "web")]
pub(crate) mod streaming {
    /// Maximum filtered error body materialized before answering a failed upload.
    pub(crate) const SETTLED_ERROR_BYTES: usize = 1024 * 1024;

    use super::Duration;

    // The defaults of `web::Config`.

    /// With more, up to the 4 KiB that the HTTP/1.1 parser begins with, busy connections gained
    /// nothing that could be measured, and with none those of HTTP/2 lost several percent.
    pub(crate) const DEFAULT_IDLE_BUFFER_BYTES: usize = 1024;
    pub(crate) const DEFAULT_UPLOAD_TIMEOUT: Duration = Duration::from_secs(30);
    // HTTP/1 counts parser steps in the relay, successful asynchronous reads
    // in the threaded server. HTTP/2 yields after ROUNDS connection turns.
    pub(crate) const UPLOAD_EVENTS: usize = 128;
    pub(crate) const UPLOAD_READS: usize = 128;
    pub(crate) const UPLOAD_PACKET: usize = 16 * 1024;
    pub(crate) const COLLECTION_READ: usize = 16 * 1024;
    pub(crate) const READ_AHEAD: usize = 16 * 1024;
    pub(crate) const OUTBOX_MIN: usize = super::BLOCK;
    pub(crate) const WORKER_BLOCK: usize = super::BLOCK;
    #[cfg(feature = "tokio")]
    pub(crate) const SSE_PIPE: usize = 16 * 1024;
    #[cfg(feature = "h2")]
    pub(crate) const H2_READ: usize = 16 * 1024;
    #[cfg(feature = "files")]
    pub(crate) const HASH_READ: usize = 16 * 1024;
    pub(crate) const DEFAULT_SILENCE: Duration = Duration::from_secs(60);
    pub(crate) const DEFAULT_HEARTBEAT: Duration = Duration::from_secs(15);

    // Those of the two servers.

    pub(crate) use super::DEFAULT_WORKER_IDLE_TIMEOUT;
    pub(crate) const DEFAULT_POLL_RETRY: Duration = Duration::from_millis(25);
    /// For the synchronous work of an app.
    pub(crate) const DEFAULT_MAX_WORKERS: usize = 256;
    /// For the bodies of replies that belong to no app and were given no workers.
    pub(crate) const SHARED_WORKERS: usize = 256;
    /// As much as a WebSocket queues for its peer by default.
    pub(crate) const DEFAULT_SESSION_OUTPUT: usize = 32 << 20;

    // HTTP/2, without a setting.

    /// Bytes to have ready for the socket at once: four blocks, each with the header of its
    /// frame. Without room for those, the end of the last block would take a round of its own.
    #[cfg(feature = "h2")]
    pub(crate) const OUTPUT: u32 = 4 * (16 * 1024 + 9);
    #[cfg(feature = "h2")]
    const _: () = assert!(OUTPUT as usize == 4 * (super::BLOCK + crate::h2::frame::HEADER_LEN));
    /// How much is kept of the uploads that came in whole before their clients have
    /// cancelled them, for the handlers that go on. The engine has given their share
    /// of the connection's window back by then, so nothing else bounds them together.
    /// One alone is always kept: the window of its stream has bounded it.
    #[cfg(feature = "h2")]
    pub(crate) const KEPT_UPLOADS: usize = 1024 * 1024;
    /// How often one poll of the connection goes round before others get a turn.
    #[cfg(feature = "h2")]
    pub(crate) const ROUNDS: usize = 32;

    // The rest, without a setting.

    /// The first read of a head, which is all that a connection holds while it waits for one.
    pub(crate) const FIRST_READ: usize = 512;
    /// The largest buffer for replies that a thread keeps for its next connection. A block of a
    /// stream with its framing makes a vector grow to a little more than two blocks.
    pub(crate) const SPARE_BUFFER: usize = 4 * super::BLOCK;
    /// For a look at the input of a stream. Not every stream looks if it may not wait at all.
    pub(crate) const GLANCE: Duration = Duration::from_millis(1);
    /// How many empty pieces are passed over before others get a turn. A stream may
    /// have nothing else, for ever.
    pub(crate) const EMPTY_PIECES: usize = 32;
    /// How often a source is read for one block after it has given something, for as long as it
    /// has more. One that gives a byte at a time would keep all others waiting. Filters that
    /// have given nothing for so many reads are flushed.
    pub(crate) const JOINED_READS: usize = 256;
    /// How long that may take before what there is goes out. Bytes are in hand, and a source can
    /// be slow without ever saying that it has nothing.
    pub(crate) const JOINING: Duration = Duration::from_millis(1);
    /// So many waits for room in a row may come to nothing before the socket gets a pause. Part of
    /// a TLS record can go out each time, and nobody is told of that. So a few of them prove
    /// nothing.
    pub(crate) const VAIN_WAITS: u32 = 32;
    /// How many causes of an error are looked at. One of the application's may have no end of
    /// them.
    pub(crate) const DEEPEST_CAUSE: usize = 64;
    /// Connections that one wait for all of those without a thread can find ready.
    #[cfg(unix)]
    pub(crate) const READY_EVENTS: usize = 1024;
    /// The longest pause of the thread that waits for them after a panic, so that it does not
    /// panic again and again.
    pub(crate) const POLLER_PAUSE: Duration = Duration::from_millis(100);
    /// How long to wait for whoever has the lock of a path. Nobody needs it for
    /// more than a few system calls, so one that has it for longer is stuck.
    #[cfg(unix)]
    pub(crate) const PATH_LOCK_PATIENCE: Duration = Duration::from_secs(1);
    /// Between two tries for that lock.
    #[cfg(unix)]
    pub(crate) const PATH_LOCK_PAUSE: Duration = Duration::from_millis(2);
    /// Bytes of an upload that the driver gathers for a handler on another thread, if they are
    /// there, before it hands them over. Each time costs the two threads a wake each.
    pub(crate) const HANDED_OVER: usize = 64 * 1024;
}

#[cfg(any(feature = "compression", feature = "multipart"))]
pub(crate) mod application {
    // Those of `Compression`.

    #[cfg(feature = "compression")]
    pub(crate) const DEFAULT_MIN_LENGTH: u64 = 256;
    /// For replies made on the fly.
    #[cfg(feature = "compression")]
    pub(crate) const DEFAULT_ZSTD_LEVEL: i32 = 1;

    // Those of `multipart::Limits`. The whole form has a little more than its largest part, for
    // headers, boundaries and small fields.

    #[cfg(feature = "multipart")]
    pub(crate) const DEFAULT_PARTS: usize = 64;
    #[cfg(feature = "multipart")]
    pub(crate) const DEFAULT_PART_HEADER: usize = 8 * 1024;
    #[cfg(feature = "multipart")]
    pub(crate) const DEFAULT_PART: u64 = 50 << 20;
    #[cfg(feature = "multipart")]
    pub(crate) const DEFAULT_FORM: u64 = 52 << 20;
    #[cfg(feature = "multipart")]
    const _: () = assert!(DEFAULT_PART + DEFAULT_PART_HEADER as u64 <= DEFAULT_FORM);

    // Without a setting.

    /// Bytes of idle encoders that are kept by the default pool, of all kinds together. That is
    /// room for one of each at the default level, as a test sees to. One for zstd at a high level
    /// can be larger than all of it, and is not kept: its work costs far more than making it.
    #[cfg(feature = "compression")]
    pub(crate) const SPARE_ENCODERS: usize = 2 << 20;
    /// Counted for each of them on top of its buffers. It stands for what mzstd does not
    /// report, and bounds their number.
    #[cfg(feature = "compression")]
    pub(crate) const SPARE_CHARGE: usize = 32 * 1024;
    /// Bytes that one read takes of a form.
    #[cfg(feature = "multipart")]
    pub(crate) const FORM_READ: usize = 16 * 1024;
    /// Bytes of a form that are searched for a boundary at a time.
    #[cfg(feature = "multipart")]
    pub(crate) const SEARCHED: usize = 64;
}

/// Copy a small reply into the head in one operation, independently of Pace.
pub(crate) const COPY_REPLY: usize = 16 * 1024;
/// Bound eager work even for HEAD. Larger bodies stream without a size comparison.
#[cfg(feature = "compression")]
pub(crate) const EAGER_COMPRESSION: usize = 16 * 1024;

#[cfg(feature = "tls")]
pub(crate) mod certificate {
    /// Warn strictly below this fraction of the original validity.
    pub(crate) const WARNING_DIVISOR: u128 = 10;
}

#[test]
fn settings_callback_docs() {
    let listener = include_str!("blocking/listener.rs");
    assert!(listener.contains(&format!("up to {SPARE_BELLS} handlers")));
    assert_eq!(DEFAULT_WORKER_IDLE_TIMEOUT, Duration::from_secs(10));
    assert!(listener.contains("[`Config::worker_idle_timeout`]"));
    let cfg = crate::blocking::Config::default();
    assert_eq!(
        cfg.worker_idle_timeout,
        straumr_base::time::Timeout::After(DEFAULT_WORKER_IDLE_TIMEOUT)
    );
    let n = cfg.admission.max_connections;
    let mb = cfg.collection_limit.0 >> 20;
    let docs = include_str!("blocking.rs");
    assert!(docs.contains(&format!("{n} connections can each collect {mb} MiB")));
    assert!(docs.contains(&format!("for {} MiB of body data", n as u64 * mb)));
}

#[cfg(feature = "compression")]
pub(crate) const ZSTD_OUTPUT: usize = 16 * 1024;

#[cfg(all(
    test,
    feature = "web",
    feature = "tls",
    feature = "tokio",
    feature = "stub",
    feature = "multipart",
    feature = "compression"
))]
#[cfg(feature = "h2")]
mod guide;
