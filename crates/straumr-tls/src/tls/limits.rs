//! Every bound the TLS engines and drivers place on what a peer may send or
//! make them hold. Each one is documented here, beside the relationships
//! between them, which are checked at compile time. Nothing under `conn/`
//! defines a `MAX_*` or `MIN_*` of its own (`brokkr.toml` checks).
//!
//! # A peer that sends nothing useful
//!
//! Three bounds stop a peer that keeps the connection busy without ever
//! producing application data, each in the unit the layer that enforces it
//! can see:
//!
//! - the drivers count transport bytes ([`MAX_QUIET_BYTES`]): they are the
//!   only layer that sees every byte, including records the engine discards
//!   without producing a message (rejected early data, change_cipher_spec),
//!   and the only one that sees large messages as large;
//! - the shared record core counts messages and empty records
//!   ([`MAX_QUIET_MESSAGES`], [`MAX_EMPTY_RECORDS`]), which bounds a peer
//!   dribbling tiny tickets or empty fragments that cost little in bytes;
//! - the TLS 1.3 engines count back-to-back `KeyUpdate`s
//!   ([`MAX_CONSECUTIVE_KEY_UPDATES`]), the one message that costs us a key
//!   schedule and may oblige us to answer.
//!
//! The tightest bound that applies wins. The assertions below keep each one
//! below the looser layer it backs up, and keep a real handshake well inside
//! all of them.

use crate::tls::codec::MAX_PLAINTEXT_FRAGMENT;

/// RFC 8446 caps TLS 1.3 tickets at seven days. The TLS 1.2 server uses
/// the same ceiling for its advertised lifetime.
pub(crate) const TICKET_LIFETIME_MAX: u32 = 7 * 24 * 60 * 60;

/// The lifetime both servers give the tickets they issue, and the age past
/// which they refuse one, unless [`Config::ticket_lifetime`] says otherwise.
///
/// [`Config::ticket_lifetime`]: crate::tls::Config::ticket_lifetime
pub(crate) const TICKET_LIFETIME_DEFAULT: u32 = 2 * 60 * 60;

/// The TLS 1.2 client retains sessions for at most one day, independent
/// of the lifetime advertised by the server.
pub(crate) const SESSION_LIFETIME_MAX_12: u32 = 24 * 60 * 60;

/// Received transport bytes a driver allows without any application data
/// coming out of them. Tickets and key updates cost the peer little and give
/// the reader nothing, so there is an end to them. Well above what any
/// handshake takes.
pub(crate) const MAX_QUIET_BYTES: usize = 1 << 20;

/// Handshake and other non-application messages the record core accepts in a
/// row without application data. Counted per message, not per fragment, so a
/// fragmented certificate counts once.
pub(crate) const MAX_QUIET_MESSAGES: u16 = 1024;

/// Consecutive zero-length records the record core accepts before failing
/// the connection.
pub(crate) const MAX_EMPTY_RECORDS: u8 = 32;

/// Decrypted application bytes the record core buffers for a reader that
/// does not collect them; past this, receiving fails with
/// `PlaintextBufferFull` until the reader catches up.
pub(crate) const MAX_PENDING_PLAINTEXT: usize = 4 * 1024 * 1024;

/// Sealed output `Connection::send` lets wait for a caller that never pops;
/// past this, sending fails with `OutputBufferFull` until the caller drains.
pub(crate) const MAX_PENDING_OUTPUT: usize = 4 * 1024 * 1024;

/// Output that may wait for the peer to take it while a driver still reads.
/// Past this it stops, since what it reads can oblige it to answer, and the
/// answers to a peer that takes nothing would pile up. The read that crosses
/// it is the last one.
pub(crate) const MAX_BLOCKED_OUTPUT: usize = 64 * 1024;

/// Flood guard on post-handshake `KeyUpdate` messages (RFC 8446 §4.6.3),
/// shared by both TLS 1.3 engines.
///
/// Each inbound `KeyUpdate` costs two HKDF-Expand-Label pairs plus an AEAD
/// key schedule, and each `update_requested` makes us emit our own reply -
/// a five-byte handshake message in a ~27-byte record - with no natural
/// backpressure if the peer never reads. A peer streaming them back to back
/// would otherwise grow our queued output without any ceiling.
///
/// The rule is a bound on the *run* of back-to-back updates, not a lifetime
/// count: a `KeyUpdate` that was the only record deprotected under the read
/// key it retires (the read sequence number is at most 1 when it is
/// processed - this also covers several `KeyUpdate`s coalesced into one
/// record) extends the run; any other record under that key - application
/// data, a ticket, an alert - resets it to zero. Once a run exceeds this
/// constant the connection is failed as `PeerFlood`. A peer that
/// rekeys on a timer over live traffic is therefore never limited, however
/// long the connection lives; only a peer sending nothing but `KeyUpdate`s,
/// sixty-five in a row, is cut off. (A legitimate peer that rekeys
/// *because* the key is nearing its per-key record cap always has traffic
/// under it.)
pub(crate) const MAX_CONSECUTIVE_KEY_UPDATES: u32 = 64;

/// Maximum bytes the handshake-message reassembly buffer is allowed to hold
/// at once. The TLS record layer caps a single record's plaintext at
/// 2¹⁴ + 256 bytes, but a handshake message may legally span many records -
/// its own 3-byte length field allows up to 2²⁴ − 1 ≈ 16 MiB. Without a
/// ceiling, a peer that streams a giant length-claim or a slow drip of
/// fragments can grow `hs_pending` without bound and pin memory.
///
/// 128 KiB comfortably covers a real-world chain (4-5 X.509 certs of a few
/// kilobytes each, a hybrid ML-KEM keyshare blob) with margin to spare, and is far below what an oversized
/// handshake message could justify.
pub(crate) const MAX_HANDSHAKE_REASSEMBLY: usize = 128 * 1024;

/// Upper bound on bytes *retained* while waiting to decide a deferred
/// connection's version (the server's first ClientHello, the client's first
/// ServerHello). A ClientHello (even with PQ key shares / ECH / large CA lists)
/// fits comfortably under this; a peer that dribbles bytes without ever
/// completing its hello is cut off with `decode_error` rather than buffered
/// unboundedly. The bound is checked after the pending bytes have been offered
/// to the engine, never before: a single large read that decides the version
/// on its own (a ServerHello followed by a big certificate chain, a ClientHello
/// followed by 0-RTT data) retains nothing and is never cut off.
pub(crate) const MAX_HS_PEEK: usize = 64 * 1024;

/// Upper bound on a HelloRetryRequest `cookie` we are willing to echo in the
/// retry ClientHello (RFC 8446 §4.2.2). The wire vector allows up to 2^16-1
/// bytes, but the cookie has to fit *inside* CH2 alongside the key shares,
/// the session ticket and - under ECH - a second, sealed copy of the whole
/// hello. A pre-auth peer that sent a 64 KiB cookie would otherwise push the
/// encoder past the `u16` extensions-block length. Real stateless-HRR cookies
/// are a transcript hash plus a little state (tens to a few hundred bytes);
/// 8 KiB is ample and keeps CH2 well inside the wire limits.
pub(crate) const MAX_HRR_COOKIE_LEN: usize = 8 * 1024;

/// Upper bound on a session ticket, both the ones the clients keep for
/// resumption and the ones the servers issue. The ticket is re-presented
/// verbatim in a later ClientHello's `pre_shared_key` identity (or TLS 1.2
/// `session_ticket` extension), whose extensions block is itself a `u16`
/// vector, so an oversized ticket is a hello nobody could encode. RFC 8446
/// puts no cap on the field; real tickets run from a few hundred bytes to a
/// couple of KiB. Larger ones are not stored, and a server whose ticket
/// would exceed this (a large client-certificate leaf recorded in it)
/// issues none: a ticket no client can present is wasted work for both.
pub(crate) const MAX_SESSION_TICKET_LEN: usize = 16 * 1024;

/// Upper bound on the number of extensions accepted in a single handshake
/// message. Real hellos carry well under 30 even with GREASE + ECH
/// extensions. The cap keeps the codec's linear duplicate scan from being
/// quadratic on attacker-controlled input (~16k minimal extensions would
/// otherwise force ~10^8 comparisons per ClientHello).
pub(crate) const MAX_EXTENSIONS: usize = 64;

/// Shortest external PSK secret [`ExternalPsk::new`] accepts, in bytes: RFC
/// 9257 §6 asks for at least 128 bits of entropy, which fewer than 16 bytes
/// cannot hold.
///
/// [`ExternalPsk::new`]: crate::tls::ExternalPsk::new
pub(crate) const MIN_EXTERNAL_PSK_LEN: usize = 16;

/// Longest external PSK secret [`ExternalPsk::new`] accepts, in bytes.
///
/// [`ExternalPsk::new`]: crate::tls::ExternalPsk::new
pub(crate) const MAX_EXTERNAL_PSK_LEN: usize = 512;

/// Longest external PSK identity (and importer context) accepted, in bytes.
/// The wire field is `opaque identity<1..2^16-1>` (RFC 8446 §4.2.11); an
/// identity is a label, not a payload, and every offered identity rides in
/// the ClientHello.
pub(crate) const MAX_EXTERNAL_PSK_IDENTITY_LEN: usize = 1024;

/// Cap on the external PSKs one ClientHello offers. Each identity rides in
/// the hello with a binder, and a server tries them in order.
pub(crate) const MAX_OFFERED_EXTERNAL_PSKS: usize = 8;

/// How many of the identities a ClientHello offers are looked at (RFC 8446
/// §4.2.11 lets the server pick any one of them, so the rest are simply not
/// candidates). Each candidate costs a ticket decryption - and, on a match,
/// a binder computation over the whole ClientHello - before the client has
/// proved anything, so the work an unauthenticated peer can demand per
/// ClientHello is bounded here rather than by how many seven-byte
/// identities fit into one.
pub(crate) const MAX_PSK_IDENTITIES: usize = 16;

/// Floor on the ciphertext-byte budget for the RFC 8446 §4.2.10 "skip
/// rejected early data" window. A client whose 0-RTT offer we decline is
/// already streaming records we cannot decrypt; we discard up to this many
/// bytes of them before treating a `bad_record_mac` as fatal again. The
/// budget is `max(config.max_early_data_size, this)` - a server that never
/// advertises early data can still be handed a ticket from a peer that did.
pub(crate) const MIN_SKIP_EARLY_DATA_BUDGET: usize = 16 * 1024;

/// Slack added to the skip budget for record framing and AEAD expansion
/// (5-byte header + content-type byte + 16-byte tag per record), so a client
/// that exactly fills `max_early_data_size` plaintext bytes is not cut off
/// mid-flight.
pub(crate) const SKIP_EARLY_DATA_OVERHEAD: usize = 4 * 1024;

/// RFC 8446 §8.2: maximum allowed deviation, in milliseconds, between the
/// client's reported ticket age and the server-side expected age before
/// 0-RTT is refused. Covers the round-trip time of the ClientHello plus the
/// one-second granularity of the ticket's embedded creation timestamp.
pub(crate) const MAX_TICKET_AGE_DEVIATION_MS: u64 = 10_000;

/// How long a binder stays in the 0-RTT replay window. RFC 8446 §8.2 admits
/// a ClientHello whose reported ticket age is within
/// [`MAX_TICKET_AGE_DEVIATION_MS`] of the server's expected age; the
/// reported age is fixed in the captured flight while the expected age
/// grows with time, so a flight first accepted with its age a full
/// deviation *ahead* of expectation stays acceptable until it is a full
/// deviation *behind* - `2 × MAX_TICKET_AGE_DEVIATION_MS` after first sight.
/// The extra second covers the one-second granularity of the ticket's
/// creation timestamp. Past that, the freshness check alone rejects the
/// replay and the entry is dead weight.
pub(crate) const REPLAY_WINDOW_RETENTION_MS: u64 = 2 * MAX_TICKET_AGE_DEVIATION_MS + 1_000;

/// Default replay-window capacity: live binders it holds before 0-RTT is
/// refused for lack of room. Sized so that saturating it costs an attacker
/// this many handshakes per [`REPLAY_WINDOW_RETENTION_MS`] (each one a full
/// binder verification on the server) while keeping the worst-case footprint
/// (one copy of each binder of at most 48 bytes, plus its expiry) around a
/// megabyte.
pub(crate) const REPLAY_WINDOW_DEFAULT_CAPACITY: usize = 16 * 1024;

/// Times an asynchronous driver loops over a transport that is always ready
/// before it yields to the executor with a self-wake, so one busy
/// connection cannot keep timers and other tasks from running.
#[cfg(any(feature = "tokio", feature = "futures-io"))]
pub(crate) const ASYNC_POLL_BUDGET: usize = 32;

/// Largest slice of caller input `Connection::feed` hands the engine at
/// once, so a large caller buffer never lands whole in the record and
/// version-selection buffers.
pub(crate) const FEED_CHUNK: usize = 32 * 1024;

/// Bytes a driver asks the transport for per read: one full plaintext
/// fragment's worth.
pub(crate) const DRIVER_READ_CHUNK: usize = MAX_PLAINTEXT_FRAGMENT;

/// Plaintext a driver accepts per write call: one record, so a slow peer
/// holds the writer back after at most one record of new output.
pub(crate) const DRIVER_WRITE_CHUNK: usize = MAX_PLAINTEXT_FRAGMENT;

/// How long one readiness poll of an asynchronous driver's signer wait
/// lasts before it looks again whether the handshake was dropped: the
/// bound on how long a cancelled handshake keeps the waiting thread and
/// its descriptor.
#[cfg(any(feature = "tokio", feature = "futures-io"))]
pub(crate) const SIGNER_WAIT_SLICE: core::time::Duration = core::time::Duration::from_millis(50);

// A whole handshake flight (several messages, each up to the reassembly cap)
// fits inside the driver's quiet budget.
const _: () = assert!(MAX_QUIET_BYTES >= 4 * MAX_HANDSHAKE_REASSEMBLY);
// The driver's byte budget binds before the core's message count whenever
// the messages are anywhere near full records.
const _: () = assert!(MAX_QUIET_BYTES < MAX_QUIET_MESSAGES as usize * MAX_PLAINTEXT_FRAGMENT);
// A run of key updates is cut off before the general message count.
const _: () = assert!(MAX_CONSECUTIVE_KEY_UPDATES < MAX_QUIET_MESSAGES as u32);
const _: () = assert!((MAX_EMPTY_RECORDS as u16) < MAX_QUIET_MESSAGES);
// The one record a writer may leave behind does not stop the reader.
const _: () = assert!(MAX_BLOCKED_OUTPUT >= 2 * DRIVER_WRITE_CHUNK);
// The version peek holds at most one ClientHello or ServerHello, which is a
// single handshake message.
const _: () = assert!(MAX_HS_PEEK <= MAX_HANDSHAKE_REASSEMBLY);
// A stored ticket and an echoed cookie both fit in one ClientHello beside
// each other.
const _: () = assert!(MAX_SESSION_TICKET_LEN + MAX_HRR_COOKIE_LEN < u16::MAX as usize);
// The TLS 1.2 client keeps sessions no longer than the TLS 1.3 ceiling.
const _: () = assert!(SESSION_LIFETIME_MAX_12 <= TICKET_LIFETIME_MAX);
// A default ticket outlives neither ceiling, so our own clients keep it.
const _: () =
    assert!(0 < TICKET_LIFETIME_DEFAULT && TICKET_LIFETIME_DEFAULT <= SESSION_LIFETIME_MAX_12);
// The replay window outlives the freshness check it backs up.
const _: () = assert!(REPLAY_WINDOW_RETENTION_MS > 2 * MAX_TICKET_AGE_DEVIATION_MS);
const _: () = assert!(SKIP_EARLY_DATA_OVERHEAD < MIN_SKIP_EARLY_DATA_BUDGET);
// Every offered external PSK identity fits in one ClientHello beside the
// others.
const _: () =
    assert!(MAX_OFFERED_EXTERNAL_PSKS * (MAX_EXTERNAL_PSK_IDENTITY_LEN + 6) < u16::MAX as usize);
const _: () = assert!(MIN_EXTERNAL_PSK_LEN <= MAX_EXTERNAL_PSK_LEN);
