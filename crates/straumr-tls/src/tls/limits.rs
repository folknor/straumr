//! Every bound the TLS engines and drivers place on what a peer may send or
//! make them hold, and every number and time that they go by. Each one is documented here,
//! beside the relationships between them, which are checked at compile time. In the rest of
//! `tls/` and in `stream/` a constant that is a number or a time is part of a wire format
//! (`brokkr.toml` checks). What a certificate may hold and what a path may cost is for
//! `straumr-pki` to say, and with it the number of certificates in a message,
//! `straumr_pki::MAX_CERTIFICATE_ENTRIES`.
//!
//! # A peer that sends nothing useful
//!
//! Three bounds stop a peer that keeps the connection busy without ever
//! producing application data, each in the unit the layer that enforces it
//! can see:
//!
//! - the drivers count transport bytes ([`MAX_QUIET_BYTES`]): they are the
//!   only layer that sees every byte, including records the engine discards
//!   without producing a message (declined early data, change_cipher_spec),
//!   and the only one that sees large messages as large;
//! - the shared record core counts messages and empty records
//!   ([`MAX_QUIET_MESSAGES`], [`MAX_EMPTY_RECORDS`]), which bounds a peer
//!   dribbling tiny tickets or empty fragments that cost little in bytes;
//! - the TLS 1.3 engines count back-to-back `KeyUpdate`s
//!   ([`MAX_CONSECUTIVE_KEY_UPDATES`]), the one message that costs us a key
//!   schedule and may oblige us to answer.
//!
//! # What can be set
//!
//! One bound alone: how long the Certificate message of the peer may be
//! ([`certificate_message`]). A peer that means well can have a longer one than the default, with
//! post-quantum certificates and what is stapled to each, and nobody can work around that. No such
//! peer is known for the others:
//!
//! - those above stop a peer that has no use for the connection;
//! - the ClientHello, what a client keeps until it knows the version, the number of extensions and
//!   the cookie of a retry are far above what any peer needs, and bound the work before anybody is
//!   authenticated or, for the cookie, keep room in our own hello;
//! - plaintext and output that wait are up to the caller, who can take them;
//! - early data is always declined;
//! - the threads for verifiers belong to the process, and no configuration owns them.
//!
//! A number that is public can also be set wrongly against the others. So none is there for
//! tests alone.
//!
//! # How they relate
//!
//! The tightest bound that applies wins. The assertions below keep each one
//! below the looser layer it backs up, and keep a real handshake well inside
//! all of them.

use crate::tls::error::{Error, TlsLimit};

mod sizes;
pub use sizes::{
    CertificateMessageLimit, InvalidCertificateMessageLimit, InvalidRecordSizeLimit,
    RecordSizeLimit,
};
pub(crate) use sizes::{PeerLimit, RecordLimits};
pub(crate) mod loopback {
    //! The dates of a certificate that is made on the spot.
    const DAY: u64 = 86400;
    /// For a peer whose clock is behind.
    pub(crate) const BACKDATE: u64 = DAY;
    pub(crate) const LIFETIME: u64 = 365 * DAY;
}
pub(crate) mod scheduling {
    //! Driver budgets, polling and worker lifetimes.
    use crate::tls::limits::{MAX_FRAGMENT, MAX_PLAINTEXT_FRAGMENT, RECORD_HEADER_LEN};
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

    /// Maximum plaintext bytes accepted per driver write after draining prior output.
    /// The peer's record size limit can split this chunk across many records.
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

    /// The threads of the process for verifiers that block, waited for or not, and for waits
    /// for the descriptor of a signer, with their wakes and the threads without work. It bounds
    /// the damage if every check hangs at the same moment and all the handshakes are given up
    /// together. It is not to be met in good times, since whoever comes next is refused and does
    /// not queue: a verifier that makes a handshake of its own would wait for a place that only it
    /// can free.
    #[cfg(any(feature = "tokio", feature = "futures-io"))]
    pub(crate) const CREW_THREADS: usize = 1024;

    /// So many of [`CREW_THREADS`] are kept for checks, and as many for signer waits, so that a
    /// device that stalls leaves room to verify peers and a verifier that hangs leaves room to
    /// wait for signatures. Either can have all the others: a server with a slow device has a
    /// wait for each handshake, and nothing else for these threads to do.
    #[cfg(any(feature = "tokio", feature = "futures-io"))]
    pub(crate) const GUARANTEED_THREADS: usize = 64;

    /// With this many of them at work for handshakes that were given up, no other begins, which
    /// ends a row of attempts much sooner. More can come of those that have begun, up to all
    /// that are not kept for signer waits.
    #[cfg(any(feature = "tokio", feature = "futures-io"))]
    pub(crate) const ABANDONED_VERIFIER_THREADS: usize = 64;

    /// After a refusal for a worker limit that was told, how long the next ones are
    /// only counted.
    #[cfg(any(feature = "tokio", feature = "futures-io"))]
    pub(crate) const WORKER_REFUSALS_QUIET: Duration = Duration::from_secs(60);

    /// Keep only a small reserve after a burst of handshakes.
    #[cfg(any(feature = "tokio", feature = "futures-io"))]
    pub(crate) const CREW_IDLE: usize = 32;

    /// How long a thread that has verified a peer or waited for a signer stays for more work
    /// before it ends.
    #[cfg(any(feature = "tokio", feature = "futures-io"))]
    pub(crate) const IDLE_THREAD: Duration = Duration::from_secs(5);
}
/// Maximum legacy session ID length in both Hello messages.
pub(crate) const SESSION_ID_BYTES: usize = 32;
use core::ops::Sub;
use scheduling::*;

use straumr_crypto::cipher::AeadAlgorithm;

/// The most of something, and the name that a refusal over it has. The two are joined here
/// alone: a site asks one of the checks and passes on what it says. None of them counts
/// anything, so whether an attempt that was refused is counted is up to the caller.
///
/// `T` is an unsigned integer. [`check_add`](Self::check_add) relies on that.
#[derive(Clone, Copy)]
pub(crate) struct Bound<T> {
    max: T,
    limit: TlsLimit,
}

impl<T: Copy + PartialOrd> Bound<T> {
    const fn new(max: T, limit: TlsLimit) -> Self {
        Self { max, limit }
    }

    pub(crate) const fn max(&self) -> T {
        self.max
    }

    fn accept(&self, fits: bool) -> Result<(), Error> {
        if fits {
            Ok(())
        } else {
            Err(Error::Limit(self.limit))
        }
    }

    /// Refuses more than the maximum.
    pub(crate) fn check(&self, amount: T) -> Result<(), Error> {
        self.accept(amount <= self.max)
    }

    /// Whether one more may follow the `used` ones. It adds nothing, so it is right for a
    /// maximum that `T` cannot go beyond.
    pub(crate) fn check_next(&self, used: T) -> Result<(), Error> {
        self.accept(used < self.max)
    }

    /// Whether `more` may follow the `used` ones. No sum is made that could overflow.
    pub(crate) fn check_add(&self, used: T, more: T) -> Result<(), Error>
    where
        T: Sub<Output = T>,
    {
        self.accept(used <= self.max && more <= self.max - used)
    }
}

/// The records that a write key may protect, which its AEAD decides.
pub(crate) const fn write_key_records(max: u64) -> Bound<u64> {
    Bound::new(max, TlsLimit::WriteKeyRecords(max))
}

/// The most full-size records that one AES-GCM key may protect: 2^24.5 (RFC 8446 §5.5, and
/// RFC 9325 §4.4 for TLS 1.2). It is counted in TLS records, so it is no fact about the cipher,
/// whose own cap for a message is orders of magnitude above a record.
pub(crate) const MAX_AES_GCM_WRITE_RECORDS: Bound<u64> = write_key_records(23_726_566);

/// ChaCha20-Poly1305 has no limit below the sequence number, which wraps first (RFC 8446
/// §5.5).
pub(crate) const MAX_CHACHA20_WRITE_RECORDS: Bound<u64> = write_key_records(u64::MAX);

/// Write-side record count at which the TLS 1.3 engines initiate a `KeyUpdate`.
///
/// This is a rekey *cadence*, the same for every suite, not a safety bound: that is
/// [`write_records_per_key`]. A `KeyUpdate` is cheap, so
/// rotating well before it costs nothing. It is not derived from the
/// ceiling, which would move ChaCha20-Poly1305's rotation out to sequence
/// exhaustion.
pub(crate) const KEY_UPDATE_SOFT_LIMIT: u64 = (1 << 23) - (1 << 16);

/// Read-side ceiling on the record sequence number. RFC 8446 §5.5 bounds
/// what a *sender* may protect under one key (it is the sender's plaintext
/// the AES-GCM confidentiality bound protects, and the sender's job to
/// rekey); the receiver's only hard requirement is §5.3's "the sequence
/// number MUST NOT wrap". Enforcing the sender's cap on the read side used
/// to fail the connection after 2²³ inbound records against peers that never
/// initiate `KeyUpdate` on their own (OpenSSL, Go), which a long-lived bulk
/// transfer reaches in a few GiB of small records.
pub(crate) const MAX_READ_KEY_RECORDS: Bound<u64> = Bound::new(u64::MAX, TlsLimit::ReadKeyRecords);

/// Content type, legacy version and fragment length.
pub(crate) const RECORD_HEADER_LEN: usize = 5;

/// HKDF limits the number of blocks independently of the negotiated digest.
pub(super) const EXPORTER_BLOCKS: usize = {
    use straumr_crypto::{
        hash::{Digest, Sha256},
        kdf::Prk,
    };
    Prk::<Sha256>::MAX_OUTPUT_LEN / Sha256::OUTPUT_LEN
};

/// RFC 8446 §7.1 counts this prefix in the one-octet label length.
pub(super) const TLS13_LABEL_PREFIX: &[u8] = b"tls13 ";
/// Space left for the caller's label after the prefix.
pub(super) const EXPORTER_LABEL_BYTES: usize = u8::MAX as usize - TLS13_LABEL_PREFIX.len();

/// Maximum plaintext fragment length: `2^14` (RFC 5246 §6.2.1 / RFC 8446
/// §5.1). A sender whose message is longer - a certificate chain of several
/// post-quantum certificates easily is - MUST split it across records; the
/// record layer never carries more plaintext than this in one record.
pub(crate) const MAX_PLAINTEXT_FRAGMENT: usize = 1 << 14;

/// Maximum ciphertext fragment length (`2^14 + 256`, the TLS 1.3
/// ciphertext cap, RFC 8446 §5.2). Also the bound applied to TLS 1.2 AEAD
/// records: their expansion is at most 24 bytes (RFC 5288 §3), so the
/// tighter cap costs nothing and rejects garbage sooner.
pub(crate) const MAX_FRAGMENT: usize = MAX_PLAINTEXT_FRAGMENT + 256;

/// The least `record_size_limit` that may be sent (RFC 8449 §4).
pub(crate) const MIN_RECORD_SIZE_LIMIT: u16 = 64;

/// The largest `record_size_limit` a TLS 1.3 endpoint may send: the 2^14
/// plaintext ceiling plus the inner content-type byte (RFC 8449 §4).
#[expect(
    clippy::cast_possible_truncation,
    reason = "the assertion checks it at compile time"
)]
pub(crate) const MAX_RECORD_SIZE_LIMIT: u16 = {
    let limit = MAX_PLAINTEXT_FRAGMENT + 1;
    assert!(limit <= u16::MAX as usize);
    limit as u16
};

/// Bound the queue and the total work added to one synchronous key log
/// call, even if each write queues another line.
pub(super) const KEY_LOG_BATCH_EXTRA: usize = 64;
/// Interrupted writes retried per line, including a recovery separator.
pub(super) const KEY_LOG_RETRIES: usize = 8;

/// Received transport bytes a driver allows without any application data
/// coming out of them. Tickets and key updates cost the peer little and give
/// the reader nothing, so there is an end to them. Well above what any
/// handshake takes.
pub(crate) const MAX_QUIET_BYTES: Bound<usize> = Bound::new(1 << 20, TlsLimit::QuietBytes);

/// Handshake and other non-application messages the record core accepts in a
/// row without application data. Counted per message, not per fragment, so a
/// fragmented certificate counts once. A `KeyUpdate` that answers a request of
/// ours does not count.
pub(crate) const MAX_QUIET_MESSAGES: Bound<u16> = Bound::new(1024, TlsLimit::QuietMessages);

/// Zero-length application records the record core accepts before failing the
/// connection. One with data or a fragment of a handshake message starts the count again,
/// an alert does not.
pub(crate) const MAX_EMPTY_RECORDS: Bound<u8> = Bound::new(32, TlsLimit::EmptyApplicationRecords);

/// Decrypted application bytes the record core buffers for a reader.
/// Exceeding this ends the connection on feed.
pub(crate) const MAX_PENDING_PLAINTEXT: Bound<usize> =
    Bound::new(4 * 1024 * 1024, TlsLimit::UnreadPlaintext);

/// Limit on sealed bytes when `Connection::send` adds to a nonempty
/// queue. Draining the queue allows a single larger write. It is no [`Bound`], since
/// nothing is over then: `OutputBufferFull` asks for the same call again.
pub(crate) const MAX_PENDING_OUTPUT: usize = 4 * 1024 * 1024;

/// Flood guard on post-handshake `KeyUpdate` messages (RFC 8446 §4.6.3),
/// shared by both TLS 1.3 engines.
///
/// Each inbound `KeyUpdate` costs two HKDF-Expand-Label pairs plus an AEAD
/// key schedule. They cost no output worth a limit: we answer at most once,
/// and once more for each application record we send.
///
/// The rule is a bound on the *run* of back-to-back updates, not a lifetime
/// count: a `KeyUpdate` that was the only record deprotected under the read
/// key it retires (the read sequence number is at most 1 when it is
/// processed) extends the run; any other record under that key - application
/// data, a ticket, an alert - resets it to zero. Once a run exceeds this
/// constant the connection is failed. A peer that
/// rekeys on a timer over live traffic is therefore never limited, however
/// long the connection lives; only a peer sending nothing but `KeyUpdate`s,
/// sixty-five in a row, is cut off. One that hides them from this count, by
/// splitting each over two records for instance, is cut off by
/// [`MAX_QUIET_MESSAGES`]. (A legitimate peer that rekeys
/// *because* the key is nearing its per-key record cap always has traffic
/// under it.)
pub(crate) const MAX_CONSECUTIVE_KEY_UPDATES: Bound<u32> =
    Bound::new(64, TlsLimit::ConsecutiveKeyUpdates);

/// The updates one side may send in the life of a connection (RFC 9846
/// §4.7.3). Only the sender keeps to it.
pub(crate) const MAX_SENT_KEY_UPDATES: Bound<u64> =
    Bound::new((1 << 48) - 1, TlsLimit::SentKeyUpdates);

/// Any handshake message that has no limit of its own, with its four-byte header. Its 3-byte
/// length field allows up to 2²⁴ − 1 ≈ 16 MiB, and most hold no more than one or two lists of
/// 2^16-1 bytes. The exception is the `CertificateStatus` of TLS 1.2, with one OCSP response.
///
/// It is what a message says of itself that counts, so one that is too long is refused at its
/// header. Of what waits to be complete there is never more than one message that was accepted so,
/// and the record that brought its last bytes.
pub(crate) const MAX_HANDSHAKE_MESSAGE: Bound<usize> =
    Bound::new(128 * 1024, TlsLimit::HandshakeMessage);

/// The Certificate message of the peer, with its header, where one is due and no other limit is
/// configured. A public chain takes a few KiB. In TLS 1.3 each certificate can have an OCSP
/// response with it, and the leaf a CRL.
pub(crate) const DEFAULT_CERTIFICATE_MESSAGE: usize = 128 * 1024;

/// The least that can be configured for it. A message without a certificate always fits.
pub(crate) const MIN_CERTIFICATE_MESSAGE: usize = 1024;

/// The most that can be configured for it. The certificates of a peer may have as much together
/// (the PKI chain and entry limits), which the framing and the staples keep them below.
pub(crate) const MAX_CERTIFICATE_MESSAGE: usize = 512 * 1024;

/// The bound that a [`CertificateMessageLimit`](super::CertificateMessageLimit) stands for.
pub(crate) const fn certificate_message(max: usize) -> Bound<usize> {
    Bound::new(max, TlsLimit::CertificateMessage(max))
}

/// ClientHello including its four-byte handshake header, in every engine.
pub(crate) const MAX_CLIENT_HELLO: Bound<usize> = Bound::new(64 * 1024, TlsLimit::ClientHello);

/// A client offering both versions counts wire bytes while awaiting ServerHello, record
/// headers and passed-over alerts included.
/// Offer the bytes to the engine first: a large read may already decide the
/// version and include the rest of the server flight.
pub(crate) const MAX_VERSION_SELECTION: Bound<usize> =
    Bound::new(64 * 1024, TlsLimit::VersionSelection);

/// Upper bound on the body of a HelloRetryRequest `cookie` extension, the length of the
/// cookie included, that we are willing to echo in the retry ClientHello (RFC 8446 §4.2.2). The wire vector allows up to 2^16-1
/// bytes, but the cookie has to fit *inside* CH2 alongside the key shares. A
/// pre-auth peer that sent a 64 KiB cookie would otherwise push the
/// encoder past the `u16` extensions-block length. Real stateless-HRR cookies
/// are a transcript hash plus a little state (tens to a few hundred bytes);
/// 8 KiB is ample and keeps CH2 well inside the wire limits.
pub(crate) const MAX_HRR_COOKIE_LEN: Bound<usize> = Bound::new(8 * 1024, TlsLimit::RetryCookie);

/// Leave room for the retry cookie and the other ClientHello extensions.
pub(crate) const MAX_ALPN_BYTES: usize = u16::MAX as usize - MAX_HRR_COOKIE_LEN.max() - 8 * 1024;
// An extension has 16 bits for its length, and the list in it two bytes for its own. The offer is
// encoded without another check, so whoever raises the budget above that is told here.
const _: () = assert!(MAX_ALPN_BYTES <= u16::MAX as usize - 2);

/// Upper bound on the number of extensions accepted in a single list, of which a
/// TLS 1.3 Certificate has one for each entry. Real hellos carry well under 30 even with GREASE + ECH
/// extensions. The cap keeps the codec's linear duplicate scan from being
/// quadratic on attacker-controlled input (~16k minimal extensions would
/// otherwise force ~10^8 comparisons per ClientHello).
pub(crate) const MAX_EXTENSIONS: Bound<usize> = Bound::new(64, TlsLimit::Extensions);

/// The least bytes a PSK binder may have, `PskBinderEntry<32..255>` (RFC 8446
/// §4.2.11). Which length fits the hash of a PSK is for a server that uses one.
pub(crate) const MIN_PSK_BINDER: usize = 32;

/// Independent of the peer parser. Allow longer local paths and alternatives,
/// but bound both the parse table and the expensive signature checks.
pub(crate) const MAX_OWN_CERTIFICATES: usize = 256;

/// The most of our own chain that a `Certificate` message can hold: a 24-bit length, less some
/// room for what may be stapled. A peer may take far less.
pub(crate) const MAX_OWN_CHAIN: usize = (1 << 24) - (1 << 17);

/// What a TLS 1.3 server skips of the early data it declined before a record
/// that cannot be opened is fatal again (RFC 8446 §4.2.10), counted in whole
/// records with their headers. Our own servers issue no tickets, so a client
/// only does this with one it got elsewhere under the same name, typically
/// good for 16384 bytes of data. Twice that has room for them even in the
/// smallest records `record_size_limit` allows, 63 bytes with 22 around them.
pub(crate) const REJECTED_EARLY_DATA_BUDGET: usize = 32 * 1024;

/// Largest slice of caller input `Connection::feed` hands the engine at
/// once, so a large caller buffer never lands whole in the record and
/// version-selection buffers.
pub(crate) const FEED_CHUNK: usize = 32 * 1024;

/// The write budget shared by TLS 1.2 and 1.3 for one traffic key.
pub(crate) const fn write_records_per_key(algorithm: AeadAlgorithm) -> Bound<u64> {
    match algorithm {
        AeadAlgorithm::Aes128Gcm | AeadAlgorithm::Aes256Gcm => MAX_AES_GCM_WRITE_RECORDS,
        AeadAlgorithm::ChaCha20Poly1305 => MAX_CHACHA20_WRITE_RECORDS,
    }
}

// An update comes before the key is used up, whatever the suite.
const _: () = {
    let mut algorithms = AeadAlgorithm::ALL;
    assert!(0 < KEY_UPDATE_SOFT_LIMIT);
    while let [aead, rest @ ..] = algorithms {
        assert!(KEY_UPDATE_SOFT_LIMIT < write_records_per_key(*aead).max());
        algorithms = rest;
    }
};
// Checks that nobody waits for are refused before all the threads are taken by them.
#[cfg(any(feature = "tokio", feature = "futures-io"))]
const _: () = {
    assert!(GUARANTEED_THREADS > 0);
    assert!(2 * GUARANTEED_THREADS <= CREW_THREADS);
    assert!(ABANDONED_VERIFIER_THREADS < CREW_THREADS - GUARANTEED_THREADS);
};
// A whole handshake flight (several messages, each up to the cap)
// fits inside the driver's quiet budget.
const _: () = assert!(MAX_QUIET_BYTES.max() >= 4 * MAX_HANDSHAKE_MESSAGE.max());
pub(crate) const fn protected_fragment(bytes: usize) -> usize {
    bytes + 1 + straumr_crypto::cipher::AeadTag::LEN
}

pub(crate) const fn unpadded_wire(bytes: usize) -> usize {
    RECORD_HEADER_LEN + protected_fragment(bytes)
}

const fn wire(bytes: usize, fragment: usize) -> usize {
    bytes + bytes.div_ceil(fragment) * unpadded_wire(0)
}

// Count full, unpadded TLS 1.3 records, with a final partial record per message.
// At the normal fragment size the largest Certificate and two other maximum-length
// messages fit. At the smallest record_size_limit the Certificate still leaves
// twice the general message limit in wire bytes, including any further framing.
const _: () = {
    let other = MAX_HANDSHAKE_MESSAGE.max();
    let normal = wire(MAX_CERTIFICATE_MESSAGE, MAX_PLAINTEXT_FRAGMENT);
    assert!(normal + 2 * wire(other, MAX_PLAINTEXT_FRAGMENT) < MAX_QUIET_BYTES.max());
    let small = wire(MAX_CERTIFICATE_MESSAGE, MIN_RECORD_SIZE_LIMIT as usize - 1);
    assert!(small + 2 * other < MAX_QUIET_BYTES.max());
};
const _: () = assert!(MIN_CERTIFICATE_MESSAGE < DEFAULT_CERTIFICATE_MESSAGE);
const _: () = assert!(DEFAULT_CERTIFICATE_MESSAGE < MAX_CERTIFICATE_MESSAGE);
// The driver's byte budget binds before the core's message count whenever
// the messages are anywhere near full records.
const _: () =
    assert!(MAX_QUIET_BYTES.max() < MAX_QUIET_MESSAGES.max() as usize * MAX_PLAINTEXT_FRAGMENT);
// All that can be read before a handshake is done fits into the engine.
const _: () = assert!(
    SIGNER_LISTEN_BYTES + DRIVER_READ_CHUNK + MAX_QUIET_BYTES.max() < MAX_PENDING_PLAINTEXT.max()
);
// A run of key updates is cut off before the general message count.
const _: () = assert!(MAX_CONSECUTIVE_KEY_UPDATES.max() < MAX_QUIET_MESSAGES.max() as u32);
const _: () = assert!((MAX_EMPTY_RECORDS.max() as u16) < MAX_QUIET_MESSAGES.max());
// A ClientHello has the tighter limit, and a client that waits for its version gives up on a
// ServerHello that is longer than what it keeps.
const _: () = assert!(MAX_CLIENT_HELLO.max() <= MAX_HANDSHAKE_MESSAGE.max());
const _: () = assert!(MAX_VERSION_SELECTION.max() <= MAX_HANDSHAKE_MESSAGE.max());
// The limit on the certificates of a peer together can refuse nothing that came in a Certificate
// message, whatever is configured, and by default that on each of them cannot either: they are
// parts of it. A chain that was not received in a handshake, or that a platform has put together,
// can still go over both.
const _: () = assert!(MAX_CERTIFICATE_MESSAGE <= straumr_pki::MAX_CHAIN_BYTES);
const _: () = assert!(DEFAULT_CERTIFICATE_MESSAGE <= straumr_pki::MAX_CERTIFICATE_BYTES);
// An echoed cookie fits in one ClientHello.
const _: () = assert!(MAX_HRR_COOKIE_LEN.max() < u16::MAX as usize);
// Representative ticket allowance, independent of the plaintext record limit.
const _: () = {
    const ALLOWANCE: usize = 16384;
    assert!(REJECTED_EARLY_DATA_BUDGET > wire(ALLOWANCE, MIN_RECORD_SIZE_LIMIT as usize - 1));
};

#[test]
fn published_limits_match_the_engines() {
    use alloc::format;

    let readme = include_str!("../../README.md");
    assert_eq!(MAX_QUIET_BYTES.max() % (1024 * 1024), 0);
    let quiet = MAX_QUIET_BYTES.max() / (1024 * 1024);
    assert!(readme.contains(&format!("{quiet} MiB without")));

    let handbook = include_str!("../../HANDSHAKE.md");
    for (bytes, suffix) in [
        (SIGNER_LISTEN_BYTES, ", since"),
        (REJECTED_EARLY_DATA_BUDGET, ", record headers"),
        (MAX_CLIENT_HELLO.max(), " ClientHello"),
        (MAX_HANDSHAKE_MESSAGE.max(), " for any other message"),
        (DEFAULT_CERTIFICATE_MESSAGE, " for the Certificate"),
        (MAX_CERTIFICATE_MESSAGE, " at most"),
    ] {
        assert_eq!(bytes % 1024, 0);
        assert!(handbook.contains(&format!("{} KiB{suffix}", bytes / 1024)));
    }
    let certificates = straumr_pki::MAX_CERTIFICATE_ENTRIES;
    assert!(handbook.contains(&format!("{certificates} certificates")));
    assert!(handbook.contains(&format!(
        "{} empty application records without",
        MAX_EMPTY_RECORDS.max()
    )));
    let events = MAX_QUIET_MESSAGES.max();
    assert!(handbook.contains(&format!("{},{:03}-event", events / 1000, events % 1000)));
    assert!(handbook.contains(&format!("{} key", MAX_CONSECUTIVE_KEY_UPDATES.max())));

    let connection = include_str!("connection/mod.rs");
    let errors = include_str!("error.rs");
    let output = format!("{} MiB", MAX_PENDING_OUTPUT / (1024 * 1024));
    let plaintext = format!("{} MiB", MAX_PENDING_PLAINTEXT.max() / (1024 * 1024));
    assert_eq!(MAX_PENDING_OUTPUT % (1024 * 1024), 0);
    assert_eq!(MAX_PENDING_PLAINTEXT.max() % (1024 * 1024), 0);
    assert!(handbook.contains(&format!("queue past {output}")));
    assert!(handbook.contains(&format!("{plaintext} of plaintext")));
    assert!(
        format!("{}", TlsLimit::UnreadPlaintext)
            .contains(&format!("{} bytes", MAX_PENDING_PLAINTEXT.max()))
    );
    assert!(errors.contains(&format!("queue past {output}")));
    assert!(connection.contains(&format!("queue past {output}")));
    assert!(connection.contains(&format!(
        "{} updates",
        MAX_CONSECUTIVE_KEY_UPDATES.max() + 1
    )));
    let hello = MAX_CLIENT_HELLO.max() / 1024;
    let peek = include_str!("peek.rs");
    assert!(peek.contains(&format!("header exceeds {hello} KiB")));
    assert!(peek.contains(&format!("more than {} extensions", MAX_EXTENSIONS.max())));
    // The longest buffer without a complete hello, by the rules of `Opening`: alerts, a byte
    // of the hello in each record, and a last record without its end. It is just short of this.
    let wire = usize::from(events) * (RECORD_HEADER_LEN + 2)
        + MAX_CLIENT_HELLO.max() * (RECORD_HEADER_LEN + 1)
        + MAX_PLAINTEXT_FRAGMENT;
    assert_eq!(wire % 1024, 0);
    assert!(peek.contains(&format!("{} KiB or more", wire / 1024)));
    assert!(handbook.contains(&format!("can approach {} KiB", wire / 1024)));
    let identity = include_str!("identity.rs");
    assert!(identity.contains(&format!("{certificates} certificates")));
    assert!(identity.contains(&format!("{} KiB", DEFAULT_CERTIFICATE_MESSAGE / 1024)));
    let config = include_str!("config.rs");
    let (least, most) = (
        MIN_CERTIFICATE_MESSAGE / 1024,
        MAX_CERTIFICATE_MESSAGE / 1024,
    );
    assert!(include_str!("limits/sizes.rs").contains(&format!("from {least} KiB to {most} KiB")));
    let default = DEFAULT_CERTIFICATE_MESSAGE / 1024;
    assert!(config.contains(&format!("{default} KiB unless")));
    for source in [
        config,
        include_str!("config/error.rs"),
        include_str!("config/alpn.rs"),
    ] {
        assert!(source.contains(&format!("{MAX_ALPN_BYTES} bytes")));
    }
}

#[test]
fn a_bound_takes_its_maximum_and_no_more() {
    let over = Err(Error::Limit(TlsLimit::EmptyApplicationRecords));
    for max in [0, 7, u8::MAX - 1, u8::MAX] {
        let bound = Bound::new(max, TlsLimit::EmptyApplicationRecords);
        assert_eq!(bound.max(), max);
        let expected = |fits| if fits { Ok(()) } else { over.clone() };
        for used in 0..=u8::MAX {
            assert_eq!(bound.check(used), expected(used <= max));
            assert_eq!(bound.check_next(used), expected(used < max));
            for more in 0..=u8::MAX {
                let fits = u16::from(used) + u16::from(more) <= u16::from(max);
                assert_eq!(
                    bound.check_add(used, more),
                    expected(fits),
                    "{used} {more} {max}"
                );
            }
        }
    }
}

#[test]
fn guide_signer() {
    use std::time::Duration;
    use straumr_test_support::guide::{GUIDE, contains_once};
    let mut signer = crate::SignerPause::default();
    let longest = SIGNER_LONGEST_PAUSE;
    let mut expected = SIGNER_FIRST_PAUSE;
    while expected < longest {
        assert_eq!(signer.pause(), expected);
        expected += expected / SIGNER_PAUSE_PART.get();
    }
    assert_eq!(signer.pause(), longest);
    assert_eq!(signer.pause(), longest);
    let first = SIGNER_FIRST_PAUSE.as_micros();
    let last = longest.as_millis();
    let part = SIGNER_PAUSE_PART.get();
    contains_once(
        GUIDE,
        &format!(
            "| Signer polling | {first} µs to {last} ms | Without a descriptor the driver waits {first} µs before asking again. Each pause grows by 1/{part} up to {last} ms. |"
        ),
    );
    let _ = crate::tls::Readiness::wait_timeout as fn(&crate::tls::Readiness, Duration) -> _;
    contains_once(
        GUIDE,
        "`Readiness::wait_timeout(straumr_base::time::Timeout::Off)` waits indefinitely for the signer.",
    );
}
