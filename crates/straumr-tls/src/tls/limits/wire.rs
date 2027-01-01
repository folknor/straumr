//! Wire sizes shared by the codec and the lower layer that checks bounds.
/// Maximum legacy session ID length in both Hello messages.
pub(crate) const SESSION_ID_BYTES: usize = 32;
/// Content type, legacy version and fragment length.
pub(crate) const RECORD_HEADER_LEN: usize = 5;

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
