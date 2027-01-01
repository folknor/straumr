//! The `Sec-WebSocket-Key` of an opening request (RFC 6455 section 4.1) and its answer.

use std::fmt;

use straumr_base::base64;
use straumr_base::entropy::{EntropyError, EntropySource};
use straumr_crypto::hash::{Digest, Sha1};

pub(crate) type Nonce = [u8; 16];
#[derive(PartialEq, Eq)]
pub(crate) struct EncodedNonce([u8; size_of::<Nonce>().div_ceil(3) * 4]);

/// The GUID RFC 6455 section 1.3 appends to the client's key.
const GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// A `Sec-WebSocket-Accept` value: base64 of
/// `SHA-1(key || "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")`, always 28 ASCII
/// characters.
///
/// # Examples
///
/// ```
/// let accept = straumr_ws::accept_key(b"dGhlIHNhbXBsZSBub25jZQ==");
/// assert_eq!(accept.as_str(), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="); // RFC 6455 section 1.3
/// ```
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct AcceptKey([u8; 28]);

impl AcceptKey {
    /// The value as text.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(straumr_ws::accept_key(b"x").as_str().len(), 28);
    /// ```
    #[must_use]
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(&self.0).expect("Base64 is ASCII")
    }

    /// The value as bytes.
    ///
    /// # Examples
    ///
    /// ```
    /// assert_eq!(straumr_ws::accept_key(b"x").as_bytes().len(), 28);
    /// ```
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for AcceptKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AcceptKey(..)")
    }
}

impl fmt::Display for AcceptKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Computes the `Sec-WebSocket-Accept` value for a client's
/// `Sec-WebSocket-Key`. Validation of the key is
/// [`ServerHandshake`](crate::ServerHandshake)'s job; this is the bare computation.
///
/// # Examples
///
/// ```
/// assert_eq!(
///     straumr_ws::accept_key(b"dGhlIHNhbXBsZSBub25jZQ==").as_str(),
///     "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=",
/// );
/// ```
#[must_use]
pub fn accept_key(key: &[u8]) -> AcceptKey {
    let mut h = Sha1::new();
    h.update(key);
    h.update(GUID);
    let digest = h.finalize();
    AcceptKey(base64::encode_array(&digest))
}

impl EncodedNonce {
    pub(crate) fn new(nonce: Nonce) -> Self {
        Self(base64::encode_array(&nonce))
    }
    pub(crate) fn parse(key: &[u8]) -> Option<Self> {
        let encoded = Self(key.try_into().ok()?);
        let mut bytes = 0_usize;
        base64::decode(key.iter().copied(), |_| bytes += 1).ok()?;
        (bytes == size_of::<Nonce>()).then_some(encoded)
    }
    pub(crate) fn bytes(&self) -> &[u8] {
        &self.0
    }
}

pub(crate) fn opening_nonce(source: &dyn EntropySource) -> Result<Nonce, EntropyError> {
    let mut nonce = Nonce::default();
    crate::reports::draw(source, &mut nonce)?;
    Ok(nonce)
}
