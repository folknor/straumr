//! The handshake transcript hash (RFC 8446 §4.4.1).
//!
//! `Transcript-Hash(M1, ..., Mn) = Hash(M1 || ... || Mn)` over the handshake
//! messages exactly as they appear on the wire. The hash function is fixed by
//! the negotiated cipher suite, which is unknown while the first `ClientHello`
//! is processed, so the raw bytes are buffered and the hash is taken on demand.
//! Before the suite is known there is no hash to ask for: that is
//! `Transcript<()>`, and [`with_alg`](Transcript::with_alg) turns it into the other.
//!
//! Buffering (rather than streaming into a live hasher) also makes the
//! HelloRetryRequest transcript rewrite - replacing `ClientHello1` with a
//! synthetic `message_hash` message ([`replace_with_message_hash`]) - a simple
//! in-place edit.
//!
//! It belongs to the state of a handshake and goes with it. The messages behind that are
//! in no hash, and nothing keeps them.
//!
//! [`replace_with_message_hash`]: Transcript::replace_with_message_hash

use super::schedule::{HashAlg, TranscriptHash};
use alloc::vec::Vec;

/// Accumulates handshake-message bytes and yields `Transcript-Hash` on demand.
pub(crate) struct Transcript<A = HashAlg> {
    alg: A,
    buf: Vec<u8>,
}

impl Transcript<()> {
    /// A new, empty transcript with no hash chosen yet.
    pub(crate) fn new() -> Self {
        Transcript {
            alg: (),
            buf: Vec::new(),
        }
    }

    /// Fixes the hash function once the cipher suite is negotiated.
    pub(crate) fn with_alg(self, alg: HashAlg) -> Transcript {
        Transcript { alg, buf: self.buf }
    }
}

impl<A> Transcript<A> {
    /// Appends one handshake message's wire bytes (header included).
    pub(crate) fn update(&mut self, message: &[u8]) {
        self.buf.extend_from_slice(message);
    }

    /// Returns the buffered handshake-message bytes (in wire order). Used by
    /// the TLS 1.2 `CertificateVerify` path, which signs the raw transcript
    /// (RFC 5246 §7.4.8) - the signer hashes the bytes internally.
    pub(crate) fn buffered_bytes(&self) -> &[u8] {
        &self.buf
    }
}

impl Transcript {
    /// `Transcript-Hash` of everything accumulated so far.
    pub(crate) fn current_hash(&self) -> TranscriptHash {
        self.hash_with(&[])
    }

    /// What [`current_hash`](Self::current_hash) would be if `message` came next, for one
    /// that may never be sent.
    pub(crate) fn hash_with(&self, message: &[u8]) -> TranscriptHash {
        self.alg.hash_two(&self.buf, message)
    }

    /// Rewrites the transcript for HelloRetryRequest: the buffered
    /// `ClientHello1` is replaced by a synthetic `message_hash` handshake
    /// message `[254, 0, 0, Hash.length] || Hash(ClientHello1)` (RFC 8446
    /// §4.4.1).
    pub(crate) fn replace_with_message_hash(&mut self) {
        let h = self.alg.hash(&self.buf);
        self.buf = crate::tls::codec::message_hash(h.as_slice());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use straumr_crypto::hash::{Digest, Sha256};

    #[test]
    fn hash_matches_concatenation() {
        let mut t = Transcript::new();
        t.update(b"hello ");
        let mut t = t.with_alg(HashAlg::Sha256);
        t.update(b"world");
        assert_eq!(
            t.current_hash().as_slice(),
            Sha256::digest(b"hello world").as_ref()
        );
    }

    /// Looking ahead gives the hash that the message would lead to, and changes nothing.
    #[test]
    fn a_message_is_hashed_before_it_is_sent() {
        for alg in [HashAlg::Sha256, HashAlg::Sha384] {
            let mut t = Transcript::new().with_alg(alg);
            t.update(&[7; 1000]);
            let before = t.current_hash();
            for message in [&[][..], b"world", &[9; 5000]] {
                let ahead = t.hash_with(message);
                assert_eq!(t.current_hash().as_slice(), before.as_slice());
                let mut then = Transcript::new().with_alg(alg);
                then.update(&[7; 1000]);
                then.update(message);
                assert_eq!(ahead.as_slice(), then.current_hash().as_slice());
            }
        }
    }

    #[test]
    fn message_hash_rewrite() {
        use straumr_crypto::hash::Sha384;
        let mut wide = Transcript::new().with_alg(HashAlg::Sha384);
        wide.update(b"client hello 1");
        wide.replace_with_message_hash();
        let mut expected = alloc::vec![254u8, 0, 0, 48];
        expected.extend_from_slice(Sha384::digest(b"client hello 1").as_ref());
        assert_eq!(
            wide.current_hash().as_slice(),
            Sha384::digest(&expected).as_ref()
        );
        let mut t = Transcript::new().with_alg(HashAlg::Sha256);
        t.update(b"client hello 1");
        let inner = Sha256::digest(b"client hello 1");
        t.replace_with_message_hash();

        // The rewritten buffer's hash equals Hash(254||00 00 20||Hash(CH1)).
        let mut expected = alloc::vec![254u8, 0, 0, 32];
        expected.extend_from_slice(inner.as_ref());
        assert_eq!(
            t.current_hash().as_slice(),
            Sha256::digest(&expected).as_ref()
        );
    }
}
