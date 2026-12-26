//! The handshake transcript hash (RFC 8446 §4.4.1).
//!
//! `Transcript-Hash(M1, ..., Mn) = Hash(M1 || ... || Mn)` over the handshake
//! messages exactly as they appear on the wire. The hash function is fixed by
//! the negotiated cipher suite, which is unknown while the first `ClientHello`
//! is processed, so the raw bytes are buffered and the hash is taken on demand
//! once [`set_alg`](Transcript::set_alg) selects the hash.
//!
//! Buffering (rather than streaming into a live hasher) also makes the
//! HelloRetryRequest transcript rewrite - replacing `ClientHello1` with a
//! synthetic `message_hash` message ([`replace_with_message_hash`]) - a simple
//! in-place edit.
//!
//! [`replace_with_message_hash`]: Transcript::replace_with_message_hash

use super::schedule::{HashAlg, Secret};
use crate::tls::Error;
use alloc::vec::Vec;

/// Accumulates handshake-message bytes and yields `Transcript-Hash` on demand.
pub(crate) struct Transcript {
    alg: Option<HashAlg>,
    buf: Vec<u8>,
    /// Set once the handshake completes: further [`update`](Self::update)
    /// calls are ignored. See [`seal`](Self::seal).
    sealed: bool,
}

impl Transcript {
    /// A new, empty transcript with no hash chosen yet.
    pub(crate) fn new() -> Self {
        Transcript {
            alg: None,
            buf: Vec::new(),
            sealed: false,
        }
    }

    /// Closes the transcript once the handshake is complete: the accumulated
    /// bytes are released and every subsequent [`update`](Self::update) is a
    /// no-op.
    ///
    /// Post-handshake handshake messages - `KeyUpdate` (RFC 8446 §4.6.3) and
    /// `NewSessionTicket` (§4.6.1) - are not inputs to any transcript hash
    /// this implementation computes: the last one needed covers the peer's
    /// Finished, at the `Connected` transition. Continuing to buffer them would let a peer
    /// grow our heap for the life of the connection (five bytes per inbound
    /// `KeyUpdate`, never reclaimed) with no ceiling and no backpressure.
    ///
    /// A sealed transcript's [`current_hash`](Self::current_hash) is
    /// meaningless; the state machines only seal at the point where no
    /// further transcript hash is needed.
    pub(crate) fn seal(&mut self) {
        self.sealed = true;
        self.buf = Vec::new();
    }

    /// The number of handshake bytes currently buffered.
    #[cfg(test)]
    pub(crate) fn buffered_len(&self) -> usize {
        self.buf.len()
    }

    /// Fixes the hash function once the cipher suite is negotiated.
    pub(crate) fn set_alg(&mut self, alg: HashAlg) {
        self.alg = Some(alg);
    }

    /// Appends one handshake message's wire bytes (header included). A no-op
    /// once the transcript has been [`seal`](Self::seal)ed.
    pub(crate) fn update(&mut self, message: &[u8]) {
        if self.sealed {
            return;
        }
        self.buf.extend_from_slice(message);
    }

    /// Returns the buffered handshake-message bytes (in wire order). Used by
    /// the TLS 1.2 `CertificateVerify` path, which signs the raw transcript
    /// (RFC 5246 §7.4.8) - the signer hashes the bytes internally.
    pub(crate) fn buffered_bytes(&self) -> &[u8] {
        &self.buf
    }

    /// `Transcript-Hash` of everything accumulated so far.
    pub(crate) fn current_hash(&self) -> Result<Secret, Error> {
        self.hash_with(&[])
    }

    /// What [`current_hash`](Self::current_hash) would be if `message` came next, for one
    /// that may never be sent.
    pub(crate) fn hash_with(&self, message: &[u8]) -> Result<Secret, Error> {
        let alg = self.alg.ok_or(Error::InappropriateState)?;
        Ok(alg.hash_two(&self.buf, message))
    }

    /// Rewrites the transcript for HelloRetryRequest: the buffered
    /// `ClientHello1` is replaced by a synthetic `message_hash` handshake
    /// message `[254, 0, 0, Hash.length] || Hash(ClientHello1)` (RFC 8446
    /// §4.4.1).
    pub(crate) fn replace_with_message_hash(&mut self) -> Result<(), Error> {
        let alg = self.alg.ok_or(Error::InappropriateState)?;
        let h = alg.hash(&self.buf);
        let mut synthetic = Vec::with_capacity(4 + h.as_slice().len());
        synthetic.push(254); // message_hash
        synthetic.extend_from_slice(&[0, 0]);
        synthetic.push(u8::try_from(h.as_slice().len()).map_err(|_| Error::InappropriateState)?);
        synthetic.extend_from_slice(h.as_slice());
        self.buf = synthetic;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use straumr_crypto::hash::{Digest, Sha256};

    #[test]
    fn unselected_hash_is_a_state_error() {
        let mut t = Transcript::new();
        assert!(matches!(t.current_hash(), Err(Error::InappropriateState)));
        assert!(matches!(t.hash_with(b"x"), Err(Error::InappropriateState)));
        assert!(matches!(
            t.replace_with_message_hash(),
            Err(Error::InappropriateState)
        ));
    }

    #[test]
    fn hash_matches_concatenation() {
        let mut t = Transcript::new();
        t.set_alg(HashAlg::Sha256);
        t.update(b"hello ");
        t.update(b"world");
        assert_eq!(
            t.current_hash().unwrap().as_slice(),
            Sha256::digest(b"hello world").as_ref()
        );
    }

    /// Looking ahead gives the hash that the message would lead to, and changes nothing.
    #[test]
    fn a_message_is_hashed_before_it_is_sent() {
        for alg in [HashAlg::Sha256, HashAlg::Sha384] {
            let mut t = Transcript::new();
            t.set_alg(alg);
            t.update(&[7; 1000]);
            let before = t.current_hash().unwrap();
            for message in [&[][..], b"world", &[9; 5000]] {
                let ahead = t.hash_with(message).unwrap();
                assert_eq!(t.current_hash().unwrap().as_slice(), before.as_slice());
                let mut then = Transcript::new();
                then.set_alg(alg);
                then.update(&[7; 1000]);
                then.update(message);
                assert_eq!(ahead.as_slice(), then.current_hash().unwrap().as_slice());
            }
        }
    }

    /// Sealing the transcript releases the buffer and makes further updates
    /// no-ops, so post-handshake `KeyUpdate` / `NewSessionTicket` traffic
    /// cannot grow the connection's heap without bound.
    #[test]
    fn seal_stops_growth_and_releases_the_buffer() {
        let mut t = Transcript::new();
        t.set_alg(HashAlg::Sha256);
        t.update(b"client hello");
        assert_eq!(t.buffered_len(), 12);
        t.seal();
        assert_eq!(t.buffered_len(), 0);
        // A flood of post-handshake KeyUpdates adds nothing.
        for _ in 0..10_000 {
            t.update(&[24, 0, 0, 1, 1]);
        }
        assert_eq!(t.buffered_len(), 0);
    }

    #[test]
    fn message_hash_rewrite() {
        let mut t = Transcript::new();
        t.set_alg(HashAlg::Sha256);
        t.update(b"client hello 1");
        let inner = Sha256::digest(b"client hello 1");
        t.replace_with_message_hash().unwrap();

        // The rewritten buffer's hash equals Hash(254||00 00 20||Hash(CH1)).
        let mut expected = alloc::vec![254u8, 0, 0, 32];
        expected.extend_from_slice(inner.as_ref());
        assert_eq!(
            t.current_hash().unwrap().as_slice(),
            Sha256::digest(&expected).as_ref()
        );
    }
}
