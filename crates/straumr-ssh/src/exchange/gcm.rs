//! OpenSSH GCM authenticates the clear length. The packet sequence is
//! independent of the low 64 bits of the IV.
use super::*;
use straumr_crypto::cipher::{Aead, AeadAlgorithm, AeadTag, Nonce96, SealNonce};

pub(super) struct Direction {
    cipher: Aead,
    fixed: [u8; 4],
    invocation: Option<u64>,
    pub(super) sequence: u32,
    pub(super) bytes: u64,
}
impl Direction {
    pub(super) fn new(
        choice: Cipher,
        agreement: &hybrid::Agreement,
        session: &[u8; 32],
        labels: [u8; 2],
    ) -> Result<Self> {
        let iv = agreement.derive(labels[0], session)?;
        let key = agreement.derive(labels[1], session)?;
        let (algorithm, size) = match choice {
            Cipher::Aes128 => (AeadAlgorithm::Aes128Gcm, 16),
            Cipher::Aes256 => (AeadAlgorithm::Aes256Gcm, 32),
        };
        let key = algorithm
            .import_key(&key[..size])
            .map_err(|_| Error::Length)?;
        Ok(Self {
            cipher: Aead::new(&key),
            fixed: iv[..4].try_into().map_err(|_| Error::Length)?,
            invocation: Some(u64::from_be_bytes(
                iv[4..12].try_into().map_err(|_| Error::Length)?,
            )),
            sequence: 0,
            bytes: 0,
        })
    }
    pub(super) fn due(&self) -> bool {
        self.bytes >= limits::REKEY_BYTES
            || self.sequence >= u32::MAX - limits::REKEY_RESERVE
            || self
                .invocation
                .is_none_or(|n| n >= u64::MAX - u64::from(limits::REKEY_RESERVE))
    }
    fn next(&mut self, len: usize) -> Result<[u8; 12]> {
        let n = self.invocation.ok_or(Error::Exhausted)?;
        self.invocation = n.checked_add(1);
        self.sequence = self.sequence.checked_add(1).ok_or(Error::Exhausted)?;
        self.bytes = self
            .bytes
            .checked_add(u64::try_from(len).map_err(|_| Error::Length)?)
            .ok_or(Error::Exhausted)?;
        let mut nonce = [0; 12];
        nonce[..4].copy_from_slice(&self.fixed);
        nonce[4..].copy_from_slice(&n.to_be_bytes());
        Ok(nonce)
    }
    pub(super) fn seal(&mut self, payload: &[u8], rng: &mut impl CryptoRng) -> Result<Vec<u8>> {
        if payload.is_empty() || payload.len() > limits::PACKET {
            return Err(Error::Length);
        }
        let len = (payload.len() + 5).next_multiple_of(16);
        let prefix = u32::try_from(len).map_err(|_| Error::Length)?.to_be_bytes();
        let total = length(prefix)?;
        let pad = len - 1 - payload.len();
        let mut packet = Zeroizing::new(vec![0; total]);
        packet[..4].copy_from_slice(&prefix);
        packet[4] = u8::try_from(pad).map_err(|_| Error::Length)?;
        packet[5..5 + payload.len()].copy_from_slice(payload);
        rng.try_fill_bytes(&mut packet[5 + payload.len()..4 + len])
            .map_err(|_| Error::Entropy)?;
        let nonce = SealNonce(self.next(total)?);
        let tag = self
            .cipher
            .seal_with_nonce(nonce, &prefix, &mut packet[4..4 + len])
            .map_err(|_| Error::Length)?;
        packet[4 + len..].copy_from_slice(&tag.0);
        Ok(std::mem::take(&mut *packet))
    }
    pub(super) fn open<'a>(&mut self, packet: &'a mut [u8]) -> Result<&'a [u8]> {
        let total = packet.len();
        let (prefix, rest) = packet.split_first_chunk_mut::<4>().ok_or(Error::Length)?;
        if total != length(*prefix)? {
            return Err(Error::Length);
        }
        let (body, tag) = rest.split_last_chunk_mut::<16>().ok_or(Error::Length)?;
        let nonce = Nonce96(self.next(total)?);
        self.cipher
            .open(nonce, prefix, body, &AeadTag(*tag))
            .map_err(|_| Error::Authentication)?;
        let pad = usize::from(body[0]);
        if !(4..=body.len() - 2).contains(&pad) {
            return Err(Error::Length);
        }
        Ok(&body[1..body.len() - pad])
    }
}
pub(super) fn length(prefix: [u8; 4]) -> Result<usize> {
    let len = usize::try_from(u32::from_be_bytes(prefix)).map_err(|_| Error::Length)?;
    if !(16..=limits::PACKET).contains(&len) || !len.is_multiple_of(16) {
        return Err(Error::Length);
    }
    Ok(4 + len + limits::TAG)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn invocation_is_not_the_packet_sequence() {
        let agreement = hybrid::Hybrid::start(&mut straumr_test_crypto::drbg(b"invocation", b""))
            .unwrap()
            .finish(Sha256::new(), b"key", &[9; 1120])
            .unwrap();
        let mut d = Direction::new(Cipher::Aes256, &agreement, &agreement.h, *b"AC").unwrap();
        d.sequence = u32::MAX - limits::REKEY_RESERVE - 1;
        assert!(!d.due());
        d.next(36).unwrap();
        assert!(d.due());
        d.sequence = 0;
        d.invocation = Some(u64::MAX - u64::from(limits::REKEY_RESERVE) - 1);
        assert!(!d.due());
        d.next(36).unwrap();
        assert!(d.due());
        d.sequence = 0;
        d.bytes = 0;
        d.sequence = u32::MAX;
        assert_eq!(d.next(36), Err(Error::Exhausted));
        d.sequence = 0;
        d.invocation = Some(u64::MAX - 1);
        let first = d.next(36).unwrap();
        let last = d.next(52).unwrap();
        assert_eq!(&first[..4], &last[..4]);
        assert_eq!(&first[4..], &(u64::MAX - 1).to_be_bytes());
        assert_eq!(&last[4..], &u64::MAX.to_be_bytes());
        assert_eq!((d.sequence, d.bytes), (2, 88));
        assert_eq!(d.next(36), Err(Error::Exhausted));
    }
}
