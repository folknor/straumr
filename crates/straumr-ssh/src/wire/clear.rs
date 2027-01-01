//! The unprotected RFC 4253 §6 layout only. Its alignment includes the length.
use super::{Error, Result};
use crate::limits;
use straumr_crypto::rng::{CryptoRng, RngError};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Length(usize);
impl Length {
    /// Validate the four-byte prefix before reserving the body.
    pub fn parse(prefix: [u8; 4]) -> Result<Self> {
        let n = usize::try_from(u32::from_be_bytes(prefix)).map_err(|_| Error::Length)?;
        if !(12..=limits::PACKET).contains(&n) || !(n + 4).is_multiple_of(8) {
            return Err(Error::Length);
        }
        Ok(Self(n))
    }
    pub fn body_len(self) -> usize {
        self.0
    }
    pub fn payload(self, body: &[u8]) -> Result<&[u8]> {
        if body.len() != self.0 {
            return Err(Error::Length);
        }
        let padding = usize::from(body[0]);
        if !(4..=self.0 - 2).contains(&padding) {
            return Err(Error::Length);
        }
        Ok(&body[1..self.0 - padding])
    }
}

#[derive(Debug)]
pub enum EncodeError {
    Length,
    Entropy(RngError),
}
pub fn encode(
    payload: &[u8],
    rng: &mut impl CryptoRng,
) -> std::result::Result<Vec<u8>, EncodeError> {
    if payload.is_empty() || payload.len() > limits::PACKET {
        return Err(EncodeError::Length);
    }
    let total = (4 + 1 + payload.len() + 4).next_multiple_of(8);
    let n = u32::try_from(total - 4).map_err(|_| EncodeError::Length)?;
    let prefix = n.to_be_bytes();
    Length::parse(prefix).map_err(|_| EncodeError::Length)?;
    let pad = total - 5 - payload.len();
    let mut out = vec![0; total];
    out[..4].copy_from_slice(&prefix);
    out[4] = u8::try_from(pad).map_err(|_| EncodeError::Length)?;
    out[5..total - pad].copy_from_slice(payload);
    rng.try_fill_bytes(&mut out[total - pad..])
        .map_err(EncodeError::Entropy)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn lengths_and_padding() {
        for n in [0u32, 4, 8, 11, 13, 262144, 262148, u32::MAX] {
            assert!(Length::parse(n.to_be_bytes()).is_err());
        }
        for n in [12u32, 20, 268, 34996, 262140] {
            let length = Length::parse(n.to_be_bytes()).unwrap();
            let mut body = vec![0; length.body_len()];
            for pad in 0..=255 {
                body[0] = pad;
                assert_eq!(
                    length.payload(&body).is_ok(),
                    pad >= 4 && usize::from(pad) + 2 <= body.len()
                );
            }
            assert!(length.payload(&body[1..]).is_err());
        }
    }
}
