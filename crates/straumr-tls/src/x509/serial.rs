use alloc::vec::Vec;

use super::Error;
use straumr_crypto::der::Reader;

/// An unsigned X.509 serial number stored as a big-endian magnitude.
/// Zero is represented by one zero octet. The DER sign pad is omitted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SerialNumber(Vec<u8>);

impl SerialNumber {
    /// Constructs a serial from an unsigned big-endian magnitude.
    /// Leading zeros are ignored, and an empty magnitude represents zero.
    pub fn from_magnitude(bytes: &[u8]) -> Self {
        let magnitude = straumr_crypto::der::integer_magnitude(bytes);
        Self(magnitude.to_vec())
    }

    pub(crate) fn read(reader: &mut Reader<'_>) -> Result<Self, Error> {
        Self::from_integer(reader.read_integer_bytes()?)
    }

    /// The serial number in the body of an INTEGER, which has to be the shortest one for it
    /// and not negative.
    pub(super) fn from_integer(body: &[u8]) -> Result<Self, Error> {
        let body = straumr_crypto::der::unsigned_integer(body)?;
        Ok(Self(Self::without_sign_pad(body).to_vec()))
    }

    pub(super) fn without_sign_pad(bytes: &[u8]) -> &[u8] {
        match bytes {
            [0, rest @ ..] if !rest.is_empty() => rest,
            _ => bytes,
        }
    }

    /// Returns the unsigned big-endian magnitude.
    pub fn magnitude(&self) -> &[u8] {
        &self.0
    }

    /// Returns whether the serial is greater than zero.
    pub fn is_positive(&self) -> bool {
        self.0 != [0]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn der_serials_use_unsigned_magnitude() {
        let padded = SerialNumber::read(&mut Reader::new(&[2, 2, 0, 0x80])).unwrap();
        assert_eq!(padded, SerialNumber::from_magnitude(&[0x80]));
        assert!(padded.is_positive());

        let zero = SerialNumber::read(&mut Reader::new(&[2, 1, 0])).unwrap();
        assert_eq!(zero, SerialNumber::from_magnitude(&[]));
        assert!(!zero.is_positive());

        assert!(SerialNumber::read(&mut Reader::new(&[2, 1, 0x80])).is_err());
        assert!(SerialNumber::read(&mut Reader::new(&[2, 2, 0, 0x7f])).is_err());
    }
}
