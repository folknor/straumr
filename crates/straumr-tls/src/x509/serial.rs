use alloc::boxed::Box;
use core::cmp::Ordering;

use super::{Error, Fault};
use straumr_crypto::der::Reader;

use super::limits::{INTEGER_OCTETS, MAGNITUDE_OCTETS};

// Certificates bound the magnitude. External CRLs, OCSP and platform paths
// can carry wider values, so the common representation must not truncate them.
#[derive(Clone, PartialEq, Eq)]
enum Magnitude {
    Inline {
        bytes: [u8; MAGNITUDE_OCTETS],
        len: u8,
    },
    Wide(Box<[u8]>),
}

impl core::fmt::Debug for Magnitude {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "<{} bytes>", self.bytes().len())
    }
}

impl Magnitude {
    fn new(input: &[u8]) -> Self {
        Self::copy(straumr_crypto::der::integer_magnitude(input))
    }

    fn copy(value: &[u8]) -> Self {
        let mut bytes = [0; MAGNITUDE_OCTETS];
        let Some(dest) = bytes.get_mut(..value.len()) else {
            return Self::Wide(value.into());
        };
        dest.copy_from_slice(value);
        Self::Inline {
            bytes,
            len: u8::try_from(value.len()).expect("inline serial length fits u8"),
        }
    }

    fn bytes(&self) -> &[u8] {
        match self {
            Self::Inline { bytes, len } => &bytes[..usize::from(*len)],
            Self::Wide(bytes) => bytes,
        }
    }

    // Count the INTEGER sign pad when issuing (RFC 5280 §§4.1.2.2, 5.2.3
    // and Appendix B). Reading and listing an existing serial are separate.
    fn fits_integer(&self) -> bool {
        let bytes = self.bytes();
        bytes.len() < INTEGER_OCTETS || (bytes.len() == INTEGER_OCTETS && bytes[0] < 128)
    }
}

/// An unsigned X.509 serial number. Issuance requires a positive value of at most 159 bits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SerialNumber(Magnitude);

impl From<u64> for SerialNumber {
    fn from(value: u64) -> Self {
        Self::from_magnitude(&value.to_be_bytes())
    }
}

pub(super) struct IssuableSerial(SerialNumber);
impl IssuableSerial {
    pub(super) fn magnitude(&self) -> &[u8] {
        self.0.magnitude()
    }
}

impl SerialNumber {
    /// Unsigned big-endian magnitude. Leading zeros are ignored and empty means zero.
    pub fn from_magnitude(bytes: &[u8]) -> Self {
        Self(Magnitude::new(bytes))
    }

    pub(super) fn for_issuance(self) -> Result<IssuableSerial, Error> {
        if !self.is_positive() {
            return Err(Error::Malformed(Fault::SerialZero));
        }
        if !self.0.fits_integer() {
            return Err(Error::Malformed(Fault::SerialTooWide));
        }
        Ok(IssuableSerial(self))
    }

    pub(crate) fn read(reader: &mut Reader<'_>) -> Result<Self, Error> {
        Self::from_integer(reader.read_integer_body()?)
    }

    /// The serial number in the body of an INTEGER, which has to be the shortest one for it
    /// and not negative.
    pub(super) fn from_integer(body: &[u8]) -> Result<Self, Error> {
        Ok(Self::from_der_integer(
            straumr_crypto::der::unsigned_integer(body)?,
        ))
    }

    pub(super) fn from_der_integer(integer: straumr_crypto::der::UnsignedInteger<'_>) -> Self {
        Self(Magnitude::copy(integer.magnitude()))
    }

    /// Returns the unsigned big-endian magnitude.
    pub fn magnitude(&self) -> &[u8] {
        self.0.bytes()
    }

    /// Returns whether the serial is greater than zero.
    pub fn is_positive(&self) -> bool {
        self.magnitude() != [0]
    }
}

/// An unsigned CRL sequence number. Zero is allowed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CrlNumber(Magnitude);

impl From<u64> for CrlNumber {
    fn from(value: u64) -> Self {
        Self::from_magnitude(&value.to_be_bytes())
    }
}

pub(super) struct IssuableNumber(CrlNumber);
impl IssuableNumber {
    pub(super) fn magnitude(&self) -> &[u8] {
        self.0.magnitude()
    }
}

impl CrlNumber {
    pub(super) fn from_der_integer(integer: straumr_crypto::der::UnsignedInteger<'_>) -> Self {
        Self(Magnitude::copy(integer.magnitude()))
    }

    /// Unsigned big-endian magnitude. Leading zeros are ignored and empty means zero.
    pub fn from_magnitude(bytes: &[u8]) -> Self {
        Self(Magnitude::new(bytes))
    }

    /// The unsigned big-endian magnitude, with one zero octet for zero.
    pub fn magnitude(&self) -> &[u8] {
        self.0.bytes()
    }

    /// The following number, even if too large to issue.
    pub fn successor(&self) -> Self {
        let mut bytes = self.magnitude().to_vec();
        for byte in bytes.iter_mut().rev() {
            *byte = byte.wrapping_add(1);
            if *byte != 0 {
                return Self::from_magnitude(&bytes);
            }
        }
        bytes.insert(0, 1);
        Self::from_magnitude(&bytes)
    }

    pub(super) fn for_issuance(self) -> Result<IssuableNumber, Error> {
        if !self.0.fits_integer() {
            return Err(Error::Malformed(Fault::CrlNumberTooWide));
        }
        Ok(IssuableNumber(self))
    }
}

impl Ord for CrlNumber {
    fn cmp(&self, other: &Self) -> Ordering {
        let (a, b) = (self.magnitude(), other.magnitude());
        a.len().cmp(&b.len()).then_with(|| a.cmp(b))
    }
}

impl PartialOrd for CrlNumber {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serial_diagnostics_match_the_wire_limits() {
        use alloc::string::ToString;
        assert!(
            Fault::SerialTooLong
                .to_string()
                .ends_with(&format!("{MAGNITUDE_OCTETS} octets"))
        );
        for fault in [Fault::SerialTooWide, Fault::CrlNumberTooWide] {
            assert!(
                fault
                    .to_string()
                    .ends_with(&format!("{} bits", INTEGER_OCTETS * 8 - 1))
            );
        }
    }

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

    /// Of any width, by the first octet that differs and not by a later one.
    #[test]
    fn crl_numbers_are_ordered_and_counted_on() {
        for width in [2, 20, 24] {
            let number = |first: u8, rest: u8| {
                let mut bytes = alloc::vec![rest; width];
                bytes[0] = first;
                CrlNumber::from_magnitude(&bytes)
            };
            assert!(number(1, 0xff) < number(2, 0));
            assert!(number(2, 0) < number(2, 1));
            assert_eq!(number(1, 0xff).successor(), number(2, 0));
            assert_eq!(number(2, 0xff).successor().magnitude().len(), width);
        }
    }
}

#[test]
fn debug_omits_payloads() {
    let number = SerialNumber::from_magnitude(&[219; 4096]);
    let text = alloc::format!("{number:?} {number:#?}");
    assert!(text.len() < 256 && !text.contains("219"));
}
