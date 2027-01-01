use super::Error;

/// A nonnegative ENUMERATED code that fits one content octet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SmallCode(u8);
impl SmallCode {
    /// Checks the single-octet domain.
    pub const fn new(value: u8) -> Option<Self> {
        if value < 128 { Some(Self(value)) } else { None }
    }
    /// The numeric value.
    pub const fn get(self) -> u8 {
        self.0
    }
}
/// An unsigned big-endian value without its leading zeros. Zero keeps one octet, and an
/// empty input is zero. This makes a value canonical and checks nothing.
pub fn integer_magnitude(bytes: &[u8]) -> &[u8] {
    match unsigned_magnitude(bytes).0 {
        [] => &[0],
        magnitude => magnitude,
    }
}

/// Returns the unpadded magnitude and bit length of a public big-endian value.
pub(crate) fn unsigned_magnitude(bytes: &[u8]) -> (&[u8], usize) {
    let start = bytes
        .iter()
        .position(|&byte| byte != 0)
        .unwrap_or(bytes.len());
    let magnitude = &bytes[start..];
    let bits = magnitude.first().map_or(0, |top| {
        (magnitude.len() - 1)
            .saturating_mul(8)
            .saturating_add(8 - top.leading_zeros() as usize)
    });
    (magnitude, bits)
}

/// Checks the body of an INTEGER as [`super::Reader::read_unsigned_integer`] does, for whoever
/// has read it already. Its sign octet stays.
pub fn unsigned_integer(body: &[u8]) -> Result<UnsignedInteger<'_>, Error> {
    unsigned_at(body, 0)
}

pub(crate) fn unsigned_at(body: &[u8], position: usize) -> Result<UnsignedInteger<'_>, Error> {
    use super::Fault;
    let fault = match body {
        [] => Fault::EmptyInteger,
        [0, 0..=127, ..] => Fault::NonMinimalInteger,
        [128..=255, ..] => Fault::NegativeInteger,
        _ => return Ok(UnsignedInteger(body)),
    };
    Err(Error::invalid(position, super::tag::INTEGER, fault))
}

/// The value of `body`, the contents of a nonnegative INTEGER, or `None` if it does not
/// fit. What is no DER is an error, so a caller can take a large value for a limit or for
/// a fault of its own.
pub fn unsigned_u32(body: &[u8]) -> Result<Option<u32>, Error> {
    Ok(unsigned_integer(body)?.as_u32())
}

/// A canonical nonnegative DER INTEGER.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct UnsignedInteger<'a>(&'a [u8]);
impl core::fmt::Debug for UnsignedInteger<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("UnsignedInteger").finish_non_exhaustive()
    }
}
impl<'a> UnsignedInteger<'a> {
    /// Contents including any required sign octet.
    pub const fn body(self) -> &'a [u8] {
        self.0
    }
    /// Magnitude without sign padding. Zero keeps one octet.
    pub fn magnitude(self) -> &'a [u8] {
        match self.0 {
            [0, rest @ ..] if !rest.is_empty() => rest,
            _ => self.0,
        }
    }
    /// Number of significant bits.
    pub fn bit_len(self) -> usize {
        unsigned_magnitude(self.0).1
    }
    /// Converts values up to and including u32::MAX.
    pub fn as_u32(self) -> Option<u32> {
        let bytes = self.magnitude();
        (bytes.len() <= 4).then(|| bytes.iter().fold(0, |n, &b| (n << 8) | u32::from(b)))
    }
}
