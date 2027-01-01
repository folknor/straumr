//! RFC 4251 §5. A decoder must account for its whole input, including nested strings.
use straumr_base::wipe::Zeroizing;
pub mod clear;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Short,
    Trailing,
    Length,
    Integer,
    Name,
    Invalid,
}
pub type Result<T> = std::result::Result<T, Error>;

pub struct Reader<'a>(&'a [u8]);

pub fn decode<'a, T>(
    bytes: &'a [u8],
    read: impl FnOnce(&mut Reader<'a>) -> Result<T>,
) -> Result<T> {
    let mut r = Reader(bytes);
    let value = read(&mut r)?;
    if r.0.is_empty() {
        Ok(value)
    } else {
        Err(Error::Trailing)
    }
}

impl<'a> Reader<'a> {
    /// Consume the opaque, type-specific fields of an unsupported request.
    pub fn rest(&mut self) -> &'a [u8] {
        std::mem::take(&mut self.0)
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    pub fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        self.0.split_off(..n).ok_or(Error::Short)
    }
    pub fn array<const N: usize>(&mut self) -> Result<&'a [u8; N]> {
        self.take(N)?.try_into().map_err(|_| Error::Short)
    }
    pub fn byte(&mut self) -> Result<u8> {
        Ok(self.array::<1>()?[0])
    }
    pub fn boolean(&mut self) -> Result<bool> {
        Ok(self.byte()? != 0)
    }
    pub fn uint32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(*self.array()?))
    }
    pub fn uint64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(*self.array()?))
    }
    pub fn string(&mut self) -> Result<&'a [u8]> {
        let n = usize::try_from(self.uint32()?).map_err(|_| Error::Length)?;
        self.take(n)
    }
    pub fn nested<T>(&mut self, read: impl FnOnce(&mut Reader<'a>) -> Result<T>) -> Result<T> {
        decode(self.string()?, read)
    }
    /// Minimal signed two's complement. Zero is empty.
    pub fn mpint(&mut self) -> Result<&'a [u8]> {
        integer(self.string()?)
    }
    /// Unsigned magnitude for a strictly positive field.
    pub fn positive(&mut self) -> Result<&'a [u8]> {
        match self.mpint()? {
            [] | [128..=255, ..] => Err(Error::Integer),
            [0, n @ ..] => Ok(n),
            n => Ok(n),
        }
    }
    pub fn name(&mut self) -> Result<&'a str> {
        name(self.string()?)
    }
    /// RFC 8308. Unknown extension values are arbitrary binary strings.
    pub fn extensions(&mut self) -> Result<Option<&'a str>> {
        let mut algorithms = None;
        for _ in 0..self.uint32()? {
            let key = self.name()?;
            let value = self.string()?;
            if key == "server-sig-algs" && algorithms.replace(names(value)?).is_some() {
                return Err(Error::Invalid);
            }
        }
        Ok(algorithms)
    }

    pub fn names(&mut self) -> Result<&'a str> {
        names(self.string()?)
    }
}

fn integer(n: &[u8]) -> Result<&[u8]> {
    match n {
        [0] | [0, 0..=127, ..] | [255, 128..=255, ..] => Err(Error::Integer),
        _ => Ok(n),
    }
}
fn name(s: &[u8]) -> Result<&str> {
    if !(1..=64).contains(&s.len()) || s.iter().any(|b| !b.is_ascii_graphic() || *b == b',') {
        return Err(Error::Name);
    }
    str::from_utf8(s).map_err(|_| Error::Name)
}
pub(crate) fn names(s: &[u8]) -> Result<&str> {
    if !s.is_empty() {
        for part in s.split(|&b| b == b',') {
            name(part)?;
        }
    }
    str::from_utf8(s).map_err(|_| Error::Name)
}

/// Reserve once so that a growing buffer cannot leave copies of secrets behind.
pub struct Writer {
    bytes: Zeroizing<Vec<u8>>,
    limit: usize,
}
impl Writer {
    pub fn new(limit: usize) -> Result<Self> {
        if limit > crate::limits::SIGN_INPUT {
            return Err(Error::Length);
        }
        Ok(Self {
            bytes: Zeroizing::new(Vec::with_capacity(limit)),
            limit,
        })
    }
    pub fn finish(self) -> Zeroizing<Vec<u8>> {
        self.bytes
    }
    fn room(&self, n: usize) -> Result<()> {
        if n > self.limit - self.bytes.len() {
            Err(Error::Length)
        } else {
            Ok(())
        }
    }
    pub fn raw(&mut self, s: &[u8]) -> Result<()> {
        self.room(s.len())?;
        self.bytes.extend_from_slice(s);
        Ok(())
    }
    pub fn byte(&mut self, b: u8) -> Result<()> {
        self.raw(&[b])
    }
    pub fn boolean(&mut self, b: bool) -> Result<()> {
        self.byte(b.into())
    }
    pub fn uint32(&mut self, n: u32) -> Result<()> {
        self.raw(&n.to_be_bytes())
    }
    pub fn uint64(&mut self, n: u64) -> Result<()> {
        self.raw(&n.to_be_bytes())
    }
    fn length(&mut self, n: usize) -> Result<()> {
        self.room(n.checked_add(4).ok_or(Error::Length)?)?;
        self.uint32(n.try_into().map_err(|_| Error::Length)?)
    }
    pub fn string(&mut self, s: &[u8]) -> Result<()> {
        self.length(s.len())?;
        self.raw(s)
    }
    pub fn name(&mut self, s: &str) -> Result<()> {
        self.string(name(s.as_bytes())?.as_bytes())
    }
    pub fn names(&mut self, s: &str) -> Result<()> {
        self.string(names(s.as_bytes())?.as_bytes())
    }
    pub fn mpint(&mut self, n: &[u8]) -> Result<()> {
        self.string(integer(n)?)
    }
    pub fn positive(&mut self, n: &[u8]) -> Result<()> {
        let first = n.iter().position(|b| *b != 0).ok_or(Error::Integer)?;
        let n = &n[first..];
        let pad = n[0] >= 128;
        self.length(n.len() + usize::from(pad))?;
        if pad {
            self.byte(0)?;
        }
        self.raw(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn canonical_signed_and_positive() {
        for n in [
            &[][..],
            &[0, 128],
            &[0xed, 0xcc],
            &[255, 33, 82, 65, 17],
            &[255],
            &[127],
        ] {
            let mut w = Writer::new(10).unwrap();
            w.mpint(n).unwrap();
            assert_eq!(decode(&w.finish(), Reader::mpint).unwrap(), n);
        }
        for n in [&[0][..], &[0, 127], &[255, 128], &[255, 255]] {
            assert_eq!(integer(n), Err(Error::Integer));
        }
        let mut w = Writer::new(6).unwrap();
        w.positive(&[0, 0, 128]).unwrap();
        assert_eq!(w.byte(1), Err(Error::Length));
        assert_eq!(&**w.finish(), b"\0\0\0\x02\0\x80");
    }
    #[test]
    fn exact_boundaries() {
        assert_eq!(decode(&[255; 4], Reader::string), Err(Error::Short));
        assert_eq!(
            decode(&[0, 0, 0, 2, 1, 2], |r| r.nested(Reader::byte)),
            Err(Error::Trailing)
        );
        assert_eq!(decode(&[255], Reader::boolean), Ok(true));
        for invalid in ["a,", ",b", "a,,b", "a b", "a\0", &"x".repeat(65)] {
            assert_eq!(names(invalid.as_bytes()), Err(Error::Name));
        }
        assert_eq!(names(b""), Ok(""));
    }
}
