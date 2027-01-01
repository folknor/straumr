//! Counts reported by a transport or a caller driving a buffer.
use std::{fmt, io};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transfer {
    Read,
    Write,
    SignerInput,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BadCount {
    pub transfer: Transfer,
    pub offered: usize,
    pub reported: usize,
}
impl fmt::Display for BadCount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:?} reported {} bytes for a buffer of {}",
            self.transfer, self.reported, self.offered
        )
    }
}
impl std::error::Error for BadCount
where
    Self: Send + Sync + 'static,
{
    crate::quotes_nobody!();
}
impl crate::QuotesNobody for BadCount {}
impl From<BadCount> for io::Error {
    fn from(error: BadCount) -> Self {
        Self::new(io::ErrorKind::InvalidInput, error)
    }
}
impl Transfer {
    /// A signer with no space for input must report None, even for EOF.
    pub fn check(self, offered: usize, reported: usize) -> Result<usize, BadCount> {
        if reported > offered || self == Self::SignerInput && offered == 0 {
            return Err(BadCount {
                transfer: self,
                offered,
                reported,
            });
        }
        Ok(reported)
    }
    pub fn count(self, offered: usize, result: io::Result<usize>) -> io::Result<usize> {
        Ok(self.check(offered, result?)?)
    }
}
#[test]
fn counts_are_checked_before_any_progress() {
    for transfer in [Transfer::Read, Transfer::Write, Transfer::SignerInput] {
        assert_eq!(transfer.check(7, usize::MAX).unwrap_err().offered, 7);
        assert_eq!(transfer.check(7, 7), Ok(7));
        assert_eq!(transfer.check(7, 0), Ok(0));
    }
    assert!(Transfer::SignerInput.check(0, 0).is_err());
}
