//! Counts reported by a transport or a caller driving a buffer.
//!
//! They are here and not with the streams, since the protocol engines check such counts as well, and
//! those depend on no crate with sockets or waits.
use std::{fmt, io};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transfer {
    Read,
    Write,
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
    pub fn check(self, offered: usize, reported: usize) -> Result<usize, BadCount> {
        if reported > offered {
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
    for transfer in [Transfer::Read, Transfer::Write] {
        assert_eq!(transfer.check(7, usize::MAX).unwrap_err().offered, 7);
        assert_eq!(transfer.check(7, 7), Ok(7));
        assert_eq!(transfer.check(7, 0), Ok(0));
    }
}
