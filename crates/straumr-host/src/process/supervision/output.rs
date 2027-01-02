//! Draining child output. The caller supplies storage, cancellation and
//! interpretation. EOF and process exit are independent observations.

use std::io;
#[derive(Debug)]
pub enum Unread {
    Expired,
    TooLong,
    Failed(straumr_base::IoCause),
}

/// Read to EOF into a buffer with one extra byte to distinguish an exact
/// fit from overflow. Check cancellation even between interrupted reads.
pub fn bounded(
    mut source: impl io::Read,
    out: &mut [u8],
    mut expired: impl FnMut() -> bool,
) -> Result<usize, Unread> {
    let mut len = 0;
    while len < out.len() {
        if expired() {
            return Err(Unread::Expired);
        }
        match source.read(&mut out[len..]) {
            Ok(0) => return Ok(len),
            Ok(n) => len += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => straumr_base::panics::discard(e),
            Err(e) => return Err(Unread::Failed(e.into())),
        }
    }
    Err(Unread::TooLong)
}

#[cfg(test)]
mod tests;
