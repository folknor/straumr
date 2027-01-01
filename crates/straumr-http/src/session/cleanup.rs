//! The last error for waiters and deferred destruction of foreign values.
use super::*;
use crate::locks::{BinLock, LastWordLock};
/// What a request is told that can no longer begin on the connection, if
/// there is more to say than that it is closed.
///
/// The cause in it can be anybody's, and can do anything when it is dropped,
/// or hold a response of this very connection. So only the pump and the
/// requests that have not begun own it. The capacity, which the pool has too,
/// knows of it while one of those is there.
#[derive(Default)]
pub(super) struct LastWord(LastWordLock<Option<Error>>);
impl LastWord {
    pub(super) fn set(&self, error: Error) -> Option<Error> {
        let mut word = self.0.lock();
        word.replace(error)
    }
    pub(super) fn get(&self) -> Error {
        let word = self.0.lock();
        word.clone()
            .unwrap_or_else(|| Error::new(crate::Reason::ConnectionClosed))
    }
}

/// What the pump is done with and somebody else made: the readers of requests
/// and the causes of failures. Dropping one can panic, or wait for a place in
/// the pool. So it comes last, when everybody has an answer and the
/// connection's own place is free.
#[derive(Default)]
pub(super) struct Bin(BinLock<Vec<Box<dyn Send>>>);
impl Bin {
    pub(super) fn keep(&self, spent: impl Send + 'static) {
        let mut bin = self.0.lock();
        bin.push(Box::new(spent));
    }
}
impl Drop for Bin {
    fn drop(&mut self) {
        to_each(std::mem::take(&mut self.0).into_inner(), drop);
    }
}
