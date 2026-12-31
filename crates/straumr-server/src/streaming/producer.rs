//! The result of a producer that may catch a sink error or a panic.
use crate::failure::{Failed, Recorded};
use std::io;

#[derive(Default)]
pub(super) enum Outcome {
    #[default]
    Open,
    /// The call has not returned normally. A producer can catch that unwind.
    Calling,
    Failed(Recorded),
}
fn broken_off() -> io::Error {
    io::Error::other("a panic has broken off the body")
}
impl Outcome {
    pub fn open(&self) -> io::Result<()> {
        match self {
            Self::Open => Ok(()),
            Self::Calling => Err(broken_off()),
            Self::Failed(first) => Err(first.told()),
        }
    }
    pub fn begin(&mut self) -> io::Result<()> {
        self.open()?;
        *self = Self::Calling;
        Ok(())
    }
    pub fn returned<T>(&mut self, result: Result<T, Failed>) -> io::Result<T> {
        match result {
            Ok(value) => {
                *self = Self::Open;
                Ok(value)
            }
            Err(error) => Err(self.latch(error)),
        }
    }
    pub fn latch(&mut self, error: Failed) -> io::Error {
        let first = error.record();
        let told = first.told();
        *self = Self::Failed(first);
        told
    }
    pub fn end(self, done: io::Result<()>) -> Result<(), Failed> {
        match self {
            Self::Open => done.map_err(Failed::application),
            Self::Calling => Err(Failed::application(broken_off())),
            Self::Failed(first) => {
                // The producer may have returned the copy it received.
                drop(done);
                Err(first.restore())
            }
        }
    }
}
