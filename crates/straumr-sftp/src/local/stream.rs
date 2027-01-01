//! Where the bytes of a transfer come from and go to.

use std::io::{self, Read, Write};
use std::task::{Context, Poll};

use super::{LocalOp, LocalResult, Step, at};

/// Where the bytes of an upload come from.
pub(crate) trait Source {
    fn poll_read(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<LocalResult<usize>>;
}

/// Where the bytes of a download go.
pub(crate) trait Sink {
    /// What a failed step says of this sink in particular, if it does.
    fn exhausted(_: &Step) -> bool {
        false
    }
    fn poll_write(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<LocalResult<usize>>;
    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<LocalResult<()>>;
}

/// The allocation limit is independent of the remote file offset limit.
#[derive(Default)]
pub(crate) struct Collection(pub(crate) Vec<u8>);

impl Collection {
    fn append(&mut self, data: &[u8], ceiling: usize) -> io::Result<usize> {
        if data.len() > ceiling.saturating_sub(self.0.len()) {
            return Err(io::ErrorKind::OutOfMemory.into());
        }
        reserve(&mut self.0, data.len())?;
        self.0.extend_from_slice(data);
        Ok(data.len())
    }
}

pub(crate) fn reserve<T>(items: &mut Vec<T>, additional: usize) -> io::Result<()> {
    items
        .try_reserve(additional)
        .map_err(|_| io::ErrorKind::OutOfMemory.into())
}

impl Sink for Collection {
    /// Nothing but the memory for it ends the collection.
    fn exhausted(_: &Step) -> bool {
        true
    }
    fn poll_write(&mut self, _: &mut Context<'_>, data: &[u8]) -> Poll<LocalResult<usize>> {
        Poll::Ready(
            self.append(data, isize::MAX as usize)
                .map_err(at(LocalOp::WriteSink)),
        )
    }

    fn poll_flush(&mut self, _: &mut Context<'_>) -> Poll<LocalResult<()>> {
        Poll::Ready(Ok(()))
    }
}

/// A standard reader or writer, which blocks.
pub(crate) struct Blocking<T>(pub(crate) T);

impl<T: Read> Source for Blocking<T> {
    fn poll_read(&mut self, _: &mut Context<'_>, buf: &mut [u8]) -> Poll<LocalResult<usize>> {
        Poll::Ready(self.0.read(buf).map_err(at(LocalOp::ReadSource)))
    }
}

impl<T: Write> Sink for Blocking<T> {
    fn poll_write(&mut self, _: &mut Context<'_>, buf: &[u8]) -> Poll<LocalResult<usize>> {
        Poll::Ready(self.0.write(buf).map_err(at(LocalOp::WriteSink)))
    }

    fn poll_flush(&mut self, _: &mut Context<'_>) -> Poll<LocalResult<()>> {
        Poll::Ready(self.0.flush().map_err(at(LocalOp::FlushSink)))
    }
}

/// Both drivers offer nonempty slices. Only a valid count is progress.
pub(crate) fn checked_write(
    count: usize,
    offered: usize,
) -> Result<usize, crate::local::LocalFault> {
    if count == 0 {
        return Err(io::ErrorKind::WriteZero.into());
    }
    checked_read(count, offered)
}

/// A count beyond the buffer says nothing about what is in it, which can be left
/// over from earlier reads.
pub(crate) fn checked_read(count: usize, room: usize) -> Result<usize, crate::local::LocalFault> {
    if count > room {
        return Err(crate::local::LocalFault::Count {
            offered: crate::model::Offered::new(room),
            claimed: crate::model::Claimed::new(count),
        });
    }
    Ok(count)
}

#[cfg(feature = "tokio")]
pub(crate) fn retry<T>(mut call: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    loop {
        match call() {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            result => return result,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collection_failures_preserve_the_existing_prefix() {
        let mut sink = Collection::default();
        sink.append(b"one", 3).unwrap();
        assert_eq!(
            sink.append(b"x", 3).unwrap_err().kind(),
            io::ErrorKind::OutOfMemory
        );
        assert_eq!(
            reserve(&mut sink.0, usize::MAX).unwrap_err().kind(),
            io::ErrorKind::OutOfMemory
        );
        let refused = at(LocalOp::WriteSink)(sink.append(b"x", 3).unwrap_err());
        assert!(Collection::exhausted(&refused));
        assert_eq!(sink.0, b"one");
    }
}
