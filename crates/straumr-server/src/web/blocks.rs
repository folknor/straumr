//! The bytes of a reply's body on their way to whoever sends them: how many are
//! still owed, and when the last of them may go.
//!
//! A client of HTTP/1 that has every byte of a known length has a whole body, and
//! cannot be told of an error that comes later. On HTTP/2 a reset still can, but the
//! client may have used the bytes by then. So whatever completes the length waits
//! until the source has come to a good end, on both:
//!
//! - A driver that reads takes [`Blocks`], which give the last one only then.
//! - A producer that writes straight to the connection keeps it back in its
//!   `Sink` until it has returned.
//! - The pipe of a worker lets nothing join it that could go out by itself. It
//!   does pass it on, so that the driver sees that the source is not silent.
//!
//! [`Owed`] tells all of them which piece that is.
use super::{
    drive::Runs,
    reply::{Source, Streamed},
};
use crate::{OutgoingBody, Response, UsageError, failure::Failed};
use futures_lite::AsyncRead;
use std::{future::poll_fn, io, num::NonZeroUsize, pin::Pin};
use straumr_http_core::BodyLength;

/// What is still to come of a body, if its length is known.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Owed(Option<BodyLength>);
impl Owed {
    pub const NOTHING: Self = Self(Some(BodyLength::new(0)));

    pub fn new(length: Option<u64>) -> Self {
        Self(length.map(BodyLength::new))
    }
    /// What the head promises. A filter may have announced more than that: see
    /// [`Reply::filter_body`](super::Reply::filter_body).
    pub fn of(response: &Response) -> Self {
        Self::new(match response.outgoing_body() {
            OutgoingBody::Length(n) => Some(n),
            _ => None,
        })
    }
    pub fn is_known(self) -> bool {
        self.0.is_some()
    }
    /// Whether `n` more bytes are the end of the body, or too much for it.
    pub fn ends_within(self, n: usize) -> bool {
        self.0.is_some_and(|left| left.remaining() <= n as u64)
    }
    /// Whether every byte of a known length has come.
    pub fn is_done(self) -> bool {
        self.ends_within(0)
    }
    /// Whether `n` more bytes may come. Nothing is counted.
    pub fn check(mut self, n: usize) -> io::Result<()> {
        self.take(n)
    }
    /// Count `n` more bytes, or none if they are too many.
    pub fn take(&mut self, n: usize) -> io::Result<()> {
        match &mut self.0 {
            Some(left) => left.consume(n).map_err(mismatch),
            None => Ok(()),
        }
    }
    /// The body has ended. Fails if something is missing.
    pub fn finish(self) -> io::Result<()> {
        self.0.map_or(Ok(()), BodyLength::finish).map_err(mismatch)
    }
}
fn mismatch(error: UsageError) -> io::Error {
    io::Error::other(error)
}

/// How much of the buffer [`Blocks::next`] has filled.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Block {
    /// Send it before asking for the next one.
    More(NonZeroUsize),
    /// The source has ended well, and this is all there was left, or nothing.
    End(usize),
}
/// Reads the body of a reply that has been furnished, held to the length in its
/// head. The source stays in the reply: whoever fails with it says why before its
/// reader goes.
pub(super) struct Blocks<'a> {
    source: &'a mut Source,
    /// The source was there in memory.
    held: bool,
    owed: Owed,
    ended: bool,
}
impl<'a> Blocks<'a> {
    /// The body has been launched if it needs a worker. One with a length of zero
    /// in its head was read to its end before that went out, and is not read again.
    pub fn new(body: &'a mut Streamed, response: &Response) -> Self {
        let held = matches!(body.source, Source::Held(_));
        let owed = Owed::of(response);
        body.join();
        Self {
            source: &mut body.source,
            held,
            owed,
            ended: owed.is_done(),
        }
    }
    /// Read into `buf`, which has room for a whole block whatever is still owed.
    /// A source has its time to be silent for the bytes, and once more for its end
    /// behind them. There is no going on after an error.
    pub async fn next(&mut self, w: &mut impl Runs, buf: &mut [u8]) -> Result<Block, Failed> {
        debug_assert!(!buf.is_empty(), "a read of nothing looks like the end");
        if self.ended {
            return Ok(Block::End(0));
        }
        let n = pull(w, self.source, self.held, buf).await?;
        if let Some(some) = NonZeroUsize::new(n) {
            self.owed.take(n).map_err(Failed::application)?;
            if !self.owed.is_done() {
                return Ok(Block::More(some));
            }
            expect_eof(w, self.source, self.held).await?;
        } else {
            self.owed.finish().map_err(Failed::application)?;
        }
        self.ended = true;
        Ok(Block::End(n))
    }
}

/// Read a source that has been joined or launched, or a synchronous one on a
/// driver that may block. One that was `held` in memory is never silent, but
/// its filters may take longer than the connection has.
async fn pull(
    w: &mut impl Runs,
    source: &mut Source,
    held: bool,
    buf: &mut [u8],
) -> Result<usize, Failed> {
    if held {
        let reader = source.reader();
        poll_fn(move |cx| {
            w.alive()?;
            let read = Pin::new(&mut *reader).poll_read(cx, buf);
            read.map_err(Failed::application)
        })
        .await
    } else {
        w.source(source, buf).await
    }
}
/// The same for a source that has given all it may.
pub(super) async fn expect_eof(
    w: &mut impl Runs,
    source: &mut Source,
    held: bool,
) -> Result<(), Failed> {
    let extra = pull(w, source, held, &mut [0]).await?;
    Owed::NOTHING.check(extra).map_err(Failed::application)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        FinalStatus,
        web::{Reply, ReplyBody, drive::BLOCK},
    };
    use futures_lite::future::block_on;
    use std::{
        collections::VecDeque,
        task::{Context, Poll},
    };

    /// Must not be asked for more than it has.
    struct Steps(VecDeque<io::Result<&'static [u8]>>);
    impl AsyncRead for Steps {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            out: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            let step = self.0.pop_front().expect("read again")?;
            let n = step.len().min(out.len());
            out[..n].copy_from_slice(&step[..n]);
            Poll::Ready(Ok(n))
        }
    }
    /// How much room there was at each read, all of which have their own time.
    #[derive(Default)]
    struct Reads(Vec<usize>);
    impl Runs for Reads {
        async fn source(&mut self, r: &mut Source, b: &mut [u8]) -> Result<usize, Failed> {
            self.0.push(b.len());
            let read = poll_fn(|cx| Pin::new(r.reader()).poll_read(cx, b)).await;
            read.map_err(Failed::application)
        }
    }

    #[test]
    fn the_last_block_comes_with_the_end_of_its_source() {
        const WRONG: Option<io::ErrorKind> = Some(io::ErrorKind::Other);
        let failure = || Err(io::ErrorKind::InvalidData.into());
        let more = |n| Block::More(NonZeroUsize::new(n).unwrap());
        for (length, steps, blocks, error, reads) in [
            (
                Some(3),
                vec![Ok(&b"abc"[..]), Ok(b"")],
                vec![Block::End(3)],
                None,
                vec![BLOCK, 1],
            ),
            (
                Some(3),
                vec![Ok(b"ab"), Ok(b"c"), Ok(b"")],
                vec![more(2), Block::End(1)],
                None,
                vec![BLOCK, BLOCK, 1],
            ),
            (
                Some(3),
                vec![Ok(b"abc"), Ok(b"d")],
                vec![],
                WRONG,
                vec![BLOCK, 1],
            ),
            (
                Some(3),
                vec![Ok(b"abc"), failure()],
                vec![],
                Some(io::ErrorKind::InvalidData),
                vec![BLOCK, 1],
            ),
            (Some(3), vec![Ok(b"abcd")], vec![], WRONG, vec![BLOCK]),
            (
                Some(3),
                vec![Ok(b"ab"), Ok(b"")],
                vec![more(2)],
                WRONG,
                vec![BLOCK; 2],
            ),
            (
                None,
                vec![Ok(b"abc"), Ok(b"")],
                vec![more(3), Block::End(0)],
                None,
                vec![BLOCK; 2],
            ),
            (None, vec![Ok(b"")], vec![Block::End(0)], None, vec![BLOCK]),
            // That was seen to before the head went out.
            (Some(0), vec![], vec![Block::End(0)], None, vec![]),
        ] {
            let source = Steps(steps.into());
            let mut reply = Reply::stream(Response::new(FinalStatus::OK), length, source);
            let ReplyBody::Stream(body) = &mut reply.body else {
                panic!("it is a stream");
            };
            let mut body = Blocks::new(body, &reply.response);
            let mut runs = Reads::default();
            let mut next = || block_on(body.next(&mut runs, &mut [0; BLOCK]));
            for block in blocks {
                assert_eq!(next().map_err(|failed| failed.error).unwrap(), block);
            }
            // The end stays one.
            let after = next().map_err(|failed| failed.error.kind());
            assert_eq!(after, error.map_or(Ok(Block::End(0)), Err));
            assert_eq!(runs.0, reads);
        }
    }
}
