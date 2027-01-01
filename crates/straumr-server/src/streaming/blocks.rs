//! The bytes of a reply's body on their way to whoever sends them: how many are
//! still owed, and when the last of them may go.
//!
//! A client of HTTP/1 that has every byte of a known length has a whole body, and
//! cannot be told of an error that comes later. On HTTP/2 a reset still can, but the
//! client may have used the bytes by then. So whatever completes the length waits
//! until the source has come to a good end, on both:
//!
//! - A driver that reads takes [`Blocks`], which give the last one only then, or the last byte.
//! - A producer that writes straight to the connection keeps it back in its
//!   `Sink` until it has returned.
//! - The pipe of a worker lets nothing join it that could go out by itself. It
//!   does pass it on, so that the driver sees that the source is not silent.
//!
//! [`Owed`] tells all of them which piece that is.
use super::{
    drive::{Runs, disagree},
    quiet::Joining,
    stage::Running,
};
use crate::{UsageError, failure::Failed};
use futures_lite::AsyncRead;
use std::{future::poll_fn, io, num::NonZeroUsize, pin::Pin, task::Poll};
use straumr_http_core::BodyLength;

/// What is still to come of a body, if its length is known.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Owed(Option<BodyLength>);
impl Owed {
    pub const NOTHING: Self = Self(Some(BodyLength::new(0)));

    pub fn new(length: Option<u64>) -> Self {
        Self(length.map(BodyLength::new))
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
    /// So many bytes may still come, of `n` that there is room for.
    fn cap(self, n: usize) -> usize {
        self.0.map_or(n, |left| {
            usize::try_from(left.remaining()).map_or(n, |left| left.min(n))
        })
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
/// What the last block of a body waits for. That is not whether there are trailers: where the
/// end has a chunk of its own, nothing of the body waits for them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum LastBlock {
    /// The good end of the source.
    AfterSource,
    /// That, and then something else that can wait or fail. So whoever asks for the blocks gets
    /// the last one apart from what could go out before.
    #[cfg(any(feature = "h2", test))]
    AfterTrailers,
}
/// Where [`Blocks`] are.
enum At {
    /// The source may have more.
    Reading,
    /// All that is left is the byte that completes the length. If the source has not `ended`
    /// it is still to be asked whether it has.
    Last {
        byte: u8,
        ended: bool,
    },
    /// This was found behind bytes that had to go out first.
    Failed(Failed),
    Ended,
    /// It has failed, and whoever has asked was told.
    Broken,
}
/// Reads the body of a reply that has been started, held to the length in its
/// head. The reader stays on the [`Stage`](super::stage::Stage): whoever fails with it
/// says why before it goes.
///
/// Pieces of an asynchronous source that are ready go out together, up to a block. Nothing
/// waits for that, and an end or an error that is found in this way is told once the bytes
/// before it are out. The source may be waiting for somebody to have seen them. So where
/// a piece ends must not decide what is kept back for the end either: from the first try to
/// join two on, that is the one byte that completes the length. The try counts even if it finds nothing,
/// since it can have begun a read of another size.
pub(super) struct Blocks<'a, I> {
    source: &'a mut Running<I>,
    owed: Owed,
    at: At,
    last: LastBlock,
    /// A read was tried behind another one for the same block.
    joins: bool,
}
impl<'a, I> Blocks<'a, I> {
    /// A body with a length of zero in its head was read to its end before that went out,
    /// and is not read again.
    pub fn new(source: &'a mut Running<I>, length: Option<u64>, last: LastBlock) -> Self {
        let owed = Owed::new(length);
        Self {
            source,
            owed,
            at: if owed.is_done() {
                At::Ended
            } else {
                At::Reading
            },
            last,
            joins: false,
        }
    }
    /// Read into `buf`, which has room for a whole block whatever is still owed.
    /// A source has its time to be silent for the bytes, and once more for its end
    /// behind them. There is no going on after an error.
    pub async fn next(
        &mut self,
        w: &mut impl Runs<Inline = I>,
        buf: &mut [u8],
    ) -> Result<Block, Failed> {
        debug_assert!(!buf.is_empty(), "a read of nothing looks like the end");
        let (block, at) = match std::mem::replace(&mut self.at, At::Broken) {
            At::Reading => self.read(w, buf).await?,
            At::Last { byte, ended } => {
                if !ended {
                    expect_eof(w, self.source).await?;
                }
                buf[0] = byte;
                (Block::End(1), At::Ended)
            }
            At::Failed(failed) => return Err(failed),
            At::Ended => (Block::End(0), At::Ended),
            At::Broken => return Err(disagree(crate::DriverFault::ResumedAfterFailure)),
        };
        self.at = at;
        Ok(block)
    }
    async fn read(
        &mut self,
        w: &mut impl Runs<Inline = I>,
        buf: &mut [u8],
    ) -> Result<(Block, At), Failed> {
        let room = if self.joins {
            self.owed.cap(buf.len())
        } else {
            buf.len()
        };
        let n = pull(w, self.source, &mut buf[..room]).await?;
        let Some(first) = NonZeroUsize::new(n) else {
            self.owed.finish().map_err(Failed::application)?;
            return Ok((Block::End(0), At::Ended));
        };
        self.owed.take(n).map_err(Failed::application)?;
        let whole = self.owed.is_done();
        self.joins |= matches!(self.source, Running::Reader(_)) && !whole && n < buf.len();
        let source = match &mut *self.source {
            Running::Reader(source) if self.joins => source,
            _ if !whole => return Ok((Block::More(first), At::Reading)),
            _ => {
                expect_eof(w, self.source).await?;
                return Ok((Block::End(n), At::Ended));
            }
        };
        let mut joining = Joining::new(w.patience());
        let (owed, last) = (&mut self.owed, self.last);
        let live = &mut *w;
        let found = poll_fn(move |cx| {
            let mut n = first;
            let mut read = |out: &mut [u8]| joining.poll(source, || live.alive(), cx, out);
            while !owed.is_done() && n.get() < buf.len() {
                let end = n.get() + owed.cap(buf.len() - n.get());
                let at = match read(&mut buf[n.get()..end]) {
                    None => At::Reading,
                    Some(Err(failed)) => At::Failed(failed),
                    Some(Ok(0)) => match owed.finish() {
                        Ok(()) => At::Ended,
                        Err(short) => At::Failed(Failed::application(short)),
                    },
                    Some(Ok(more)) => match owed.take(more) {
                        Ok(()) => {
                            n = n.saturating_add(more);
                            continue;
                        }
                        Err(wrong) => At::Failed(Failed::application(wrong)),
                    },
                };
                return Poll::Ready((n, at));
            }
            if !owed.is_done() {
                return Poll::Ready((n, At::Reading));
            }
            let byte = buf[n.get() - 1];
            let at = match read(&mut [0]) {
                None => At::Last { byte, ended: false },
                Some(Err(failed)) => At::Failed(failed),
                Some(Ok(0)) => match last {
                    LastBlock::AfterSource => At::Ended,
                    #[cfg(any(feature = "h2", test))]
                    LastBlock::AfterTrailers => At::Last { byte, ended: true },
                },
                Some(Ok(more)) => match Owed::NOTHING.check(more) {
                    Ok(()) => At::Ended,
                    Err(wrong) => At::Failed(Failed::application(wrong)),
                },
            };
            Poll::Ready((n, at))
        });
        let (n, at) = found.await;
        if !self.owed.is_done() {
            // An end goes out by itself, once these have.
            return Ok((Block::More(n), at));
        }
        if matches!(at, At::Ended) {
            return Ok((Block::End(n.get()), at));
        }
        if let Some(most) = NonZeroUsize::new(n.get() - 1) {
            return Ok((Block::More(most), at));
        }
        // There is nothing to send ahead of it.
        match at {
            At::Failed(failed) => Err(failed),
            At::Last { ended: false, .. } => {
                expect_eof(w, self.source).await?;
                Ok((Block::End(1), At::Ended))
            }
            _ => Ok((Block::End(1), At::Ended)),
        }
    }
}

/// Read a body that has been started.
async fn pull<W: Runs>(
    w: &mut W,
    source: &mut Running<W::Inline>,
    buf: &mut [u8],
) -> Result<usize, Failed> {
    match source {
        Running::Held(reader) => {
            poll_fn(move |cx| {
                w.alive()?;
                let read = Pin::new(&mut *reader).poll_read(cx, buf);
                read.map_err(Failed::application)
            })
            .await
        }
        Running::Reader(reader) | Running::Worker(reader) => w.source(reader, buf).await,
        Running::InPlace(_, reader) => loop {
            match reader.read(buf) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => w.alive()?,
                result => return result.map_err(Failed::application),
            }
        },
    }
}
/// The same for a source that has given all it may.
pub(super) async fn expect_eof<W: Runs>(
    w: &mut W,
    source: &mut Running<W::Inline>,
) -> Result<(), Failed> {
    let extra = pull(w, source, &mut [0]).await?;
    Owed::NOTHING.check(extra).map_err(Failed::application)
}

#[cfg(test)]
mod tests {
    use super::{
        LastBlock::{AfterSource, AfterTrailers},
        *,
    };
    use crate::{
        clock::hand,
        streaming::{Reader, drive::BLOCK, quiet::Patience},
        tuning::streaming::{JOINED_READS, JOINING},
    };
    use futures_lite::future::block_on;
    use std::{collections::VecDeque, task::Context};
    use straumr_base::time::Clock;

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
    /// How much room there was at each read that could wait, all of which have their own time.
    #[derive(Default)]
    struct Reads(Vec<usize>);
    impl Runs for Reads {
        fn alive(&self) -> Result<(), crate::streaming::drive::Gone> {
            Ok(())
        }
    }
    impl crate::streaming::drive::Sources for Reads {
        fn patience(&self) -> crate::streaming::quiet::Terms {
            None
        }
        type Inline = std::convert::Infallible;
        async fn source(&mut self, r: &mut Reader, b: &mut [u8]) -> Result<usize, Failed> {
            self.0.push(b.len());
            let read = poll_fn(|cx| Pin::new(&mut *r).poll_read(cx, b)).await;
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
                vec![Block::End(3)],
                None,
                vec![BLOCK],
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
                vec![BLOCK],
            ),
            (
                None,
                vec![Ok(b"abc"), Ok(b"")],
                vec![more(3), Block::End(0)],
                None,
                vec![BLOCK],
            ),
            (None, vec![Ok(b"")], vec![Block::End(0)], None, vec![BLOCK]),
            // That was seen to before the head went out.
            (Some(0), vec![], vec![Block::End(0)], None, vec![]),
        ] {
            let mut source = Running::Reader(Reader::plain(Steps(steps.into())));
            let mut body = Blocks::new(&mut source, length, AfterSource);
            let mut runs = Reads::default();
            let mut next = || block_on(body.next(&mut runs, &mut [0; BLOCK]));
            for block in blocks {
                assert_eq!(next().map_err(Failed::into_error).unwrap(), block);
            }
            // The end stays one.
            let after = next().map_err(|failed| failed.error.kind());
            assert_eq!(after, error.map_or(Ok(Block::End(0)), Err));
            assert_eq!(runs.0, reads);
        }
    }

    /// Gives what it has, piece by piece. One that is `None` is nothing for now, and for ever
    /// if it is the last.
    struct Script(VecDeque<Option<io::Result<Vec<u8>>>>);
    impl AsyncRead for Script {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            out: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            let Some(mut piece) = self.0.pop_front().expect("read again").transpose()? else {
                if self.0.is_empty() {
                    self.0.push_front(None);
                }
                return Poll::Pending;
            };
            let n = piece.len().min(out.len());
            out[..n].copy_from_slice(&piece[..n]);
            piece.drain(..n);
            if !piece.is_empty() {
                self.0.push_front(Some(Ok(piece)));
            }
            Poll::Ready(Ok(n))
        }
    }
    /// What each call gives until the source has nothing, is at its end or has failed.
    fn blocks(
        length: Option<usize>,
        last: LastBlock,
        clock: Option<(Patience, straumr_base::Shared<dyn Clock>)>,
        source: impl AsyncRead + Unpin + Send + 'static,
    ) -> Vec<Result<Block, io::ErrorKind>> {
        struct Plain(Option<(Patience, straumr_base::Shared<dyn Clock>)>);
        impl Runs for Plain {
            fn alive(&self) -> Result<(), crate::streaming::drive::Gone> {
                Ok(())
            }
        }
        impl crate::streaming::drive::Sources for Plain {
            type Inline = std::convert::Infallible;
            fn patience(&self) -> Option<(Patience, straumr_base::Shared<dyn Clock>)> {
                self.0.clone()
            }
        }
        let mut source = Running::Reader(Reader::plain(source));
        let mut body = Blocks::new(&mut source, length.map(|n| n as u64), last);
        let (mut runs, mut buf) = (Plain(clock), vec![0; BLOCK]);
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let mut all = Vec::new();
        loop {
            let next = std::pin::pin!(body.next(&mut runs, &mut buf)).poll(&mut cx);
            let Poll::Ready(next) = next else {
                return all;
            };
            let next = next.map_err(|failed| failed.error.kind());
            let over = !matches!(next, Ok(Block::More(_)));
            all.push(next);
            if over {
                return all;
            }
        }
    }
    fn more(n: usize) -> Result<Block, io::ErrorKind> {
        Ok(Block::More(NonZeroUsize::new(n).unwrap()))
    }

    #[test]
    fn pieces_that_are_ready_go_out_together() {
        const FAILS: io::ErrorKind = io::ErrorKind::InvalidData;
        const WRONG: io::ErrorKind = io::ErrorKind::Other;
        let piece = |n| Some(Ok(vec![b'x'; n]));
        let end = || piece(0);
        let fails = || Some(Err(FAILS.into()));
        let last = |n| Ok(Block::End(n));
        for (at, (length, tail, script, expected)) in [
            // A wait ends the block, and so does a full one.
            (
                None,
                AfterSource,
                vec![piece(1), piece(2), None],
                vec![more(3)],
            ),
            (
                None,
                AfterSource,
                vec![piece(1), piece(BLOCK), piece(1), end()],
                vec![more(BLOCK), more(2), last(0)],
            ),
            // What went wrong behind the bytes comes after them.
            (
                None,
                AfterSource,
                vec![piece(1), piece(2), fails()],
                vec![more(3), Err(FAILS)],
            ),
            (
                Some(9),
                AfterSource,
                vec![piece(1), piece(2), fails()],
                vec![more(3), Err(FAILS)],
            ),
            (
                Some(9),
                AfterSource,
                vec![piece(1), piece(2), end()],
                vec![more(3), Err(WRONG)],
            ),
            // An end that is there costs no block of its own.
            (
                Some(3),
                AfterSource,
                vec![piece(1), piece(2), end()],
                vec![last(3)],
            ),
            // Something else is waited for behind it.
            (
                Some(3),
                AfterTrailers,
                vec![piece(1), piece(2), end()],
                vec![more(2), last(1)],
            ),
            // The source may be waiting for somebody to see what there is.
            (
                Some(3),
                AfterSource,
                vec![piece(1), piece(2), None],
                vec![more(2)],
            ),
            (
                Some(3),
                AfterSource,
                vec![piece(1), piece(2), None, end()],
                vec![more(2), last(1)],
            ),
            (
                Some(3),
                AfterSource,
                vec![piece(1), piece(2), fails()],
                vec![more(2), Err(FAILS)],
            ),
            (
                Some(3),
                AfterSource,
                vec![piece(1), piece(3)],
                vec![more(2), Err(WRONG)],
            ),
            // Also if pieces have joined in another block than the last.
            (
                Some(BLOCK + 2),
                AfterSource,
                vec![piece(1), piece(BLOCK + 1), None],
                vec![more(BLOCK), more(1)],
            ),
            // The end of the length is that of the buffer.
            (
                Some(BLOCK),
                AfterSource,
                vec![piece(1), piece(BLOCK - 1), None],
                vec![more(BLOCK - 1)],
            ),
            (
                Some(BLOCK),
                AfterSource,
                vec![piece(1), piece(BLOCK - 1), end()],
                vec![last(BLOCK)],
            ),
            // Nothing was joined, and nothing goes ahead.
            (Some(3), AfterSource, vec![piece(3), None], vec![]),
        ]
        .into_iter()
        .enumerate()
        {
            assert_eq!(
                blocks(length, tail, None, Script(script.into())),
                expected,
                "{at}"
            );
        }
    }

    /// Whatever a source makes of a read that finds nothing, the last byte alone is held back
    /// from then on.
    #[test]
    fn a_read_that_was_tried_moves_the_last_block_as_well() {
        /// Reads as much as there was room for when it was first asked, once it has said that
        /// it has nothing.
        struct Ahead(usize, Option<usize>);
        impl AsyncRead for Ahead {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _: &mut Context<'_>,
                out: &mut [u8],
            ) -> Poll<io::Result<usize>> {
                if self.0 == BLOCK + 2 {
                    self.0 -= 1;
                    return Poll::Ready(Ok(1));
                }
                if self.0 == 0 {
                    return Poll::Pending;
                }
                let Some(n) = self.1.take() else {
                    self.1 = Some(out.len().min(self.0));
                    return Poll::Pending;
                };
                self.0 -= n;
                Poll::Ready(Ok(n))
            }
        }
        let seen = blocks(Some(BLOCK + 2), AfterSource, None, Ahead(BLOCK + 2, None));
        assert_eq!(seen, [more(1), more(BLOCK - 1), more(1)]);
    }

    #[test]
    fn joining_has_its_bounds() {
        /// Gives a byte, and takes so long for that.
        struct Bytes(std::time::Duration);
        impl AsyncRead for Bytes {
            fn poll_read(
                self: Pin<&mut Self>,
                _: &mut Context<'_>,
                out: &mut [u8],
            ) -> Poll<io::Result<usize>> {
                hand::pass(self.0);
                out[0] = b'x';
                Poll::Ready(Ok(1))
            }
        }
        /// Gives a byte, and is late with whatever comes then, which can be nothing.
        struct Late(Option<Poll<io::Result<usize>>>, bool);
        impl AsyncRead for Late {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _: &mut Context<'_>,
                _: &mut [u8],
            ) -> Poll<io::Result<usize>> {
                if !std::mem::replace(&mut self.1, true) {
                    return Poll::Ready(Ok(1));
                }
                hand::pass(SILENCE);
                self.0.take().expect("read again")
            }
        }
        const SILENCE: std::time::Duration = std::time::Duration::from_secs(5);
        let clock = || {
            let cfg = crate::streaming::Config {
                silence: straumr_base::time::Timeout::After(SILENCE),
                ..crate::streaming::Config::default()
            };
            Some((Patience::of(&cfg), hand::clock()))
        };
        struct Limited(straumr_base::time::Reading);
        impl Runs for Limited {
            fn alive(&self) -> Result<(), crate::streaming::drive::Gone> {
                if hand::now() >= self.0 {
                    Err(crate::streaming::drive::Gone::Cancelled(
                        crate::Cancelled::ConnectionDeadline,
                    ))
                } else {
                    Ok(())
                }
            }
        }
        impl crate::streaming::drive::Sources for Limited {
            fn patience(&self) -> crate::streaming::quiet::Terms {
                None
            }
            type Inline = std::convert::Infallible;
        }
        for second in [Poll::Ready(Ok(1)), Poll::Pending] {
            let mut runs = Limited(hand::now() + SILENCE);
            let mut source = Running::Reader(Reader::plain(Late(Some(second), false)));
            let length = None;
            let mut body = Blocks::new(&mut source, length, AfterSource);
            let mut next = || block_on(body.next(&mut runs, &mut [0; BLOCK]));
            assert_eq!(
                next().map_err(Failed::into_error).unwrap(),
                Block::More(NonZeroUsize::MIN)
            );
            assert_eq!(
                next().unwrap_err().cause,
                crate::FailureCause::Cancelled(crate::Cancelled::ConnectionDeadline)
            );
        }
        let long = JOINED_READS + 5;
        let quick = blocks(
            Some(long),
            AfterSource,
            clock(),
            Bytes(std::time::Duration::ZERO),
        );
        assert_eq!(quick[0], more(JOINED_READS + 1));
        let slow = blocks(Some(long), AfterSource, clock(), Bytes(JOINING));
        assert_eq!(slow[0], more(2));
        let own = || Poll::Ready(Err(io::ErrorKind::InvalidData.into()));
        for (says, length, expected) in [
            (Poll::Ready(Ok(0)), None, io::ErrorKind::TimedOut),
            (Poll::Ready(Ok(1)), None, io::ErrorKind::TimedOut),
            (Poll::Ready(Ok(1)), Some(2), io::ErrorKind::TimedOut),
            (Poll::Pending, None, io::ErrorKind::TimedOut),
            (own(), None, io::ErrorKind::InvalidData),
        ] {
            let seen = blocks(length, AfterSource, clock(), Late(Some(says), false));
            assert_eq!(seen, [more(1), Err(expected)]);
        }
    }
}
