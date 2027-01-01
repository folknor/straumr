pub(crate) mod budget;
mod content;
pub(crate) use content::{Content, Producer};
mod length;
use length::Checked;
mod multipart;
pub use multipart::Multipart;
#[cfg(feature = "blocking")]
mod blocking;
#[cfg(feature = "blocking")]
pub use blocking::ReaderService;

use super::*;

use futures_lite::{AsyncRead, Stream};
#[cfg(feature = "blocking")]
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
#[cfg(any(test, feature = "blocking"))]
use std::sync::Arc;
use std::{
    pin::Pin,
    task::{Context, Poll},
};

#[cfg(feature = "blocking")]
use straumr_base::wakers::QuietWaker;
use straumr_base::{nothing_locked, panics::Contained};
#[cfg(feature = "blocking")]
use straumr_host::{NamedThread, ThreadRole};

/// One stage of a body on its way, of a request or of a response. What it fails with is final and
/// is the error that the caller gets.
///
/// No `io::Error` goes through here, and nothing makes a stage of any `AsyncRead`. The errors of
/// an application's reader come in at [`Guarded`], [`Chunks`] and `Pipe`, each through
/// [`Error::reader`]. A `?` in its place would take the failure of another response, which such a
/// reader may well read from, for one of this request.
pub(crate) trait BodySource: Send {
    /// Zero is the end, or `out` has no room.
    fn poll_read(&mut self, cx: &mut Context<'_>, out: &mut [u8]) -> Poll<Result<usize>>;
}
pub(crate) type Reader = Box<dyn BodySource>;

impl dyn BodySource + '_ {
    pub(crate) async fn read(&mut self, out: &mut [u8]) -> Result<usize> {
        std::future::poll_fn(|cx| self.poll_read(cx, out)).await
    }
    /// Adds the rest to `data`, also what came before a failure. If it is given up, `data` has
    /// what was read by then.
    pub(crate) async fn read_to_end(&mut self, data: &mut Vec<u8>) -> Result<usize> {
        struct Filled<'a>(&'a mut Vec<u8>, usize);
        impl Drop for Filled<'_> {
            fn drop(&mut self) {
                self.0.truncate(self.1);
            }
        }
        let start = data.len();
        let mut filled = Filled(data, start);
        loop {
            let Filled(data, len) = &mut filled;
            if *len == data.len() {
                data.reserve(32);
                data.resize(data.capacity(), 0);
            }
            match self.read(&mut data[*len..]).await? {
                0 => return Ok(*len - start),
                n => *len += n,
            }
        }
    }
}

/// Bytes of the application's. Their owner can be a type of its own, which can panic as it is
/// dropped, however few bytes there are. So they are never taken out of here.
pub(crate) struct Given(Contained<Bytes>);
impl Given {
    fn new(bytes: impl Into<Bytes>) -> Self {
        Self(Contained::new(bytes.into()))
    }
}
impl Clone for Given {
    fn clone(&self) -> Self {
        Self::new(Bytes::clone(&self.0))
    }
}
impl std::ops::Deref for Given {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}

/// What is left to read of some bytes.
struct Unread {
    bytes: Given,
    at: usize,
}
impl Unread {
    fn new(bytes: Given) -> Self {
        Self { bytes, at: 0 }
    }
    fn is_empty(&self) -> bool {
        self.at == self.bytes.len()
    }
    fn take(&mut self, out: &mut [u8]) -> usize {
        let rest = &self.bytes[self.at..];
        let n = rest.len().min(out.len());
        out[..n].copy_from_slice(&rest[..n]);
        self.at += n;
        n
    }
}
impl BodySource for Unread {
    fn poll_read(&mut self, _: &mut Context<'_>, out: &mut [u8]) -> Poll<Result<usize>> {
        Poll::Ready(Ok(self.take(out)))
    }
}

/// A replayable byte string or a one-shot reader. A declared length is checked
/// against EOF including a final read for excess bytes.
pub struct Body {
    source: Source,
}
enum Source {
    Bytes(Given),
    Stream(Reader, Option<u64>),
}
impl Body {
    pub fn empty() -> Self {
        Self::bytes(Vec::new())
    }
    pub fn bytes(data: impl Into<Bytes>) -> Self {
        Self {
            source: Source::Bytes(Given::new(data)),
        }
    }
    /// Reads from `reader` as the connection takes it. That can happen in the task
    /// that drives the connection, and so can the drop of a reader whose request
    /// is over. Neither may block: least of all may it wait for another request of
    /// the same client, which can need this very connection or its place. See
    /// `Self::reader` for one that blocks as it reads.
    ///
    /// If the reader panics while the connection reads from it, its request fails, as it does with
    /// an error. One with a declared length of zero is read before there is a connection, and there
    /// the panic goes on in the task of the caller.
    pub fn stream(reader: impl AsyncRead + Unpin + Send + 'static, length: Option<u64>) -> Self {
        Self::sourced(Guarded(Contained::new(reader)), length)
    }
    fn sourced(source: impl BodySource + 'static, length: Option<u64>) -> Self {
        Self {
            source: Source::Stream(Box::new(source), length),
        }
    }
    #[cfg(feature = "tokio")]
    pub fn tokio(
        reader: impl tokio::io::AsyncRead + Unpin + Send + 'static,
        length: Option<u64>,
    ) -> Self {
        use tokio_util::compat::TokioAsyncReadCompatExt;
        Self::stream(reader.compat(), length)
    }
    pub(crate) fn length(&self) -> Option<u64> {
        match &self.source {
            Source::Bytes(b) => Some(b.len() as u64),
            Source::Stream(_, length) => *length,
        }
    }
    pub(crate) async fn prepare(self) -> Result<Content> {
        match self.source {
            Source::Bytes(bytes) => Ok(Content::Bytes(bytes)),
            Source::Stream(source, Some(0)) => {
                let mut reader = Checked::new(source, Some(0));
                std::future::poll_fn(|cx| reader.poll_read(cx, &mut [0])).await?;
                Ok(Content::VerifiedEmpty)
            }
            Source::Stream(source, length) => Ok(Content::Stream(
                source,
                length.and_then(std::num::NonZeroU64::new),
            )),
        }
    }
    pub(crate) fn open(self) -> Reader {
        match self.source {
            Source::Bytes(b) => Box::new(Unread::new(b)),
            Source::Stream(source, length) => Box::new(Checked::new(source, length)),
        }
    }
    pub(crate) fn is_empty(&self) -> bool {
        matches!(&self.source,Source::Bytes(b) if b.is_empty())
    }
}
/// The caller's reader. It goes wherever its request is dropped: with an answer
/// under way, beside other readers, in a task that is being taken down. A panic
/// there would cost other requests their answers, and a second one the process.
struct Guarded<R>(Contained<R>);
impl<R: AsyncRead + Unpin + Send> BodySource for Guarded<R> {
    fn poll_read(&mut self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<Result<usize>> {
        nothing_locked();
        let n =
            std::task::ready!(Pin::new(&mut *self.0).poll_read(cx, buf)).map_err(Error::reader)?;
        // Checked and the upload pump both account for exactly this many bytes.
        let count = straumr_base::Transfer::Read.check(buf.len(), n);
        Poll::Ready(count.map_err(Error::impossible_count))
    }
}

/// The caller's stream, and apart from it the chunk that is being read: each can panic as it is
/// dropped.
struct Chunks<S> {
    stream: Option<Contained<Pin<Box<S>>>>,
    chunk: Option<Unread>,
}
impl<S> Chunks<S> {
    /// The owner of a chunk is let go with its last byte, and not at the next read.
    fn hand_over(&mut self, out: &mut [u8]) -> usize {
        let Some(chunk) = &mut self.chunk else {
            return 0;
        };
        let n = chunk.take(out);
        if chunk.is_empty() {
            self.chunk = None;
        }
        n
    }
}
impl<S: Stream<Item = io::Result<Bytes>> + Send> BodySource for Chunks<S> {
    fn poll_read(&mut self, cx: &mut Context<'_>, out: &mut [u8]) -> Poll<Result<usize>> {
        if out.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.chunk.is_some() {
            return Poll::Ready(Ok(self.hand_over(out)));
        }
        for _ in 0..crate::tuning::body::EMPTY_CHUNKS {
            let Some(stream) = &mut self.stream else {
                return Poll::Ready(Ok(0));
            };
            nothing_locked();
            match std::task::ready!(stream.as_mut().poll_next(cx)) {
                Some(Ok(bytes)) => {
                    let bytes = Given::new(bytes);
                    if !bytes.is_empty() {
                        self.chunk = Some(Unread::new(bytes));
                        return Poll::Ready(Ok(self.hand_over(out)));
                    }
                }
                Some(Err(error)) => return Poll::Ready(Err(Error::reader(error))),
                None => {
                    self.stream = None;
                    return Poll::Ready(Ok(0));
                }
            }
        }
        // Even a stream of only empty chunks must let the connection check its deadlines and
        // drive the other requests.
        straumr_base::time::repoll(cx.waker());
        Poll::Pending
    }
}

impl Body {
    /// Upload a fallible byte stream with backpressure. An error from the
    /// stream aborts this exchange, including when a length was supplied.
    pub fn chunks<S>(stream: S, length: Option<u64>) -> Self
    where
        S: Stream<Item = io::Result<Bytes>> + Send + 'static,
    {
        let stream = Some(Contained::new(Box::pin(stream)));
        Self::sourced(
            Chunks {
                stream,
                chunk: None,
            },
            length,
        )
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use futures_lite::{
        future::{block_on, poll_once},
        io::Cursor,
    };

    pub(crate) fn bytes(bytes: &[u8]) -> Reader {
        Box::new(Unread::new(Given::new(bytes.to_vec())))
    }

    #[test]
    fn only_verified_final_blocks_end_with_the_last_byte() {
        block_on(async {
            for width in 1..=9 {
                for declared in [None, Some(8)] {
                    let bytes = b"12345678";
                    let mut producer = Body::stream(Cursor::new(bytes), declared)
                        .prepare()
                        .await
                        .unwrap()
                        .open()
                        .unwrap();
                    let mut out = Vec::new();
                    let mut buf = vec![0; width];
                    loop {
                        let block = std::future::poll_fn(|cx| producer.poll_block(cx, &mut buf))
                            .await
                            .unwrap();
                        out.extend_from_slice(&buf[..block.size]);
                        if block.last {
                            assert_eq!(block.size == 0, declared.is_none());
                            break;
                        }
                        assert!(block.size > 0);
                        if declared.is_some() {
                            assert!(out.len() < bytes.len());
                        }
                    }
                    assert_eq!(out, bytes);
                }
            }
        });
    }

    /// Whatever the source says after its error, and whether the length was given or not.
    #[test]
    fn a_body_that_has_failed_never_ends_well() {
        struct Fails(u8);
        impl Fails {
            fn next(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                self.0 += 1;
                match self.0 {
                    1 => {
                        buf[0] = 7;
                        Ok(1)
                    }
                    2 => Err(io::ErrorKind::PermissionDenied.into()),
                    _ => Ok(0),
                }
            }
        }
        impl AsyncRead for Fails {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _: &mut Context<'_>,
                buf: &mut [u8],
            ) -> Poll<io::Result<usize>> {
                Poll::Ready(self.next(buf))
            }
        }
        #[cfg(feature = "blocking")]
        impl io::Read for Fails {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                self.next(buf)
            }
        }
        // Every read gives the very same error, and not only one like it.
        let fails = |mut body: Reader, expected: &str| {
            let mut bytes = Vec::new();
            let mut fail = || block_on(body.read_to_end(&mut bytes)).unwrap_err();
            let first = fail();
            for _ in 0..2 {
                let error = fail();
                assert_eq!(format!("{:?}", error.body_failure().unwrap()), expected);
                match (first.body_failure(), error.body_failure()) {
                    (
                        Some(RequestBodyFailure::Reader(first)),
                        Some(RequestBodyFailure::Reader(again)),
                    ) => assert!(Arc::ptr_eq(first, again)),
                    (first, again) => assert_eq!(format!("{first:?}"), format!("{again:?}")),
                }
            }
            bytes
        };
        for length in [None, Some(1), Some(2)] {
            let chunks = || {
                let bytes = Ok(Bytes::from_static(&[7]));
                futures_lite::stream::iter([bytes, Err(io::ErrorKind::PermissionDenied.into())])
            };
            for body in [
                Body::stream(Fails(0), length),
                Body::chunks(chunks(), length),
                #[cfg(feature = "blocking")]
                Body::reader(Fails(0), length),
                #[cfg(feature = "blocking")]
                Multipart::new()
                    .part("a", None, "a/b", Body::reader(Fails(0), length))
                    .finish()
                    .unwrap()
                    .0,
            ] {
                fails(body.open(), "Reader(Kind(PermissionDenied))");
            }
        }
        // It is too long, and then there is no more.
        for (bytes, length) in [("ab", 0), ("ab", 1)] {
            let source = futures_lite::stream::iter(
                bytes
                    .bytes()
                    .take(usize::try_from(length).unwrap() + 1)
                    .map(|b| Ok(Bytes::from(vec![b]))),
            );
            let body = Body::chunks(source, Some(length)).open();
            assert_eq!(fails(body, "Length(Long)"), b"");
        }
        // Nor does one end well whose reader has panicked.
        struct Panics(bool);
        impl AsyncRead for Panics {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _: &mut Context<'_>,
                _: &mut [u8],
            ) -> Poll<io::Result<usize>> {
                assert!(std::mem::replace(&mut self.0, true), "reader");
                Poll::Ready(Ok(0))
            }
        }
        let mut body = Body::stream(Panics(false), None).open();
        let read = std::panic::AssertUnwindSafe(|| block_on(body.read(&mut [0])));
        assert!(std::panic::catch_unwind(read).is_err());
        fails(body, "Panicked");
    }

    /// The multipart/form-data encoding algorithm of the HTML standard.
    #[test]
    fn the_names_of_parts_are_written_as_browsers_do_it() {
        use straumr_test_support::multipart as plain;
        for (name, sent, filename, file) in [
            ("a", "a", "b.txt", "b.txt"),
            ("a\"; filename=\"x", "a%22; filename=%22x", "\"\"", "%22%22"),
            ("a\\", "a\\", "C:\\b\\", "C:\\b\\"),
            ("a\\\"", "a\\%22", "%22%", "%22%"),
            (
                "a\nb\rc\r\nd\n\r",
                "a%0D%0Ab%0D%0Ac%0D%0Ad%0D%0A%0D%0A",
                "a\nb\rc\r\nd",
                "a%0Ab%0Dc%0D%0Ad",
            ),
            ("bl\u{e5} b;c", "bl\u{e5} b;c", "", ""),
        ] {
            let (body, kind) = Multipart::new()
                .part(name, Some(filename), "a/b", Body::bytes("data"))
                .finish()
                .unwrap();
            let mut wire = Vec::new();
            block_on(body.open().read_to_end(&mut wire)).unwrap();
            let head = format!(
                "\r\nContent-Disposition: form-data; name=\"{sent}\"; filename=\"{file}\"\r\nContent-Type: a/b\r\n\r\n"
            );
            let text = std::str::from_utf8(&wire).unwrap();
            assert!(text.contains(&head), "{text}");
            let limits = plain::Limits {
                parts: 1,
                header: 1000,
                part: 1000,
                total: 1000,
            };
            let boundary = kind.split_once("boundary=").unwrap().1;
            let form = plain::read(&wire, boundary, limits, |_| Default::default());
            assert_eq!((form.end, form.parts.len()), (plain::End::Good, 1));
            assert_eq!(form.parts[0].head.name, sent);
            assert_eq!(form.parts[0].head.filename.as_deref(), Some(file));
        }
    }

    #[test]
    fn empty_upload_chunks_yield_without_ending_the_body() {
        let count = crate::tuning::body::EMPTY_CHUNKS;
        let empty = std::iter::repeat_with(|| Ok(Bytes::new())).take(count);
        let data = [Ok(Bytes::from_static(b"a")), Ok(Bytes::from_static(b"b"))];
        let chunks = futures_lite::stream::iter(empty.chain(data));
        let mut body = Body::chunks(chunks, Some(2)).open();
        assert!(block_on(poll_once(body.read(&mut [0]))).is_none());
        let mut bytes = Vec::new();
        block_on(body.read_to_end(&mut bytes)).unwrap();
        assert_eq!(bytes, b"ab");
    }

    #[test]
    fn a_read_that_is_given_up_leaves_only_what_it_read() {
        let chunks = futures_lite::stream::iter([Ok(Bytes::from_static(b"abc"))]);
        let chunks = futures_lite::StreamExt::chain(chunks, futures_lite::stream::pending());
        let mut body = Body::chunks(chunks, None).open();
        let mut bytes = b"x".to_vec();
        assert!(block_on(poll_once(body.read_to_end(&mut bytes))).is_none());
        assert_eq!(bytes, b"xabc");
    }

    #[test]
    fn an_upload_cannot_count_more_bytes_than_the_buffer_holds() {
        struct TooMany;
        impl AsyncRead for TooMany {
            fn poll_read(
                self: Pin<&mut Self>,
                _: &mut Context<'_>,
                buf: &mut [u8],
            ) -> Poll<io::Result<usize>> {
                Poll::Ready(Ok(buf.len() + 1))
            }
        }
        for length in [None, Some(2), Some(3)] {
            let mut body = Body::stream(TooMany, length).open();
            let error = block_on(body.read(&mut [0])).unwrap_err();
            let count = std::error::Error::source(&error).unwrap().source().unwrap();
            let count: &straumr_base::BadCount = count.downcast_ref().unwrap();
            assert_eq!((count.offered, count.reported), (1, 2));
            assert!(format!("{error:?}").contains("ImpossibleCount"));
            let shown = straumr_base::OperatorError::new(&error).to_string();
            assert!(shown.contains("ImpossibleCount"), "{shown}");
            assert!(matches!(
                error.body_failure(),
                Some(RequestBodyFailure::ImpossibleCount(_))
            ));
        }
        // The count of a stream that the reader reads from is the reader's own error.
        let below = straumr_base::Transfer::Read.check(1, 2).unwrap_err();
        let error = Error::reader(below.into());
        assert!(matches!(
            error.body_failure(),
            Some(RequestBodyFailure::Reader(_))
        ));
    }

    /// What another response said as it failed is no word on this request, however it comes in.
    #[test]
    fn the_failure_of_another_response_is_the_readers() {
        fn failed() -> io::Error {
            Error::new(crate::Reason::Truncated).into_read()
        }
        struct Other;
        impl AsyncRead for Other {
            fn poll_read(
                self: Pin<&mut Self>,
                _: &mut Context<'_>,
                _: &mut [u8],
            ) -> Poll<io::Result<usize>> {
                Poll::Ready(Err(failed()))
            }
        }
        #[cfg(feature = "blocking")]
        struct Blocks(u8);
        #[cfg(feature = "blocking")]
        impl io::Read for Blocks {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                self.0 += 1;
                match self.0 {
                    1 => Err(io::ErrorKind::Interrupted.into()),
                    _ => Err(failed()),
                }
            }
        }
        for body in [
            Body::stream(Other, None),
            Body::chunks(futures_lite::stream::iter([Err(failed())]), None),
            #[cfg(feature = "blocking")]
            Body::reader(Blocks(0), None),
        ] {
            let error = block_on(body.open().read(&mut [0])).unwrap_err();
            assert_eq!(error.kind(), ErrorKind::RequestBody);
            let Some(RequestBodyFailure::Reader(io)) = error.body_failure() else {
                panic!("{error:?}");
            };
            assert!(io.get_ref().unwrap().is::<Error>());
        }
    }

    /// The owner of the application's bytes panics as it is dropped, twice over, and none of it
    /// gets away, wherever the bytes are by then.
    #[test]
    fn bytes_whose_owner_panics_cost_nobody_anything() {
        use straumr_test_support::hostile::Payload;
        struct Owner(
            Vec<u8>,
            #[expect(dead_code, reason = "panics as it is dropped")] Payload,
        );
        impl AsRef<[u8]> for Owner {
            fn as_ref(&self) -> &[u8] {
                &self.0
            }
        }
        let (first, dropped) = Payload::counted();
        let owned = |bytes: &[u8]| Bytes::from_owner(Owner(bytes.to_vec(), first.another()));

        // The second and third part are never reached.
        let waits = Body::chunks(futures_lite::stream::pending(), None);
        let form = Multipart::new()
            .part("a", None, "a/b", waits)
            .part("b", None, "a/b", Body::bytes(owned(b"b")))
            .part("c", None, "a/b", Body::bytes(owned(b"c")));
        let mut form = form.finish().unwrap().0.open();
        assert!(block_on(poll_once(form.read_to_end(&mut Vec::new()))).is_none());
        drop(form);
        assert_eq!(dropped.count(), 2);

        // An empty chunk has an owner too.
        let chunks = [b"" as &[u8], b"ab", b""].map(|bytes| Ok(owned(bytes)));
        let mut body = Body::chunks(futures_lite::stream::iter(chunks), Some(2)).open();
        let mut bytes = Vec::new();
        block_on(body.read_to_end(&mut bytes)).unwrap();
        assert_eq!(bytes, b"ab");
        assert_eq!(dropped.count(), 5);
        drop(body);

        // A chunk that is read to its end is let go at once.
        let chunks = futures_lite::stream::iter([Ok(owned(b"ab"))]);
        let chunks = futures_lite::StreamExt::chain(chunks, futures_lite::stream::pending());
        let mut body = Body::chunks(chunks, None).open();
        assert_eq!(block_on(body.read(&mut [0; 9])).unwrap(), 2);
        assert_eq!(dropped.count(), 6);

        // Each of these is once the last to have the bytes.
        let content = || block_on(Body::bytes(owned(b"ab")).prepare()).unwrap();
        drop(content());
        assert_eq!(dropped.count(), 7);
        drop(content().open());
        assert_eq!(dropped.count(), 8);
        let again = content().again();
        assert_eq!(dropped.count(), 8);
        drop(again);
        assert_eq!(dropped.count(), 9);
        let redirected = content().redirect();
        assert_eq!(dropped.count(), 9);
        drop(redirected);
        assert_eq!(dropped.count(), 10);
        straumr_base::panics::discard(first);
    }
}

#[cfg(all(test, feature = "blocking"))]
mod blocking_tests {
    use super::*;
    use futures_lite::future::{block_on, poll_once};
    use std::sync::mpsc;
    use straumr_test_support::hostile::{Dropped, Payload};

    #[test]
    fn a_blocking_upload_reuses_the_buffer_across_partial_reads() {
        let bytes: Vec<_> = (0..=255)
            .cycle()
            .take(2 * crate::tuning::body::BLOCKING_READER_BUFFER + 7)
            .collect();
        let mut reader =
            Body::reader(io::Cursor::new(bytes.clone()), Some(bytes.len() as u64)).open();
        let mut chunk = [0; 997];
        let mut got = Vec::new();
        loop {
            let n = block_on(reader.read(&mut chunk)).unwrap();
            if n == 0 {
                break;
            }
            got.extend_from_slice(&chunk[..n]);
        }
        assert_eq!(got, bytes);
    }

    #[test]
    fn a_blocking_upload_stops_at_the_first_eof() {
        struct Growing(u8);
        impl io::Read for Growing {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                self.0 += 1;
                match self.0 {
                    1 | 3 => {
                        buf[0] = self.0;
                        Ok(1)
                    }
                    _ => Ok(0),
                }
            }
        }
        for length in [None, Some(1)] {
            let mut body = Body::reader(Growing(0), length).open();
            let mut bytes = Vec::new();
            block_on(body.read_to_end(&mut bytes)).unwrap();
            assert_eq!(bytes, [1]);
        }
    }

    #[test]
    fn a_blocking_upload_retries_an_interrupted_eof_probe() {
        struct Interrupted(u8);
        impl io::Read for Interrupted {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                self.0 += 1;
                match self.0 {
                    1 => {
                        buf[0] = 7;
                        Ok(1)
                    }
                    2 => Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        Payload::depth(2),
                    )),
                    _ => Ok(0),
                }
            }
        }
        let mut body = Body::reader(Interrupted(0), Some(1)).open();
        let mut bytes = Vec::new();
        block_on(body.read_to_end(&mut bytes)).unwrap();
        assert_eq!(bytes, [7]);
    }

    #[test]
    fn a_blocking_upload_checks_counts_before_filling_the_pipe() {
        struct TooMany;
        impl io::Read for TooMany {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                Ok(buf.len() + 1)
            }
        }
        let mut reader = Body::reader(TooMany, None).open();
        assert_eq!(block_on(reader.read(&mut [])).unwrap(), 0);
        assert!(matches!(
            block_on(reader.read(&mut [0])).unwrap_err().body_failure(),
            Some(RequestBodyFailure::ImpossibleCount(_))
        ));
    }

    #[cfg(all(target_os = "linux", target_pointer_width = "64"))]
    #[test]
    fn reader_start_refusal_releases_admission_and_reports_once() {
        let one = std::num::NonZeroUsize::MIN;
        let service = ReaderService::new(one, one);
        for _ in 0..2 {
            let thread = NamedThread::new(ThreadRole::Read).with_stack_size(1 << 60);
            let mut reader =
                Body::reader_thread(service.clone(), io::empty(), Some(0), thread).open();
            let (read, events) = straumr_diagnostics::gather(|| block_on(reader.read(&mut [0])));
            let failure = read.unwrap_err();
            assert_eq!(failure.kind(), ErrorKind::Local(LocalKind::ReaderThread));
            assert!(failure.body_failure().is_none());
            let error = std::error::Error::source(&failure)
                .unwrap()
                .downcast_ref::<io::Error>()
                .unwrap();
            assert!(error.raw_os_error().is_some());
            assert_eq!(
                events,
                [straumr_host::telemetry::Event::ThreadStartFailed {
                    role: ThreadRole::Read,
                    kind: error.kind()
                }]
            );
            let mut next = Body::reader_on(service.clone(), io::empty(), None).open();
            assert_eq!(block_on(next.read(&mut [0])).unwrap(), 0);
        }
    }

    #[derive(Clone, Copy, Debug)]
    enum Ends {
        Reads,
        Fails,
        Panics,
    }

    /// Waits to be let go, and then ends with something that panics when it is dropped, as it
    /// does itself.
    struct Held {
        reads: mpsc::Sender<()>,
        go_on: mpsc::Receiver<()>,
        ends: Ends,
        carries: Option<Payload>,
        _own: Payload,
    }
    impl Held {
        /// With the number of drops: the reader, and what the read gives if that is a failure.
        fn new(ends: Ends) -> (Self, mpsc::Receiver<()>, mpsc::Sender<()>, Dropped) {
            let (reads, reading) = mpsc::channel();
            let (release, go_on) = mpsc::channel();
            let (own, dropped) = Payload::counted();
            let held = Self {
                reads,
                go_on,
                ends,
                carries: (!matches!(ends, Ends::Reads)).then(|| own.another()),
                _own: own,
            };
            (held, reading, release, dropped)
        }
    }
    impl io::Read for Held {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            let _told = self.reads.send(());
            let _released = self.go_on.recv();
            match self.ends {
                Ends::Reads => Ok(0),
                Ends::Fails => Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    self.carries.take().unwrap(),
                )),
                Ends::Panics => std::panic::panic_any(self.carries.take().unwrap()),
            }
        }
    }

    #[test]
    fn a_readers_own_quota_error_stays_its_own() {
        struct Full;
        impl io::Read for Full {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::ErrorKind::QuotaExceeded.into())
            }
        }
        let error = block_on(Body::reader(Full, Some(0)).prepare())
            .err()
            .unwrap();
        assert_eq!(error.kind(), ErrorKind::RequestBody);
        assert!(matches!(
            error.body_failure(),
            Some(RequestBodyFailure::Reader(e)) if e.kind() == io::ErrorKind::QuotaExceeded
        ));
    }

    #[test]
    fn a_reader_keeps_its_place_until_the_worker_returns() {
        let one = std::num::NonZeroUsize::MIN;
        let service = ReaderService::new(one, one);
        let (held, reading, release, _) = Held::new(Ends::Reads);
        let mut first = Body::reader_on(service.clone(), held, None).open();
        assert!(block_on(poll_once(first.read(&mut [0]))).is_none());
        reading
            .recv_timeout(straumr_test_support::patience())
            .unwrap();
        drop(first);
        let another = || Body::reader_on(service.clone(), io::empty(), Some(0)).open();
        let mut queued = another();
        assert!(block_on(poll_once(queued.read(&mut [0]))).is_none());
        assert_eq!(
            block_on(another().read(&mut [0])).unwrap_err().kind(),
            ErrorKind::Local(LocalKind::ReaderAdmission)
        );
        let refused = Body::reader_on(service.clone(), io::empty(), Some(0));
        let error = block_on(poll_once(refused.prepare()))
            .expect("full reader service")
            .err()
            .unwrap();
        assert_eq!(error.kind(), ErrorKind::Local(LocalKind::ReaderAdmission));
        assert!(error.body_failure().is_none());
        assert_eq!(
            error.diagnostic(),
            crate::model::HttpFailure::Local(Some(io::ErrorKind::QuotaExceeded))
        );
        assert_eq!(io::Error::from(error).kind(), io::ErrorKind::QuotaExceeded);
        drop(queued);
        let mut next = another();
        assert!(block_on(poll_once(next.read(&mut [0]))).is_none());
        release.send(()).unwrap();
        assert_eq!(block_on(next.read(&mut [0])).unwrap(), 0);
    }

    /// The request is given up while a thread reads for it, and that drops the reader and what
    /// came of the read. The process would end if a panic got away, so it is one of its own.
    #[test]
    fn a_blocking_read_that_nobody_waits_for_ends_no_process() {
        use straumr_test_support::child;
        const NAME: &str = "body::blocking_tests::the_child_gives_up_its_reads";
        let mut command = child::command(NAME, "");
        command.arg("--ignored");
        child::run(&mut command, NAME, "");
    }

    #[test]
    #[ignore = "run in a process of its own by the test that wants to see it survive"]
    fn the_child_gives_up_its_reads() {
        use straumr_test_support::child;
        const NAME: &str = "body::blocking_tests::the_child_gives_up_its_reads";
        if !child::enter(NAME, "") {
            return;
        }
        for (ends, drops) in [(Ends::Reads, 1), (Ends::Fails, 2), (Ends::Panics, 2)] {
            let (held, reading, release, dropped) = Held::new(ends);
            let mut reader = Body::reader(held, None).open();
            let first = block_on(poll_once(reader.read(&mut [0])));
            assert!(first.is_none());
            reading
                .recv_timeout(straumr_test_support::patience())
                .unwrap();
            drop(reader);
            release.send(()).unwrap();
            straumr_test_support::eventually("cancelled reader drops", || dropped.count() == drops);
            assert_eq!(dropped.count(), drops, "{ends:?}");
        }
        child::complete(NAME, "");
    }

    /// The error is the reader's own, and so is what it panicked with.
    #[test]
    fn a_blocking_read_that_is_waited_for_gives_what_came_of_it() {
        for ends in [Ends::Fails, Ends::Panics] {
            let (held, _reading, release, dropped) = Held::new(ends);
            let mut reader = Body::reader(held, None).open();
            release.send(()).unwrap();
            let read = AssertUnwindSafe(|| block_on(reader.read(&mut [0])));
            match catch_unwind(read) {
                Ok(read) => {
                    let error = read.unwrap_err();
                    let Some(RequestBodyFailure::Reader(io)) = error.body_failure() else {
                        panic!("{error:?}");
                    };
                    assert_eq!(io.kind(), io::ErrorKind::PermissionDenied, "{ends:?}");
                    assert!(io.get_ref().unwrap().is::<Payload>());
                    assert_eq!(dropped.count(), 0);
                }
                Err(payload) => {
                    assert!(matches!(ends, Ends::Panics));
                    assert_eq!(dropped.count(), 0);
                    straumr_base::panics::discard(*payload.downcast::<Payload>().unwrap());
                }
            }
            drop(reader);
            assert_eq!(dropped.count(), 2);
        }
    }

    /// A body of a declared length of zero is read in the task of the caller.
    #[test]
    fn a_blocking_read_wakes_a_task_whose_waker_panics() {
        let (held, reading, release, dropped) = Held::new(Ends::Reads);
        let mut reader = Body::reader(held, None).open();
        let (waker, worst) = straumr_test_support::hostile::waker();
        let polled = reader.poll_read(&mut Context::from_waker(&waker), &mut [0]);
        assert!(polled.is_pending());
        reading
            .recv_timeout(straumr_test_support::patience())
            .unwrap();
        release.send(()).unwrap();
        straumr_test_support::eventually("the wake", || worst.counts().0 > 0);
        assert_eq!(block_on(reader.read(&mut [0])).unwrap(), 0);
        drop(reader);
        straumr_base::panics::discard(waker);
        assert_eq!((worst.counts().1, dropped.count()), (1, 1));
    }
}
