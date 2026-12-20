use super::*;
use crate::body::Reader;
use async_compression::futures::bufread::{BrotliDecoder, GzipDecoder};
use futures_lite::{AsyncBufRead, AsyncRead, io::BufReader};
use mzstd::{DecodeLimits, DecodeOperation, DecoderConfig, DecoderStatus, Decompressor};
use std::{
    pin::Pin,
    task::{Context, Poll, ready},
};

pub fn reader(headers: &mut HeaderMap, source: Reader) -> Result<Reader> {
    let mut values = headers.get_all(CONTENT_ENCODING).iter();
    let Some(v) = values.next() else {
        return Ok(source);
    };
    if values.next().is_some() {
        return Err(Error::Decode);
    }
    let input = BufReader::new(source);
    let decoded: Reader = match v
        .to_str()
        .map_err(|_| Error::Decode)?
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "identity" => return Ok(input.into_inner()),
        "gzip" => {
            let mut gzip = GzipDecoder::new(input);
            gzip.multiple_members(true);
            Box::new(gzip)
        }
        "br" => Box::new(Brotli(BrotliDecoder::new(input))),
        "zstd" => {
            let limits = DecodeLimits::default()
                .with_max_window_log(24)
                .map_err(|_| Error::Decode)?;
            Box::new(Zstd {
                input,
                session: Decompressor::new(DecoderConfig::default().with_limits(limits))
                    .into_session(),
                flush: false,
                finished: false,
            })
        }
        _ => return Err(Error::Decode),
    };
    headers.remove(CONTENT_LENGTH);
    headers.remove(CONTENT_ENCODING);
    Ok(Box::new(Decoded(decoded)))
}
struct Decoded(Reader);
impl AsyncRead for Decoded {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_read(cx, out).map_err(|e| {
            if e.get_ref().is_some_and(|x| x.is::<Error>()) {
                e
            } else {
                io::Error::other(Error::Decode)
            }
        })
    }
}
struct Brotli(BrotliDecoder<BufReader<Reader>>);
impl AsyncRead for Brotli {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let n = ready!(Pin::new(&mut self.0).poll_read(cx, out))?;
        // Decoder EOF cannot hide a missing HTTP terminator or trailing data.
        if n == 0 && !ready!(Pin::new(self.0.get_mut()).poll_fill_buf(cx))?.is_empty() {
            return Poll::Ready(Err(io::Error::other(Error::Decode)));
        }
        Poll::Ready(Ok(n))
    }
}
struct Zstd {
    input: BufReader<Reader>,
    session: mzstd::DecoderSessionOwned,
    flush: bool,
    finished: bool,
}
impl AsyncRead for Zstd {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let s = self.get_mut();
        loop {
            if s.finished {
                if !ready!(Pin::new(&mut s.input).poll_fill_buf(cx))?.is_empty() {
                    return Poll::Ready(Err(io::Error::other(Error::Decode)));
                }
                return Poll::Ready(Ok(0));
            }
            let flushing = s.flush;
            let p = if s.flush {
                s.session.flush(out)
            } else {
                let bytes = ready!(Pin::new(&mut s.input).poll_fill_buf(cx))?;
                if bytes.is_empty() {
                    s.session.finish(out)
                } else {
                    s.session.process(bytes, out, DecodeOperation::Process)
                }
            }
            .map_err(|_| io::Error::other(Error::Decode))?;
            Pin::new(&mut s.input).consume(p.consumed);
            s.flush = p.status == DecoderStatus::NeedsOutput;
            s.finished = p.status == DecoderStatus::Finished;
            if p.consumed == 0 && p.produced == 0 && !s.finished && flushing == s.flush {
                return Poll::Ready(Err(io::Error::other(Error::Decode)));
            }
            if p.produced > 0 {
                return Poll::Ready(Ok(p.produced));
            }
        }
    }
}

/// Count encoded input independently of the expansion limit. Periodically
/// yield even when a decoder consumes input without emitting a single byte.
pub(super) fn bounded(source: Reader, left: u64) -> Reader {
    Box::new(Bounded {
        source,
        left,
        turns: 0,
    })
}
struct Bounded {
    source: Reader,
    left: u64,
    turns: u8,
}
impl AsyncRead for Bounded {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let s = self.get_mut();
        if s.turns == 16 {
            s.turns = 0;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        s.turns += 1;
        let max = (out.len() as u64).min(s.left.saturating_add(1)) as usize;
        let n = ready!(Pin::new(&mut s.source).poll_read(cx, &mut out[..max]))?;
        s.left = s
            .left
            .checked_sub(n as u64)
            .ok_or_else(|| io::Error::other(Error::Limit))?;
        Poll::Ready(Ok(n))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_lite::{AsyncReadExt, future::block_on, io::Cursor};
    use proptest::prelude::*;
    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]
        #[test]
        fn arbitrary_codings_are_bounded(bytes in prop::collection::vec(any::<u8>(),0..128), split in 1usize..128) {
            for coding in ["gzip","br","zstd"] {
                let mut h = HeaderMap::new();
                h.insert(CONTENT_ENCODING,HeaderValue::from_static(coding));
                let source = bounded(Box::new(Cursor::new(bytes.clone())),split as u64);
                let mut stream = reader(&mut h,source).unwrap().take(4096);
                let mut output = Vec::new();
                let _ = block_on(stream.read_to_end(&mut output));
                prop_assert!(output.len()<=4096);
            }
        }
    }
}
