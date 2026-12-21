use super::*;
use crate::body::Reader;
use async_compression::futures::bufread::{BrotliDecoder, GzipDecoder};
use futures_lite::{AsyncBufRead, AsyncRead, io::BufReader};
use mzstd::{DecodeLimits, DecodeOperation, DecoderConfig, DecoderStatus, Decompressor};
use std::{
    pin::Pin,
    task::{Context, Poll, ready},
};

pub(crate) const ACCEPTED_CODINGS: &str = "gzip, br, zstd";

/// The one coding to undo, or None to hand the body over as it came. Every
/// field and every list element counts alike (RFC 9110 section 8.4), and
/// `identity` is no coding. A body with more than one coding, one this
/// client does not know, or a field it cannot read is passed on undecoded
/// with its headers intact, so the caller sees what happened instead of
/// losing the response; `x-gzip` is `gzip` (RFC 9110 section 8.4.1.3).
fn coding(headers: &HeaderMap) -> Option<&'static str> {
    let mut found = None;
    for value in headers.get_all(CONTENT_ENCODING) {
        for token in value.to_str().ok()?.split(',').map(str::trim) {
            let known = match token.to_ascii_lowercase().as_str() {
                "" | "identity" => continue,
                "gzip" | "x-gzip" => "gzip",
                "br" => "br",
                "zstd" => "zstd",
                _ => return None,
            };
            if found.replace(known).is_some() {
                return None;
            }
        }
    }
    found
}

pub fn reader(headers: &mut HeaderMap, source: Reader) -> Result<Reader> {
    if !headers.contains_key(CONTENT_ENCODING) {
        return Ok(source);
    }
    let Some(coding) = coding(headers) else {
        return Ok(source);
    };
    let input = BufReader::with_capacity(crate::limits::DECODE_BUFFER, source);
    let decoded: Reader = match coding {
        "gzip" => {
            let mut gzip = GzipDecoder::new(input);
            gzip.multiple_members(true);
            Box::new(gzip)
        }
        "br" => Box::new(Brotli(BrotliDecoder::new(input))),
        "zstd" => {
            let limits = DecodeLimits::default()
                .with_max_window_log(24)
                .map_err(|_| Error::new(ErrorKind::Decode))?;
            Box::new(Zstd {
                input,
                session: Decompressor::new(DecoderConfig::default().with_limits(limits))
                    .into_session(),
                flush: false,
                finished: false,
            })
        }
        _ => return Ok(input.into_inner()),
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
            if e.get_ref().is_some_and(
                <dyn std::error::Error + std::marker::Send + std::marker::Sync + 'static>::is::<
                    Error,
                >,
            ) {
                e
            } else {
                io::Error::other(Error::new(ErrorKind::Decode))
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
            straumr_diagnostics::report!(straumr_diagnostics::Event::HttpDecodeRejected);
            return Poll::Ready(Err(io::Error::other(Error::new(ErrorKind::Decode))));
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
                    straumr_diagnostics::report!(straumr_diagnostics::Event::HttpDecodeRejected);
                    return Poll::Ready(Err(io::Error::other(Error::new(ErrorKind::Decode))));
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
            .map_err(|_| io::Error::other(Error::new(ErrorKind::Decode)))?;
            Pin::new(&mut s.input).consume(p.consumed);
            s.flush = p.status == DecoderStatus::NeedsOutput;
            s.finished = p.status == DecoderStatus::Finished;
            if p.consumed == 0 && p.produced == 0 && !s.finished && flushing == s.flush {
                straumr_diagnostics::report!(straumr_diagnostics::Event::HttpDecodeRejected);
                return Poll::Ready(Err(io::Error::other(Error::new(ErrorKind::Decode))));
            }
            if p.produced > 0 {
                return Poll::Ready(Ok(p.produced));
            }
        }
    }
}

/// Count encoded input independently of the expansion limit. Periodically
/// yield even when a decoder consumes input without emitting a single byte.
pub(super) fn bounded(source: Reader, WireBytes(left): WireBytes) -> Reader {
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
        let max = out
            .len()
            .min(usize::try_from(s.left.saturating_add(1)).unwrap_or(usize::MAX));
        let n = ready!(Pin::new(&mut s.source).poll_read(cx, &mut out[..max]))?;
        s.left = s
            .left
            .checked_sub(n as u64)
            .ok_or_else(|| io::Error::other(Error::new(ErrorKind::Limit)))?;
        Poll::Ready(Ok(n))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_lite::{AsyncReadExt, future::block_on, io::Cursor};
    use proptest::prelude::*;

    fn map(fields: &[&'static str]) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(CONTENT_LENGTH, HeaderValue::from_static("5"));
        for f in fields {
            h.append(CONTENT_ENCODING, HeaderValue::from_static(f));
        }
        h
    }
    #[test]
    fn which_coding_is_undone() {
        for advertised in ACCEPTED_CODINGS.split(',').map(str::trim) {
            let mut headers = HeaderMap::new();
            headers.insert(CONTENT_ENCODING, HeaderValue::from_str(advertised).unwrap());
            let _decoded = reader(&mut headers, Box::new(Cursor::new(Vec::<u8>::new()))).unwrap();
            assert!(!headers.contains_key(CONTENT_ENCODING), "{advertised}");
        }
        for (fields, expected) in [
            (&["gzip"][..], Some("gzip")),
            (&["X-GZIP"], Some("gzip")),
            (&[" br "], Some("br")),
            (&["zstd"], Some("zstd")),
            (&["identity, gzip"], Some("gzip")),
            (&["gzip,"], Some("gzip")),
            (&["identity"], None),
            (&["gzip, br"], None),
            (&["gzip", "br"], None),
            (&["gzip", "gzip"], None),
            (&["deflate"], None),
            (&["compress"], None),
            (&["gzip;q=1"], None),
        ] {
            assert_eq!(coding(&map(fields)), expected, "{fields:?}");
        }
    }
    #[test]
    fn stacked_and_unknown_codings_pass_through() {
        for fields in [&["gzip, br"][..], &["gzip", "br"], &["x-unknown"]] {
            let mut h = map(fields);
            let before = h.clone();
            let source: Reader = Box::new(Cursor::new(b"\x00raw\xff".to_vec()));
            let mut out = Vec::new();
            block_on(reader(&mut h, source).unwrap().read_to_end(&mut out)).unwrap();
            assert_eq!(out, b"\x00raw\xff", "{fields:?}");
            assert_eq!(h, before, "{fields:?}");
        }
        // A known coding is undone and its headers go.
        let mut h = map(&["x-gzip"]);
        let source: Reader = Box::new(Cursor::new(Vec::new()));
        let _ = reader(&mut h, source).unwrap();
        assert!(!h.contains_key(CONTENT_ENCODING) && !h.contains_key(CONTENT_LENGTH));
    }
    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]
        #[test]
        fn arbitrary_codings_are_bounded(bytes in prop::collection::vec(any::<u8>(),0..128), split in 1usize..128) {
            for coding in ["gzip","br","zstd"] {
                let mut h = HeaderMap::new();
                h.insert(CONTENT_ENCODING,HeaderValue::from_static(coding));
                let source = bounded(Box::new(Cursor::new(bytes.clone())),WireBytes(split as u64));
                let mut stream = reader(&mut h,source).unwrap().take(4096);
                let mut output = Vec::new();
                drop(block_on(stream.read_to_end(&mut output)));
                prop_assert!(output.len()<=4096);
            }
        }
    }
}
