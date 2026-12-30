use super::*;
use crate::body::Reader;
use async_compression::futures::bufread::BrotliDecoder;
use futures_lite::{AsyncBufRead, AsyncRead, io::BufReader};
use mzstd::{DecodeLimits, DecodeOperation, DecoderConfig, DecoderStatus, Decompressor};
use std::{
    pin::Pin,
    task::{Context, Poll, ready},
};

use straumr_http_core::ContentCoding;

mod gzip;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DecoderKind {
    Gzip,
    Br,
    Zstd,
}
impl DecoderKind {
    const fn for_coding(c: ContentCoding) -> Option<Self> {
        match c {
            ContentCoding::Gzip => Some(Self::Gzip),
            ContentCoding::Br => Some(Self::Br),
            ContentCoding::Zstd => Some(Self::Zstd),
            ContentCoding::Identity => None,
        }
    }
    const fn coding(self) -> ContentCoding {
        match self {
            Self::Gzip => ContentCoding::Gzip,
            Self::Br => ContentCoding::Br,
            Self::Zstd => ContentCoding::Zstd,
        }
    }
}
const OFFER: [DecoderKind; ContentCoding::ALL.len() - 1] =
    [DecoderKind::Gzip, DecoderKind::Br, DecoderKind::Zstd];
const _: () = {
    let mut order = [ContentCoding::Identity; ContentCoding::ALL.len()];
    let mut i = 0;
    while i < OFFER.len() {
        order[i] = OFFER[i].coding();
        i += 1;
    }
    assert!(ContentCoding::permutation(order));
};
pub(crate) static ACCEPTED_CODINGS: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    OFFER
        .into_iter()
        .map(DecoderKind::coding)
        .map(ContentCoding::token)
        .collect::<Vec<_>>()
        .join(", ")
});

/// How the client presents the response body. Untouched fields remain in the head.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BodyCoding {
    Identity,
    Decoded(ContentCoding),
    Untouched(Undecoded),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Undecoded {
    Disabled,
    Range,
    Stacked,
    Unknown,
    Unreadable,
}

/// Count all fields as one list. Identity adds no transformation.
fn coding(headers: &HeaderMap) -> std::result::Result<Option<DecoderKind>, Undecoded> {
    let mut found = None;
    for value in headers.get_all(CONTENT_ENCODING) {
        for token in straumr_http_core::grammar::list_elements(value.as_bytes()) {
            let token = std::str::from_utf8(token).map_err(|_| Undecoded::Unreadable)?;
            let known = ContentCoding::parse(token).ok_or(Undecoded::Unknown)?;
            let Some(codec) = DecoderKind::for_coding(known) else {
                continue;
            };
            if found.replace(codec).is_some() {
                return Err(Undecoded::Stacked);
            }
        }
    }
    Ok(found)
}

/// A resume check happens before redirect policy sees the status. Nothing
/// edits headers or opens a codec until that policy accepts the response.
pub(crate) struct ResponsePlan(Representation);
enum Representation {
    Pass(BodyCoding),
    Decode(DecoderKind),
    Exact(u64),
}
impl ResponsePlan {
    pub(crate) fn exact(length: u64) -> Self {
        Self(Representation::Exact(length))
    }
    pub(crate) fn automatic(headers: &HeaderMap) -> Self {
        Self(match coding(headers) {
            Ok(Some(codec)) => Representation::Decode(codec),
            Ok(None) => Representation::Pass(BodyCoding::Identity),
            Err(why) => Representation::Pass(BodyCoding::Untouched(why)),
        })
    }
    pub(crate) fn pass(headers: &HeaderMap, range: bool) -> Self {
        let why = if range {
            Undecoded::Range
        } else {
            Undecoded::Disabled
        };
        Self(Representation::Pass(
            if matches!(coding(headers), Ok(None)) {
                BodyCoding::Identity
            } else {
                BodyCoding::Untouched(why)
            },
        ))
    }

    pub(crate) fn open(
        self,
        head: &mut session::Head,
        source: Reader,
        exchange: straumr_diagnostics::HttpExchange,
        limit: DecodedBytes,
        wire: WireBytes,
        buffered: BufferedBytes,
    ) -> (Reader, crate::body::budget::BodyBudget, BodyCoding) {
        let exact = match self.0 {
            Representation::Exact(length) => Some(length),
            _ => None,
        };
        // An exact range can impose the tighter wire bound and gives a
        // more specific reason if another byte follows it.
        let budget = crate::body::budget::BodyBudget::new(limit, exact, buffered);
        let source = if budget.needs_wire_limit(wire) {
            bounded(source, wire)
        } else {
            source
        };
        let (reader, coding) = match self.0 {
            Representation::Decode(codec) => (
                decode(&mut head.headers, source, exchange, codec),
                BodyCoding::Decoded(codec.coding()),
            ),
            Representation::Pass(coding) => (source, coding),
            Representation::Exact(_) => (source, BodyCoding::Identity),
        };
        (reader, budget, coding)
    }
}

#[cfg(test)]
fn reader(
    headers: &mut HeaderMap,
    source: Reader,
    exchange: straumr_diagnostics::HttpExchange,
) -> Reader {
    match coding(headers).ok().flatten() {
        Some(codec) => decode(headers, source, exchange, codec),
        None => source,
    }
}
fn decode(
    headers: &mut HeaderMap,
    source: Reader,
    exchange: straumr_diagnostics::HttpExchange,
    coding: DecoderKind,
) -> Reader {
    headers.remove(CONTENT_LENGTH);
    headers.remove(CONTENT_ENCODING);
    let source: Reader = Box::new(Input(source));
    let input = BufReader::with_capacity(crate::limits::DECODE_BUFFER, source);
    Box::new(Decoded {
        exchange,
        coding,
        state: State::Initial(input),
    })
}

// Bound history per decoder independently of the response byte budget.
const ZSTD_LIMITS: DecodeLimits =
    match DecodeLimits::DEFAULT.with_max_window_log(crate::limits::ZSTD_WINDOW_LOG) {
        Ok(limits) => limits,
        Err(_) => panic!("invalid decoder window"),
    };

fn decoder(coding: DecoderKind, input: BufReader<Reader>) -> Reader {
    let decoded: Reader = match coding {
        DecoderKind::Gzip => Box::new(gzip::Gzip::new(input)),
        DecoderKind::Br => Box::new(Brotli(BrotliDecoder::new(input))),
        DecoderKind::Zstd => Box::new(Zstd {
            input,
            session: Decompressor::new(DecoderConfig::default().with_limits(ZSTD_LIMITS))
                .into_session(),
            flush: false,
            finished: false,
        }),
    };
    decoded
}
// The codec API carries only io::Error. Mark the input before it enters
// that API, so even an unexpected EOF from the transport stays its own.
struct Input(Reader);
impl AsyncRead for Input {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0)
            .poll_read(cx, out)
            .map_err(|e| io::Error::other(Failure::Input(e)))
    }
}
enum Failure {
    Input(io::Error),
    Codec(DecodeError),
    Local(Error),
}
impl std::fmt::Debug for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("decoder failure")
    }
}
impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Debug::fmt(self, f)
    }
}
impl std::error::Error for Failure where Self: Send + Sync + 'static {}
fn fault(reason: DecodeError) -> io::Error {
    io::Error::other(Failure::Codec(reason))
}
fn local(error: Error) -> io::Error {
    io::Error::other(Failure::Local(error))
}
fn classify(
    error: io::Error,
    coding: ContentCoding,
    exchange: straumr_diagnostics::HttpExchange,
) -> io::Error {
    // Brotli itself reports untagged I/O failures.
    let reason = match error.downcast::<Failure>() {
        Ok(Failure::Input(io)) => return io,
        Ok(Failure::Local(error)) => return error.into(),
        Ok(Failure::Codec(reason)) => reason,
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => DecodeError::EndsEarly(coding),
        Err(_) => DecodeError::Corrupt(coding),
    };
    report(exchange, reason);
    Error::new(crate::Reason::Decode(reason)).into()
}
fn report(exchange: straumr_diagnostics::HttpExchange, reason: DecodeError) {
    use straumr_diagnostics::{Event, HttpCoding, HttpDecodeRejection as Cause};
    let (coding, cause) = match reason {
        DecodeError::Corrupt(coding) => (coding, Cause::Corrupt),
        DecodeError::EndsEarly(coding) => (coding, Cause::EndsEarly),
        DecodeError::TrailingData(coding) => (coding, Cause::TrailingData),
        DecodeError::DictionaryRequired => (ContentCoding::Zstd, Cause::DictionaryRequired),
        DecodeError::Window { .. } => (ContentCoding::Zstd, Cause::Window),
    };
    let coding = match DecoderKind::for_coding(coding) {
        Some(DecoderKind::Gzip) => HttpCoding::Gzip,
        Some(DecoderKind::Br) => HttpCoding::Brotli,
        Some(DecoderKind::Zstd) => HttpCoding::Zstd,
        None => return,
    };
    straumr_diagnostics::report!(Event::HttpDecodeRejected {
        exchange,
        coding,
        cause
    });
}
/// What a decoder says is replaced: its text is not ours to pass on.
struct Decoded {
    exchange: straumr_diagnostics::HttpExchange,
    coding: DecoderKind,
    state: State,
}

enum State {
    Initial(BufReader<Reader>),
    Reading(Reader),
    Empty,
}
impl AsyncRead for Decoded {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let (coding, exchange) = (self.coding, self.exchange);
        // Only the framed reader can confirm an empty body. Peek without
        // consuming anything, so even a one-byte prefix goes to the decoder.
        let decoded = loop {
            match &mut self.state {
                State::Initial(input) => {
                    let empty = ready!(Pin::new(input).poll_fill_buf(cx))
                        .map_err(|e| classify(e, coding.coding(), exchange))?
                        .is_empty();
                    let State::Initial(input) = std::mem::replace(&mut self.state, State::Empty)
                    else {
                        return Poll::Ready(Err(Error::invariant().into()));
                    };
                    if !empty {
                        self.state = State::Reading(decoder(coding, input));
                    }
                }
                State::Reading(decoded) => break decoded,
                State::Empty => return Poll::Ready(Ok(0)),
            }
        };
        Pin::new(decoded)
            .poll_read(cx, out)
            .map_err(|e| classify(e, coding.coding(), exchange))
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
            return Poll::Ready(Err(fault(DecodeError::TrailingData(ContentCoding::Br))));
        }
        Poll::Ready(Ok(n))
    }
}
fn zstd_error(error: &mzstd::DecodeError) -> io::Error {
    use mzstd::DecodeError as Z;
    let coding = ContentCoding::Zstd;
    match *error {
        Z::WindowLimitExceeded { window_size, limit } => {
            fault(DecodeError::Window { window_size, limit })
        }
        Z::DictionaryUnsupported { .. } | Z::DictionaryMismatch { .. } => {
            fault(DecodeError::DictionaryRequired)
        }
        Z::UnexpectedEndOfInput => fault(DecodeError::EndsEarly(coding)),
        Z::InvalidData { .. } | Z::ChecksumMismatch { .. } | Z::ContentSizeMismatch { .. } => {
            fault(DecodeError::Corrupt(coding))
        }
        Z::AllocationFailed => local(Error::new(crate::Reason::Local(
            crate::LocalKind::DecoderAllocation,
        ))),
        // Streaming output and no session byte limits. The upstream enum is
        // non-exhaustive, so unknown failures also need a fallback.
        // Concatenated frames are enabled. Only single-frame mode can
        // report trailing data, and Finished requires the caller's EOF.
        Z::TrailingData { .. }
        | Z::OutputTooSmall { .. }
        | Z::InputLimitExceeded { .. }
        | Z::OutputLimitExceeded { .. }
        | Z::InvalidState => local(Error::invariant()),
        _ => local(Error::invariant()),
    }
}

/// mzstd takes some coded literals whose streams do not end where RFC 8878 (4.2.2) has them end.
/// It does so on purpose, to give what the C decoder of the zstd project gives for them on 64-bit
/// little-endian machines, and has no setting for it. That stays: a client that refused them would
/// only fail where others do not. The window, the limits, the size and the checksum of a frame hold for
/// them as well.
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
                return Poll::Ready(Ok(0));
            }
            let flushing = s.flush;
            let mut reason = DecodeError::Corrupt(ContentCoding::Zstd);
            let p = if s.flush {
                s.session.flush(out)
            } else {
                let bytes = ready!(Pin::new(&mut s.input).poll_fill_buf(cx))?;
                if bytes.is_empty() {
                    reason = DecodeError::EndsEarly(ContentCoding::Zstd);
                    s.session.finish(out)
                } else {
                    s.session.process(bytes, out, DecodeOperation::Process)
                }
            }
            .map_err(|failure| zstd_error(&failure.into_error()))?;
            Pin::new(&mut s.input).consume(p.consumed);
            s.flush = p.status == DecoderStatus::NeedsOutput;
            s.finished = p.status == DecoderStatus::Finished;
            if p.consumed == 0 && p.produced == 0 && !s.finished && flushing == s.flush {
                return Poll::Ready(Err(fault(reason)));
            }
            if p.produced > 0 {
                return Poll::Ready(Ok(p.produced));
            }
        }
    }
}

/// Count encoded input independently of the expansion limit. Periodically
/// yield even when a decoder consumes input without emitting a single byte.
fn bounded(source: Reader, WireBytes(left): WireBytes) -> Reader {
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
        if s.turns == crate::limits::DECODE_TURNS {
            s.turns = 0;
            straumr_time::repoll(cx.waker());
            return Poll::Pending;
        }
        s.turns += 1;
        let max = crate::body::budget::probe_size(s.left, out.len());
        let n = ready!(Pin::new(&mut s.source).poll_read(cx, &mut out[..max]))?;
        s.left = s
            .left
            .checked_sub(n as u64)
            .ok_or_else(|| Error::limit(LimitKind::WireBody))?;
        Poll::Ready(Ok(n))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_lite::{AsyncReadExt, future::block_on, io::Cursor};
    use proptest::prelude::*;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    fn map(fields: &[&'static str]) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(CONTENT_LENGTH, HeaderValue::from_static("5"));
        for f in fields {
            h.append(CONTENT_ENCODING, HeaderValue::from_static(f));
        }
        h
    }
    fn connection() -> straumr_diagnostics::HttpExchange {
        straumr_diagnostics::HttpExchange {
            connection: ClientConnection::next(ClientPurpose::Application),
            ordinal: straumr_diagnostics::RequestOrdinal::new(std::num::NonZeroU64::MIN),
            stream: None,
        }
    }
    #[test]
    fn unexpected_eof_from_input_is_not_a_codec_rejection() {
        struct Cut;
        impl AsyncRead for Cut {
            fn poll_read(
                self: Pin<&mut Self>,
                _: &mut Context<'_>,
                _: &mut [u8],
            ) -> Poll<io::Result<usize>> {
                Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()))
            }
        }
        for coding in ["gzip", "br", "zstd"] {
            let mut body = reader(&mut map(&[coding]), Box::new(Cut), connection());
            let error = block_on(body.read(&mut [0])).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
            assert!(error.get_ref().is_none());
        }
    }
    #[test]
    fn allocation_failure_is_local() {
        let io = classify(
            zstd_error(&mzstd::DecodeError::AllocationFailed),
            ContentCoding::Zstd,
            connection(),
        );
        let error = io.get_ref().unwrap().downcast_ref::<Error>().unwrap();
        assert_eq!(
            error.kind(),
            ErrorKind::Local(crate::LocalKind::DecoderAllocation)
        );
    }

    #[test]
    fn settings_yield_wakes_decoder() {
        struct Wake(AtomicUsize);
        impl std::task::Wake for Wake {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }
        let wake = Arc::new(Wake(AtomicUsize::new(0)));
        let waker = std::task::Waker::from(std::sync::Arc::clone(&wake));
        let mut cx = Context::from_waker(&waker);
        let mut source = bounded(Box::new(Cursor::new(Vec::<u8>::new())), WireBytes(0));
        let mut read = || Pin::new(&mut source).poll_read(&mut cx, &mut [0]);
        for _ in 0..crate::limits::DECODE_TURNS {
            assert!(matches!(read(), Poll::Ready(Ok(0))));
        }
        assert!(read().is_pending());
        assert_eq!(wake.0.load(Ordering::Relaxed), 1);
        assert!(read().is_ready());
    }

    #[test]
    fn settings_zstd_window() {
        let mib = (1usize << crate::limits::ZSTD_WINDOW_LOG) >> 20;
        assert!(include_str!("../README.md").contains(&format!("windows up to {mib} MiB")));
        let frame = vec![0x28u8, 0xb5, 0x2f, 0xfd, 0, 0x70, 1, 0, 0];
        let mut body = reader(
            &mut map(&["zstd"]),
            Box::new(Cursor::new(frame)),
            connection(),
        );
        assert_eq!(block_on(body.read_to_end(&mut Vec::new())).unwrap(), 0);
    }

    #[test]
    fn oversized_zstd_window_is_a_limit() {
        // Non-single-segment frame with window log 25 and a final empty block.
        let frame = vec![0x28u8, 0xb5, 0x2f, 0xfd, 0, 0x78, 1, 0, 0];
        let mut body = reader(
            &mut map(&["zstd"]),
            Box::new(Cursor::new(frame)),
            connection(),
        );
        let io = block_on(body.read_to_end(&mut Vec::new())).unwrap_err();
        let error = io.get_ref().unwrap().downcast_ref::<Error>().unwrap();
        assert_eq!(error.kind(), ErrorKind::Limit(LimitKind::DecoderWindow));
    }

    #[test]
    fn which_coding_is_undone() {
        for advertised in advertised_codings() {
            let mut headers = HeaderMap::new();
            headers.insert(CONTENT_ENCODING, HeaderValue::from_str(advertised).unwrap());
            let mut decoded = reader(
                &mut headers,
                Box::new(Cursor::new(Vec::<u8>::new())),
                connection(),
            );
            assert_eq!(block_on(decoded.read(&mut [0])).unwrap(), 0, "{advertised}");
            assert!(!headers.contains_key(CONTENT_ENCODING), "{advertised}");
        }
        for (fields, expected) in [
            (&["gzip"][..], Some(ContentCoding::Gzip)),
            (&["X-GZIP"], Some(ContentCoding::Gzip)),
            (&[" br "], Some(ContentCoding::Br)),
            (&["zstd"], Some(ContentCoding::Zstd)),
            (&["identity, gzip"], Some(ContentCoding::Gzip)),
            (&["gzip,"], Some(ContentCoding::Gzip)),
            (&["identity"], None),
            (&["gzip, br"], None),
            (&["gzip", "br"], None),
            (&["gzip", "gzip"], None),
            (&["deflate"], None),
            (&["compress"], None),
            (&["gzip;q=1"], None),
        ] {
            assert_eq!(
                coding(&map(fields)).ok().flatten().map(DecoderKind::coding),
                expected,
                "{fields:?}"
            );
        }
    }
    #[test]
    fn undecoded_reasons_are_distinct() {
        assert_eq!(coding(&map(&["br", "gzip"])), Err(Undecoded::Stacked));
        assert_eq!(coding(&map(&["unknown"])), Err(Undecoded::Unknown));
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_ENCODING, HeaderValue::from_bytes(&[255]).unwrap());
        assert_eq!(coding(&headers), Err(Undecoded::Unreadable));
    }
    #[test]
    fn stacked_and_unknown_codings_pass_through() {
        for fields in [&["gzip, br"][..], &["gzip", "br"], &["x-unknown"]] {
            let mut h = map(fields);
            let before = h.clone();
            let source: Reader = Box::new(Cursor::new(b"\x00raw\xff".to_vec()));
            let mut out = Vec::new();
            block_on(reader(&mut h, source, connection()).read_to_end(&mut out)).unwrap();
            assert_eq!(out, b"\x00raw\xff", "{fields:?}");
            assert_eq!(h, before, "{fields:?}");
        }
        // A known coding is undone and its headers go.
        let mut h = map(&["x-gzip"]);
        let source: Reader = Box::new(Cursor::new(Vec::new()));
        let _ = reader(&mut h, source, connection());
        assert!(!h.contains_key(CONTENT_ENCODING) && !h.contains_key(CONTENT_LENGTH));
    }
    /// One byte at a time, each only when asked again.
    struct Steps {
        bytes: std::vec::IntoIter<u8>,
        waited: bool,
        cut: bool,
    }
    impl AsyncRead for Steps {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            out: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            self.waited = !self.waited;
            if self.waited {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            match self.bytes.next() {
                Some(byte) => {
                    out[0] = byte;
                    Poll::Ready(Ok(1))
                }
                None if self.cut => Poll::Ready(Err(Error::new(crate::Reason::Truncated).into())),
                None => Poll::Ready(Ok(0)),
            }
        }
    }
    /// These streams are complete and have no content, so nothing but the end
    /// tells them from a body that was cut off.
    #[test]
    fn only_a_complete_stream_in_a_complete_body_ends_well() {
        let gzip = b"\x1f\x8b\x08\0\0\0\0\0\0\x03\x03\0\0\0\0\0\0\0\0\0";
        let zstd = b"\x28\xb5\x2f\xfd\x20\0\x01\0\0";
        let read = |coding: &'static str, bytes: &[u8], cut: bool| {
            let source = Steps {
                bytes: Vec::from(bytes).into_iter(),
                waited: false,
                cut,
            };
            let mut out = Vec::new();
            let mut body = reader(&mut map(&[coding]), Box::new(source), connection());
            let end = block_on(body.read_to_end(&mut out));
            assert!(out.is_empty());
            end.map_err(|e| Error::from_body(e).kind())
        };
        let truncated = Err(ErrorKind::Truncated);
        let broken = Err(ErrorKind::Decode);
        for (coding, stream) in [("gzip", &gzip[..]), ("br", b"\x06"), ("zstd", &zstd[..])] {
            assert_eq!(read(coding, b"", false), Ok(0), "{coding}");
            assert_eq!(read(coding, b"", true), truncated, "{coding}");
            assert_eq!(read(coding, stream, false), Ok(0), "{coding}");
            // The decoder is done, and the message is not.
            assert_eq!(read(coding, stream, true), truncated, "{coding}");
            let longer = [stream, b"x"].concat();
            assert_eq!(read(coding, &longer, false), broken, "{coding}");
            for n in 1..stream.len() {
                assert_eq!(read(coding, &stream[..n], false), broken, "{coding} {n}");
                assert_eq!(read(coding, &stream[..n], true), truncated, "{coding} {n}");
            }
        }
    }
    const EMPTY_GZIP: &[u8] = b"\x1f\x8b\x08\0\0\0\0\0\0\x03\x03\0\0\0\0\0\0\0\0\0";
    fn gunzip(bytes: &[u8], size: usize) -> (Vec<u8>, std::result::Result<(), DecodeError>) {
        let source = Steps {
            bytes: Vec::from(bytes).into_iter(),
            waited: false,
            cut: false,
        };
        let mut body = reader(&mut map(&["gzip"]), Box::new(source), connection());
        let (mut out, mut buf) = (Vec::new(), vec![0; size]);
        loop {
            match block_on(body.read(&mut buf)) {
                Ok(0) => return (out, Ok(())),
                Ok(n) => out.extend(&buf[..n]),
                Err(error) => {
                    let error = Error::from_body(error);
                    let reason = std::error::Error::source(&error).unwrap();
                    return (out, Err(*reason.downcast_ref().unwrap()));
                }
            }
        }
    }
    const CORRUPT: std::result::Result<(), DecodeError> =
        Err(DecodeError::Corrupt(ContentCoding::Gzip));
    /// A match of three bytes at a distance of one, where nothing is before it. The checksum is
    /// that of three zeros.
    #[test]
    fn a_match_before_the_first_byte_of_a_member_is_refused() {
        let member = b"\x1f\x8b\x08\0\0\0\0\0\0\xff\x03\x02\0\x12\xd9\x41\xff\x03\0\0\0";
        assert_eq!(gunzip(member, 64), (vec![], CORRUPT));
        // What a member before it left is not its own.
        let stored =
            b"\x1f\x8b\x08\0\0\0\0\0\0\xff\x01\x03\0\xfc\xff\0\0\0\x12\xd9\x41\xff\x03\0\0\0";
        assert_eq!(gunzip(stored, 64), (vec![0; 3], Ok(())));
        let both = [&stored[..], member].concat();
        assert_eq!(gunzip(&both, 64), (vec![0; 3], CORRUPT));
    }
    #[test]
    fn the_envelope_of_a_member_is_checked() {
        // Every field that a header can have, and "abc" in a stored block.
        let header = b"\x1f\x8b\x08\x1f\x01\x02\x03\x04\0\xff\x02\0xyname\0text\0";
        let sum = crc32fast::hash(header).to_le_bytes();
        let data = [
            &b"\x01\x03\0\xfc\xffabc"[..],
            &crc32fast::hash(b"abc").to_le_bytes(),
            b"\x03\0\0\0",
        ]
        .concat();
        let member = [&header[..], &sum[..2], &data].concat();
        for size in [1, 2, 3, 64] {
            let several = [&member[..], EMPTY_GZIP, &member].concat();
            assert_eq!(gunzip(&several, size), (b"abcabc".to_vec(), Ok(())));
            // The sum of the header, that of the data, and its length.
            for at in [header.len(), header.len() + 1]
                .into_iter()
                .chain(member.len() - 8..member.len())
            {
                let mut wrong = member.clone();
                wrong[at] ^= 1;
                assert_eq!(gunzip(&wrong, size).1, CORRUPT, "{at}");
            }
        }
        for (at, byte) in [
            (0, 0x1e),
            (1, 0x8a),
            (2, 7),
            (3, 0x20),
            (3, 0x40),
            (3, 0x80),
        ] {
            let mut wrong = EMPTY_GZIP.to_vec();
            wrong[at] = byte;
            assert_eq!(gunzip(&wrong, 64), (vec![], CORRUPT), "{at}");
        }
        assert_eq!(gunzip(&EMPTY_GZIP.repeat(500), 64), (vec![], Ok(())));
    }
    /// Bytes that came before a failure are handed over, and then the failure is.
    #[test]
    fn a_failure_waits_for_the_bytes_before_it() {
        // Two literals and a match that reaches too far back, in the fixed code.
        let mut bits = vec![1u8, 1, 0];
        let mut code =
            |code: u32, len: u32| bits.extend((0..len).rev().map(|n| (code >> n & 1) as u8));
        code(0x30 + 97, 8);
        code(0x30 + 98, 8);
        code(1, 7);
        code(2, 5);
        bits.resize(bits.len().next_multiple_of(8) + 80, 0);
        let packed = bits
            .chunks(8)
            .map(|byte| byte.iter().rev().fold(0, |all, bit| all << 1 | bit));
        let member: Vec<u8> = EMPTY_GZIP[..10].iter().copied().chain(packed).collect();
        for size in [1, 2, 64] {
            let source: Reader = Box::new(Cursor::new(member.clone()));
            let mut body = reader(&mut map(&["gzip"]), source, connection());
            let mut out = Vec::new();
            let mut buf = vec![0; size];
            let failed = loop {
                match block_on(body.read(&mut buf)) {
                    Ok(n) => {
                        assert_ne!(n, 0);
                        out.extend(&buf[..n]);
                    }
                    Err(error) => break Error::from_body(error).kind(),
                }
            };
            assert_eq!(
                (&out[..], failed),
                (&b"ab"[..], ErrorKind::Decode),
                "{size}"
            );
        }
    }
    fn gzip_member(plain: &[u8]) -> Vec<u8> {
        let mut deflate = zlib_rs::Deflate::new(6, false, 15);
        let mut packed = vec![0; plain.len() + 100];
        deflate
            .compress(plain, &mut packed, zlib_rs::DeflateFlush::Finish)
            .unwrap();
        packed.truncate(usize::try_from(deflate.total_out()).unwrap());
        [
            &EMPTY_GZIP[..10],
            &packed,
            &crc32fast::hash(plain).to_le_bytes(),
            &u32::try_from(plain.len()).unwrap().to_le_bytes(),
        ]
        .concat()
    }

    proptest! {
        /// Long matches, so there is output without input, and output that fills the buffer.
        #[test]
        fn gzip_gives_all_of_it(plain in prop::collection::vec((any::<u8>(), 1usize..900), 0..12), size in 1usize..700) {
            let plain: Vec<u8> = plain.into_iter().flat_map(|(byte, n)| std::iter::repeat_n(byte, n)).collect();
            let member = gzip_member(&plain);
            prop_assert_eq!(gunzip(&member, size), (plain, Ok(())));
        }
    }

    struct Counted {
        input: Cursor<Vec<u8>>,
        consumed: Arc<AtomicUsize>,
    }

    impl AsyncRead for Counted {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            out: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            let n = ready!(Pin::new(&mut self.input).poll_read(cx, out))?;
            self.consumed.fetch_add(n, Ordering::Relaxed);
            Poll::Ready(Ok(n))
        }
    }

    fn advertised_codings() -> impl Iterator<Item = &'static str> {
        ACCEPTED_CODINGS.split(',').map(str::trim)
    }

    fn encode_run(coding: &str, plain: &[u8]) -> Vec<u8> {
        match ContentCoding::parse(coding).unwrap() {
            ContentCoding::Gzip => gzip_member(plain),
            ContentCoding::Br => {
                use async_compression::futures::bufread::BrotliEncoder;
                let mut encoder = BrotliEncoder::new(Cursor::new(plain));
                let mut packed = Vec::new();
                block_on(encoder.read_to_end(&mut packed)).unwrap();
                packed
            }
            ContentCoding::Zstd => {
                // Single segment, two-byte content size biased by 256, one final RLE block.
                let size = u16::try_from(plain.len() - 256).unwrap();
                let block = (u32::try_from(plain.len()).unwrap() << 3) | 3;
                [
                    &b"\x28\xb5\x2f\xfd\x60"[..],
                    &size.to_le_bytes(),
                    &block.to_le_bytes()[..3],
                    &plain[..1],
                ]
                .concat()
            }
            ContentCoding::Identity => panic!("identity advertised for decoding"),
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]
        #[test]
        fn arbitrary_codings_are_bounded(bytes in prop::collection::vec(any::<u8>(), 0..128), limit in 0usize..128) {
            for coding in advertised_codings() {
                let consumed = Arc::new(AtomicUsize::new(0));
                let input = Counted {
                    input: Cursor::new(bytes.clone()),
                    consumed: Arc::clone(&consumed),
                };
                let source = bounded(Box::new(input), WireBytes(limit as u64));
                let mut stream = reader(&mut map(&[coding]), source, connection()).take(4096);
                let end = block_on(stream.read_to_end(&mut Vec::new()))
                    .map_err(|e| Error::from_body(e).kind());
                // The entire cursor fits in the initial fill, before any codec can reject it.
                prop_assert_eq!(consumed.load(Ordering::Relaxed), bytes.len().min(limit + 1), "{}", coding);
                let over = Err(ErrorKind::Limit(LimitKind::WireBody));
                if bytes.len() > limit {
                    prop_assert_eq!(end, over, "{}", coding);
                } else {
                    prop_assert_ne!(end, over, "{}", coding);
                }
            }
        }

        #[test]
        fn expanding_codings_obey_the_decoded_budget(byte in any::<u8>(), len in 256usize..4096, cut in 0usize..4096) {
            use crate::body::budget::{BodyBudget, BodyFailure};

            let plain = vec![byte; len];
            for coding in advertised_codings() {
                let packed = encode_run(coding, &plain);
                prop_assert!(packed.len() < len);
                let wire = WireBytes(packed.len() as u64);
                for limit in [len, cut % len] {
                    let source = bounded(Box::new(Cursor::new(packed.clone())), wire);
                    let mut stream = reader(&mut map(&[coding]), source, connection());
                    let mut budget = BodyBudget::new(DecodedBytes(limit as u64), None, BufferedBytes(u64::MAX));
                    let mut buf = [0; 127];
                    let mut delivered = 0;
                    loop {
                        let max = budget.probe().min(buf.len());
                        let n = block_on(stream.read(&mut buf[..max])).unwrap();
                        let accepted = budget.accept(n);
                        if delivered + n > limit {
                            prop_assert_eq!(delivered + n, limit + 1);
                            prop_assert_eq!(accepted, Err(BodyFailure::Limit(LimitKind::DecodedBody)), "{}", coding);
                            break;
                        }
                        prop_assert_eq!(accepted, Ok(()), "{}", coding);
                        if n == 0 {
                            prop_assert_eq!(delivered, len, "{}", coding);
                            break;
                        }
                        prop_assert_eq!(&buf[..n], &plain[delivered..delivered + n], "{}", coding);
                        delivered += n;
                    }
                }

                // Cross the wire limit on the last byte after many separate reads.
                let steps = Steps {
                    bytes: packed.into_iter(),
                    waited: false,
                    cut: false,
                };
                let source = bounded(Box::new(steps), WireBytes(wire.0 - 1));
                let mut stream = reader(&mut map(&[coding]), source, connection());
                let error = block_on(stream.read_to_end(&mut Vec::new())).unwrap_err();
                prop_assert_eq!(Error::from_body(error).kind(), ErrorKind::Limit(LimitKind::WireBody), "{}", coding);
            }
        }
    }
}
