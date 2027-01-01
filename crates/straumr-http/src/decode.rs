use super::*;
use crate::body::{BodySource, Reader};
use mzstd::{DecodeLimits, DecodeOperation, DecoderConfig, DecoderStatus, Decompressor};
use std::task::{Context, Poll, ready};

use straumr_http_core::ContentCoding;

mod brotli;
mod gzip;
mod negotiation;
pub(crate) use negotiation::Plan;

/// The content coding that a client was undoing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DecoderKind {
    Gzip,
    Brotli,
    Zstd,
}

const fn decoder_for(c: ContentCoding) -> Option<DecoderKind> {
    match c {
        ContentCoding::Gzip => Some(DecoderKind::Gzip),
        ContentCoding::Br => Some(DecoderKind::Brotli),
        ContentCoding::Zstd => Some(DecoderKind::Zstd),
        ContentCoding::Identity => None,
    }
}

const fn content(kind: DecoderKind) -> ContentCoding {
    match kind {
        DecoderKind::Gzip => ContentCoding::Gzip,
        DecoderKind::Brotli => ContentCoding::Br,
        DecoderKind::Zstd => ContentCoding::Zstd,
    }
}
const OFFER: [DecoderKind; ContentCoding::ALL.len() - 1] =
    [DecoderKind::Gzip, DecoderKind::Brotli, DecoderKind::Zstd];
const _: () = {
    let mut order = [ContentCoding::Identity; ContentCoding::ALL.len()];
    let mut i = 0;
    while i < OFFER.len() {
        order[i] = content(OFFER[i]);
        i += 1;
    }
    assert!(ContentCoding::permutation(order));
};
pub(crate) static ACCEPTED_CODINGS: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    OFFER
        .into_iter()
        .map(content)
        .map(ContentCoding::token)
        .collect::<Vec<_>>()
        .join(", ")
});

/// How the client presents the response body. Untouched fields remain in the head.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BodyCoding {
    Identity,
    /// The client removes the coding, length and digests of the coded bytes.
    /// Validators still identify the origin representation for revalidation.
    /// Never combine them with a decoded byte offset in an If-Range request.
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

fn elements(headers: &HeaderMap) -> impl Iterator<Item = &[u8]> {
    headers
        .get_all(CONTENT_ENCODING)
        .into_iter()
        .flat_map(|value| straumr_http_core::grammar::list_elements(value.as_bytes()))
}
pub(crate) fn is_coded(headers: &HeaderMap) -> bool {
    ContentCoding::is_coded(elements(headers))
}
/// Count all fields as one list. Identity adds no transformation.
fn coding(headers: &HeaderMap) -> std::result::Result<Option<DecoderKind>, Undecoded> {
    let mut found = None;
    for token in elements(headers) {
        let token = std::str::from_utf8(token).map_err(|_| Undecoded::Unreadable)?;
        let known = ContentCoding::parse(token).ok_or(Undecoded::Unknown)?;
        let Some(codec) = decoder_for(known) else {
            continue;
        };
        if found.replace(codec).is_some() {
            return Err(Undecoded::Stacked);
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
        Self(Representation::Pass(if !is_coded(headers) {
            BodyCoding::Identity
        } else {
            BodyCoding::Untouched(why)
        }))
    }

    pub(crate) fn open(
        self,
        head: &mut session::Head,
        source: Reader,
        exchange: crate::model::HttpExchange,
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
                BodyCoding::Decoded(content(codec)),
            ),
            Representation::Pass(coding) => (source, coding),
            Representation::Exact(_) => (source, BodyCoding::Identity),
        };
        (reader, budget, coding)
    }
}

#[cfg(test)]
fn reader(headers: &mut HeaderMap, source: Reader, exchange: crate::model::HttpExchange) -> Reader {
    match coding(headers).ok().flatten() {
        Some(codec) => decode(headers, source, exchange, codec),
        None => source,
    }
}
fn decode(
    headers: &mut HeaderMap,
    source: Reader,
    exchange: crate::model::HttpExchange,
    coding: DecoderKind,
) -> Reader {
    // Origin validators and range coordinates still identify the coded
    // representation. Never use an offset in decoded bytes to resume it.
    // A digest alongside the decoded stream would authenticate other bytes.
    for name in straumr_http_core::fields::DIGESTS {
        headers.remove(name);
    }
    headers.remove(CONTENT_LENGTH);
    headers.remove(CONTENT_ENCODING);
    Box::new(Decoded {
        exchange,
        coding,
        input: Input::new(source),
        state: State::Initial,
    })
}

// Bound history per decoder independently of the response byte budget.
const ZSTD_LIMITS: DecodeLimits =
    match DecodeLimits::DEFAULT.with_max_window_log(crate::tuning::decode::ZSTD_WINDOW_LOG) {
        Ok(limits) => limits,
        Err(_) => panic!("invalid decoder window"),
    };

fn decoder(coding: DecoderKind) -> Box<dyn Decoder> {
    match coding {
        DecoderKind::Gzip => Box::new(gzip::Gzip::new()),
        DecoderKind::Brotli => Box::new(brotli::Brotli::new()),
        DecoderKind::Zstd => Box::new(Zstd {
            session: Decompressor::new(DecoderConfig::default().with_limits(ZSTD_LIMITS))
                .into_session(),
            flush: false,
            finished: false,
        }),
    }
}

/// Undoes one coding. `out` is not empty, and zero is the end of the coded stream and of the
/// input.
trait Decoder: Send {
    fn poll_decode(
        &mut self,
        input: &mut Input,
        cx: &mut Context<'_>,
        out: &mut [u8],
    ) -> Poll<std::result::Result<usize, Fault>>;
}

/// Why a decoder stopped. Only the first is about the coding, and is reported as that. An error
/// of the body below it, even of an end that came too soon, stays what it is.
enum Fault {
    Rejected(DecodeError),
    Failed(Error),
}
impl From<Error> for Fault {
    fn from(error: Error) -> Self {
        Self::Failed(error)
    }
}
impl From<DecodeError> for Fault {
    fn from(reason: DecodeError) -> Self {
        Self::Rejected(reason)
    }
}
impl Fault {
    fn allocation() -> Self {
        Self::Failed(Error::new(crate::Reason::Local(
            crate::LocalKind::DecoderAllocation,
        )))
    }
    fn into_error(self, exchange: crate::model::HttpExchange) -> Error {
        match self {
            Self::Failed(error) => error,
            Self::Rejected(reason) => {
                straumr_diagnostics::report!(crate::telemetry::Event::HttpDecodeRejected {
                    exchange,
                    cause: reason
                });
                Error::new(crate::Reason::Decode(reason))
            }
        }
    }
}

/// The coded body, a buffer at a time.
struct Input {
    source: Reader,
    buffer: Box<[u8]>,
    unread: std::ops::Range<usize>,
    fills: u8,
}
impl Input {
    fn new(source: Reader) -> Self {
        Self {
            source,
            buffer: vec![0; crate::tuning::decode::DECODE_BUFFER].into(),
            unread: 0..0,
            fills: 0,
        }
    }
    /// What is here already.
    fn buffered(&self) -> &[u8] {
        &self.buffer[self.unread.clone()]
    }
    /// Reads only if nothing is here. It is empty at the end of the body.
    fn poll_fill(&mut self, cx: &mut Context<'_>) -> Poll<Result<&[u8]>> {
        if self.unread.is_empty() {
            // One decoder poll can swallow many buffers without emitting a byte.
            if self.fills == crate::tuning::decode::DECODE_TURNS {
                straumr_base::time::repoll(cx.waker());
                return Poll::Pending;
            }
            self.fills += 1;
            self.unread = 0..ready!(self.source.poll_read(cx, &mut self.buffer))?;
        }
        Poll::Ready(Ok(self.buffered()))
    }
    fn consume(&mut self, n: usize) {
        self.unread.start += n;
    }
}

struct Decoded {
    exchange: crate::model::HttpExchange,
    coding: DecoderKind,
    input: Input,
    state: State,
}
enum State {
    Initial,
    Reading(Box<dyn Decoder>),
    Empty,
}
impl BodySource for Decoded {
    fn poll_read(&mut self, cx: &mut Context<'_>, out: &mut [u8]) -> Poll<Result<usize>> {
        if out.is_empty() {
            return Poll::Ready(Ok(0));
        }
        self.input.fills = 0;
        // Only the framed reader can confirm an empty body. Peek without
        // consuming anything, so even a one-byte prefix goes to the decoder.
        loop {
            match &mut self.state {
                State::Initial => {
                    let empty = ready!(self.input.poll_fill(cx))?.is_empty();
                    self.state = if empty {
                        State::Empty
                    } else {
                        State::Reading(decoder(self.coding))
                    };
                }
                State::Reading(decoder) => {
                    let read = ready!(decoder.poll_decode(&mut self.input, cx, out));
                    return Poll::Ready(read.map_err(|fault| fault.into_error(self.exchange)));
                }
                State::Empty => return Poll::Ready(Ok(0)),
            }
        }
    }
}
fn zstd_fault(error: &mzstd::DecodeError) -> Fault {
    use mzstd::DecodeError as Z;
    let coding = ContentCoding::Zstd;
    match *error {
        Z::WindowLimitExceeded { window_size, limit } => {
            DecodeError::Window { window_size, limit }.into()
        }
        Z::DictionaryUnsupported { .. } | Z::DictionaryMismatch { .. } => {
            DecodeError::DictionaryRequired.into()
        }
        Z::UnexpectedEndOfInput => DecodeError::EndsEarly(coding).into(),
        Z::InvalidData { .. } | Z::ChecksumMismatch { .. } | Z::ContentSizeMismatch { .. } => {
            DecodeError::Corrupt(coding).into()
        }
        Z::AllocationFailed => Fault::allocation(),
        // Streaming output and no session byte limits. The upstream enum is
        // non-exhaustive, so unknown failures also need a fallback.
        // Concatenated frames are enabled. Only single-frame mode can
        // report trailing data, and Finished requires the caller's EOF.
        Z::TrailingData { .. }
        | Z::OutputTooSmall { .. }
        | Z::InputLimitExceeded { .. }
        | Z::OutputLimitExceeded { .. }
        | Z::InvalidState => Error::invariant().into(),
        _ => Error::invariant().into(),
    }
}

/// mzstd takes some coded literals whose streams do not end where RFC 8878 (4.2.2) has them end.
/// It does so on purpose, to give what the C decoder of the zstd project gives for them on 64-bit
/// little-endian machines, and has no setting for it. That stays: a client that refused them would
/// only fail where others do not. The window, the limits, the size and the checksum of a frame hold for
/// them as well.
struct Zstd {
    session: mzstd::DecoderSessionOwned,
    flush: bool,
    finished: bool,
}
impl Decoder for Zstd {
    fn poll_decode(
        &mut self,
        input: &mut Input,
        cx: &mut Context<'_>,
        out: &mut [u8],
    ) -> Poll<std::result::Result<usize, Fault>> {
        let s = self;
        loop {
            if s.finished {
                return Poll::Ready(Ok(0));
            }
            let flushing = s.flush;
            let mut reason = DecodeError::Corrupt(ContentCoding::Zstd);
            let p = if s.flush {
                s.session.flush(out)
            } else {
                let bytes = ready!(input.poll_fill(cx))?;
                if bytes.is_empty() {
                    reason = DecodeError::EndsEarly(ContentCoding::Zstd);
                    s.session.finish(out)
                } else {
                    s.session.process(bytes, out, DecodeOperation::Process)
                }
            }
            .map_err(|failure| zstd_fault(&failure.into_error()))?;
            input.consume(p.consumed);
            s.flush = p.status == DecoderStatus::NeedsOutput;
            s.finished = p.status == DecoderStatus::Finished;
            if p.consumed == 0 && p.produced == 0 && !s.finished && flushing == s.flush {
                return Poll::Ready(Err(reason.into()));
            }
            if p.produced > 0 {
                return Poll::Ready(Ok(p.produced));
            }
        }
    }
}

/// Count encoded input independently of the expansion limit.
fn bounded(source: Reader, WireBytes(left): WireBytes) -> Reader {
    Box::new(Bounded { source, left })
}
struct Bounded {
    source: Reader,
    left: u64,
}
impl BodySource for Bounded {
    fn poll_read(&mut self, cx: &mut Context<'_>, out: &mut [u8]) -> Poll<Result<usize>> {
        let s = self;
        let max = crate::body::budget::probe_size(s.left, out.len());
        let n = ready!(s.source.poll_read(cx, &mut out[..max]))?;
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
    use crate::body::tests::bytes;
    use futures_lite::future::block_on;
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
    fn connection() -> crate::model::HttpExchange {
        crate::model::HttpExchange {
            connection: ClientConnection::next(ClientPurpose::Application),
            ordinal: crate::model::RequestOrdinal::new(std::num::NonZeroU64::MIN),
            stream: None,
        }
    }
    #[test]
    fn unexpected_eof_from_input_is_not_a_codec_rejection() {
        struct Cut;
        impl BodySource for Cut {
            fn poll_read(&mut self, _: &mut Context<'_>, _: &mut [u8]) -> Poll<Result<usize>> {
                let cut = io::ErrorKind::UnexpectedEof;
                Poll::Ready(Err(Error::broken(None, true, io::Error::from(cut))))
            }
        }
        for coding in ["gzip", "br", "zstd"] {
            let mut body = reader(&mut map(&[coding]), Box::new(Cut), connection());
            let (read, events) = straumr_diagnostics::gather(|| block_on(body.read(&mut [0])));
            assert_eq!(read.unwrap_err().kind(), ErrorKind::Truncated);
            assert_eq!(events.len(), 0);
        }
    }
    #[test]
    fn allocation_failure_is_local() {
        let fault = zstd_fault(&mzstd::DecodeError::AllocationFailed);
        let error = fault.into_error(connection());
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
        let n = usize::from(crate::tuning::decode::DECODE_TURNS) + 1;
        let mut plain = bounded(bytes(&vec![0; n + 1]), WireBytes(n as u64));
        for _ in 0..n {
            assert!(matches!(
                plain.poll_read(&mut cx, &mut [0]),
                Poll::Ready(Ok(1))
            ));
        }
        assert_eq!(wake.0.load(Ordering::Relaxed), 0);
        assert!(
            matches!(plain.poll_read(&mut cx,&mut [0]),Poll::Ready(Err(e)) if e.kind()==ErrorKind::Limit(LimitKind::WireBody))
        );
        // Concatenated empty frames need input but produce no output.
        let frame = [0x28u8, 0xb5, 0x2f, 0xfd, 0, 0, 1, 0, 0];
        let input = frame.repeat(n * crate::tuning::decode::DECODE_BUFFER / frame.len() + 1);
        let mut decoded = reader(&mut map(&["zstd"]), bytes(&input), connection());
        assert!(decoded.poll_read(&mut cx, &mut [0]).is_pending());
        assert_eq!(wake.0.load(Ordering::Relaxed), 1);
        assert!(matches!(
            decoded.poll_read(&mut cx, &mut [0]),
            Poll::Ready(Ok(0))
        ));
    }
    #[test]
    fn settings_zstd_window() {
        let mib = (1usize << crate::tuning::decode::ZSTD_WINDOW_LOG) >> 20;
        straumr_test_support::guide::contains_in(
            include_str!("../README.md"),
            "**Compression**",
            &format!("windows up to {mib} MiB"),
        );
        let frame = vec![0x28u8, 0xb5, 0x2f, 0xfd, 0, 0x70, 1, 0, 0];
        let mut body = reader(&mut map(&["zstd"]), bytes(&frame), connection());
        assert_eq!(block_on(body.read_to_end(&mut Vec::new())).unwrap(), 0);
    }

    #[test]
    fn oversized_zstd_window_is_a_limit() {
        // Non-single-segment frame with window log 25 and a final empty block.
        let frame = vec![0x28u8, 0xb5, 0x2f, 0xfd, 0, 0x78, 1, 0, 0];
        let mut body = reader(&mut map(&["zstd"]), bytes(&frame), connection());
        let error = block_on(body.read_to_end(&mut Vec::new())).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Limit(LimitKind::DecoderWindow));
    }

    #[test]
    fn decoded_bytes_lose_digests_but_keep_origin_validators() {
        for (encoding, decoded) in [("gzip", true), ("unknown", false)] {
            let mut headers = map(&[encoding]);
            for name in straumr_http_core::fields::DIGESTS {
                headers.insert(name, HeaderValue::from_static("digest"));
            }
            headers.insert("etag", HeaderValue::from_static("\"tag\""));
            drop(reader(&mut headers, bytes(b""), connection()));
            for name in straumr_http_core::fields::DIGESTS {
                assert_eq!(headers.contains_key(name), !decoded);
            }
            assert!(headers.contains_key("etag"));
        }
    }

    #[test]
    fn which_coding_is_undone() {
        for advertised in advertised_codings() {
            let mut headers = HeaderMap::new();
            headers.insert(CONTENT_ENCODING, HeaderValue::from_str(advertised).unwrap());
            let mut decoded = reader(&mut headers, bytes(b""), connection());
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
                coding(&map(fields)).ok().flatten().map(content),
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
            let source = bytes(b"\x00raw\xff");
            let mut out = Vec::new();
            block_on(reader(&mut h, source, connection()).read_to_end(&mut out)).unwrap();
            assert_eq!(out, b"\x00raw\xff", "{fields:?}");
            assert_eq!(h, before, "{fields:?}");
        }
        // A known coding is undone and its headers go.
        let mut h = map(&["x-gzip"]);
        let _ = reader(&mut h, bytes(b""), connection());
        assert!(!h.contains_key(CONTENT_ENCODING) && !h.contains_key(CONTENT_LENGTH));
    }
    /// One byte at a time, each only when asked again.
    struct Steps {
        bytes: std::vec::IntoIter<u8>,
        waited: bool,
        cut: bool,
    }
    impl BodySource for Steps {
        fn poll_read(&mut self, cx: &mut Context<'_>, out: &mut [u8]) -> Poll<Result<usize>> {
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
                None if self.cut => Poll::Ready(Err(Error::new(crate::Reason::Truncated))),
                None => Poll::Ready(Ok(0)),
            }
        }
    }
    /// Output that fills every buffer, input that comes a byte at a time, and what is wrong only
    /// behind the end of the stream.
    #[test]
    fn brotli_gives_all_of_it_whatever_the_pieces() {
        let plain: Vec<u8> = (0..30_000u32)
            .map(|n| (n * n / 700).to_le_bytes()[0])
            .collect();
        let packed = encode_run("br", &plain);
        let why = |error: &Error| match error.reason() {
            crate::Reason::Decode(reason) => Some(*reason),
            _ => None,
        };
        let read = |stream: &[u8], cut, size| {
            let source = Steps {
                bytes: Vec::from(stream).into_iter(),
                waited: false,
                cut,
            };
            let mut body = reader(&mut map(&["br"]), Box::new(source), connection());
            let (mut out, mut buf) = (Vec::new(), vec![0; size]);
            loop {
                match block_on(body.read(&mut buf)) {
                    Ok(0) => return (out, Ok(())),
                    Ok(n) => out.extend(&buf[..n]),
                    Err(error) => return (out, Err((error.kind(), why(&error)))),
                }
            }
        };
        let longer = [&packed[..], b"x"].concat();
        let trailing = DecodeError::TrailingData(ContentCoding::Br);
        let trailing = Err((ErrorKind::Decode, Some(trailing)));
        for size in [1, 7, 1000, 100_000] {
            for (stream, cut, end) in [
                (&packed, false, Ok(())),
                (&packed, true, Err((ErrorKind::Truncated, None))),
                (&longer, false, trailing),
            ] {
                let (out, ended) = read(stream, cut, size);
                assert!(out == plain, "{size}");
                assert_eq!(ended, end, "{size}");
            }
            let (out, ended) = read(&packed[..packed.len() / 2], false, size);
            assert!(plain.starts_with(&out));
            let early = DecodeError::EndsEarly(ContentCoding::Br);
            assert_eq!(ended, Err((ErrorKind::Decode, Some(early))));
            // What is too much can also come along with the rest.
            let mut body = reader(&mut map(&["br"]), bytes(&longer), connection());
            let mut out = Vec::new();
            let error = block_on(body.read_to_end(&mut out)).unwrap_err();
            assert!(out == plain);
            assert_eq!(Err((error.kind(), why(&error))), trailing);
        }
        // All of it is here, and the body has not said yet that it ends.
        struct Open(Reader);
        impl BodySource for Open {
            fn poll_read(&mut self, cx: &mut Context<'_>, out: &mut [u8]) -> Poll<Result<usize>> {
                match ready!(self.0.poll_read(cx, out)) {
                    Ok(0) => Poll::Pending,
                    read => Poll::Ready(read),
                }
            }
        }
        let open = Box::new(Open(bytes(&packed)));
        let mut body = reader(&mut map(&["br"]), open, connection());
        let mut buf = [0; 1000];
        for part in plain.chunks(1000) {
            let mut got = 0;
            while got < part.len() {
                let read = body.read(&mut buf[got..part.len()]);
                let n = block_on(futures_lite::future::poll_once(read)).unwrap();
                let n = n.unwrap();
                assert_ne!(n, 0);
                got += n;
            }
            assert!(buf[..got] == *part);
        }
        let read = body.read(&mut buf);
        assert!(block_on(futures_lite::future::poll_once(read)).is_none());
    }
    /// An upload can fail after the head of its response, which then ends with that: while the
    /// decoder needs more, and also behind the end of the coded stream.
    #[test]
    fn the_failure_of_an_upload_passes_a_decoder_as_it_is() {
        struct Fails(Reader);
        impl BodySource for Fails {
            fn poll_read(&mut self, cx: &mut Context<'_>, out: &mut [u8]) -> Poll<Result<usize>> {
                match ready!(self.0.poll_read(cx, out)) {
                    Ok(0) => Poll::Ready(Err(Error::reader(io::ErrorKind::UnexpectedEof.into()))),
                    read => Poll::Ready(read),
                }
            }
        }
        let plain = [b'a'; 300];
        for coding in ["gzip", "br", "zstd"] {
            let packed = encode_run(coding, &plain);
            for n in [packed.len(), packed.len() - 1, 1, 0] {
                let source = Box::new(Fails(bytes(&packed[..n])));
                let mut body = reader(&mut map(&[coding]), source, connection());
                let mut out = Vec::new();
                let (end, events) =
                    straumr_diagnostics::gather(|| block_on(body.read_to_end(&mut out)));
                assert!(plain.starts_with(&out), "{coding} {n}");
                assert!(n < packed.len() || out == plain, "{coding}");
                assert!(
                    matches!(
                        end.unwrap_err().body_failure(),
                        Some(crate::RequestBodyFailure::Reader(_))
                    ),
                    "{coding} {n}"
                );
                assert_eq!(events.len(), 0, "{coding} {n}");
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
            end.map_err(|e| e.kind())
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
            let mut body = reader(&mut map(&["gzip"]), bytes(&member), connection());
            let mut out = Vec::new();
            let mut buf = vec![0; size];
            let failed = loop {
                match block_on(body.read(&mut buf)) {
                    Ok(n) => {
                        assert_ne!(n, 0);
                        out.extend(&buf[..n]);
                    }
                    Err(error) => break error.kind(),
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
        input: Reader,
        consumed: Arc<AtomicUsize>,
    }

    impl BodySource for Counted {
        fn poll_read(&mut self, cx: &mut Context<'_>, out: &mut [u8]) -> Poll<Result<usize>> {
            let n = ready!(self.input.poll_read(cx, out))?;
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
                let mut encoder = mbrotli::Compressor::new(Default::default()).unwrap();
                encoder.compress(plain).unwrap()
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
                    input: crate::body::tests::bytes(&bytes),
                    consumed: Arc::clone(&consumed),
                };
                let source = bounded(Box::new(input), WireBytes(limit as u64));
                let mut stream = reader(&mut map(&[coding]), source, connection());
                let mut left = 4096;
                let end = loop {
                    match block_on(stream.read(&mut vec![0; left])) {
                        Err(e) => break Err(e.kind()),
                        Ok(n) if n == 0 || n == left => break Ok(()),
                        Ok(n) => left -= n,
                    }
                };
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
                    let source = bounded(bytes(&packed), wire);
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
                prop_assert_eq!(error.kind(), ErrorKind::Limit(LimitKind::WireBody), "{}", coding);
            }
        }
    }
}
