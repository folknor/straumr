//! Body decoding (Content-Length, chunked, read-until-close) and encoding.

use crate::{
    BodyFraming, UsageError,
    error::PeerError,
    grammar::{hex_value, is_ows, is_tchar, skip_ows, skip_value},
    limits::Limits,
    parse::scanner::{HeadKind, HeadScanner, Scan, find_line},
    wire::push_hex,
    write::Output,
};

/// Identifies one streamed request or response. Use the token returned
/// by `ClientConn::send_request` or in [`crate::BodyPlan::Stream`] for
/// every write and for the end of that body. A successful end or a
/// connection reset invalidates all copies.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct BodyToken(u64);

#[cfg(not(target_has_atomic = "64"))]
compile_error!("HTTP body identities require 64-bit atomic operations");

struct BodyIdentities(std::sync::atomic::AtomicU64);

impl BodyIdentities {
    fn next(&self) -> Option<BodyToken> {
        use std::sync::atomic::Ordering::Relaxed;
        #[allow(deprecated)] // fetch_update is available on the minimum compiler.
        self.0
            .fetch_update(Relaxed, Relaxed, |id| id.checked_add(1))
            .ok()
            .map(BodyToken)
    }
}

impl BodyToken {
    pub(crate) fn issue() -> Self {
        // Plans can be abandoned, and a connection can be reset or replaced.
        // No identity is ever recycled, even on exhaustion.
        static IDS: BodyIdentities = BodyIdentities(std::sync::atomic::AtomicU64::new(0));
        IDS.next().expect("HTTP body identity space exhausted")
    }
}

#[test]
fn abandoned_body_identities_do_not_wrap() {
    let ids = BodyIdentities(std::sync::atomic::AtomicU64::new(u64::MAX - 2));
    let abandoned = ids.next().unwrap();
    assert_ne!(abandoned, ids.next().unwrap());
    assert_eq!(ids.next(), None);
    assert_eq!(ids.next(), None);
}

pub(crate) struct Progress {
    pub(crate) consumed: usize,
    pub(crate) step: Result<Step, PeerError>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Length {
        remaining: u64,
    },
    ChunkSize,
    ChunkData {
        remaining: u64,
    },
    ChunkDataEnd,
    Trailers,
    /// The trailer section (the first `len` unread bytes) was reported; it
    /// is consumed on the next step.
    TrailersReady {
        len: usize,
    },
    UntilClose,
    Done,
}

/// One decoding step's result. Data is the first `n` unread bytes, which the
/// caller emits and then consumes. Trailers are the first `n` unread bytes,
/// with their fields in the trailer scanner; the caller reports them and
/// leaves them unconsumed.
pub(crate) enum Step {
    Data(usize),
    Trailers(usize),
    Done,
    NeedMore,
}

pub(crate) enum Received {
    Data(std::ops::Range<usize>),
    Trailers,
    Done,
    NeedMore,
}

/// What the decoder does with a trailer section.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TrailerMode {
    /// Validate and consume it.
    Discard,
    /// Validate it, store its fields, and report it.
    Store,
    /// Validate it and report where it is, without storing its fields.
    Locate,
}

impl TrailerMode {
    pub(crate) const fn reporting(report: bool) -> Self {
        if report { Self::Store } else { Self::Discard }
    }
}

pub(crate) struct Decoder {
    state: State,
    scan: usize,
    total: u64,
    /// Chunk-extension bytes seen in this message, against their own
    /// budget: each chunk line is bounded, but their number is not.
    ext_bytes: usize,
}

impl BodyFraming {
    /// Whether the decoder is done immediately after the head. A chunked
    /// body still needs its final chunk even if it contains no data.
    #[must_use]
    pub fn ends_at_head(self) -> bool {
        let mut decoder = Decoder::new();
        decoder.start(self);
        decoder.is_done()
    }
}

#[test]
fn immediate_completion_requires_no_more_framing() {
    assert!(BodyFraming::None.ends_at_head());
    assert!(BodyFraming::Length(0).ends_at_head());
    assert!(!BodyFraming::Length(1).ends_at_head());
    assert!(!BodyFraming::Chunked.ends_at_head());
    assert!(!BodyFraming::UntilClose.ends_at_head());
}

impl Decoder {
    pub(crate) const fn new() -> Self {
        Self {
            state: State::Done,
            scan: 0,
            total: 0,
            ext_bytes: 0,
        }
    }

    /// Whether every byte of the message has been read: done, or only the
    /// already-received trailer section is left to hand over.
    pub(crate) fn is_read(&self) -> bool {
        matches!(self.state, State::Done | State::TrailersReady { .. })
    }

    /// Whether the whole body has been decoded and handed over.
    pub(crate) fn is_done(&self) -> bool {
        self.state == State::Done
    }

    #[cfg(feature = "client")]
    pub(crate) fn read_bound(&self) -> usize {
        match self.state {
            State::Length { remaining } | State::ChunkData { remaining } => {
                usize::try_from(remaining).unwrap_or(usize::MAX)
            }
            _ => 1,
        }
    }

    pub(crate) const fn remaining_chunk_data(&self) -> u64 {
        match self.state {
            State::ChunkData { remaining } => remaining,
            _ => 0,
        }
    }

    /// Both engines advance framing and pin exactly the same body range.
    /// The range is lent only after the connection handles any error.
    pub(crate) fn receive(
        &mut self,
        buf: &mut crate::buffer::Buffer,
        limits: &Limits,
        trailers: &mut HeadScanner,
        mode: TrailerMode,
    ) -> Result<Received, PeerError> {
        let Progress { consumed, step } =
            self.step(buf.unread(), buf.is_eof(), limits, trailers, mode);
        buf.consume(consumed);
        Ok(match step? {
            Step::Data(n) => {
                let start = buf.pos();
                buf.consume(n);
                Received::Data(start..start + n)
            }
            Step::Trailers(_) => Received::Trailers,
            Step::Done => Received::Done,
            Step::NeedMore => {
                buf.await_body();
                Received::NeedMore
            }
        })
    }

    pub(crate) fn behind<'a>(&self, buf: &'a crate::buffer::Buffer) -> &'a [u8] {
        &buf.unread()[self.trailer_len()..]
    }

    pub(crate) fn release(&self, buf: &mut crate::buffer::Buffer) {
        buf.consume(self.trailer_len());
    }

    /// The length of the trailer section reported by the last
    /// [`Step::Trailers`] (zero otherwise).
    fn trailer_len(&self) -> usize {
        match self.state {
            State::TrailersReady { len } => len,
            _ => 0,
        }
    }

    /// The caller consumed the reported trailer section itself: the body is
    /// done without consuming it again on the next step.
    pub(crate) fn take_trailers(&mut self) {
        if let State::TrailersReady { .. } = self.state {
            self.state = State::Done;
        }
    }

    pub(crate) fn start(&mut self, framing: BodyFraming) {
        self.scan = 0;
        self.total = 0;
        self.ext_bytes = 0;
        self.state = match framing {
            BodyFraming::None | BodyFraming::Length(0) => State::Done,
            BodyFraming::Length(n) => State::Length { remaining: n },
            BodyFraming::Chunked => State::ChunkSize,
            BodyFraming::UntilClose => State::UntilClose,
        };
    }

    /// Advances over `unread`, reporting the consumed framing prefix and
    /// stopping at the first data run or when more input is needed.
    /// [`TrailerMode::Locate`] reports a non-empty trailer section as
    /// [`Step::Trailers`] with its length
    /// without storing its fields, so nothing is allocated.
    #[inline]
    pub(crate) fn step(
        &mut self,
        unread: &[u8],
        eof: bool,
        limits: &Limits,
        trailers: &mut HeadScanner,
        mode: TrailerMode,
    ) -> Progress {
        let mut consumed = 0;
        let step = (|| {
            let store = mode == TrailerMode::Store;
            loop {
                let input = unread.get(consumed..).unwrap_or(&[]);
                match self.state {
                    State::Done => return Ok(Step::Done),
                    State::TrailersReady { len } => {
                        consumed += len;
                        self.state = State::Done;
                        return Ok(Step::Done);
                    }
                    State::Length { remaining } | State::ChunkData { remaining } => {
                        if input.is_empty() {
                            return if eof {
                                Err(PeerError::UnexpectedEof)
                            } else {
                                Ok(Step::NeedMore)
                            };
                        }
                        let n = usize::try_from(remaining)
                            .unwrap_or(usize::MAX)
                            .min(input.len());
                        let left = remaining - n as u64;
                        self.state = match self.state {
                            State::Length { .. } if left == 0 => State::Done,
                            State::Length { .. } => State::Length { remaining: left },
                            _ if left == 0 => State::ChunkDataEnd,
                            _ => State::ChunkData { remaining: left },
                        };
                        return Ok(Step::Data(n));
                    }
                    State::UntilClose => {
                        if input.is_empty() {
                            if eof {
                                self.state = State::Done;
                                return Ok(Step::Done);
                            }
                            return Ok(Step::NeedMore);
                        }
                        // Deliver up to the budget and refuse only the byte
                        // past it, so the events do not depend on how the input
                        // was split into reads.
                        let room = limits.max_body().0.saturating_sub(self.total);
                        if room == 0 {
                            return Err(limits.max_body().exceeded());
                        }
                        let n = usize::try_from(room).unwrap_or(usize::MAX).min(input.len());
                        self.total += n as u64;
                        return Ok(Step::Data(n));
                    }
                    State::ChunkSize => {
                        // The common chunk line, `<hex digits>` CR LF, in one
                        // pass; anything else (an extension, more than 16
                        // digits, a line begun on earlier input) takes the
                        // general path.
                        let fast = if self.scan == 0 {
                            bare_chunk_line(input)
                                .filter(|&(_, len)| len <= limits.max_chunk_line())
                        } else {
                            None
                        };
                        let size = if let Some((size, len)) = fast {
                            consumed += len;
                            size
                        } else {
                            let Some(end) = find_line(
                                input,
                                0,
                                &mut self.scan,
                                limits.max_chunk_line(),
                                || limits.over_chunk_line(),
                            )?
                            else {
                                return if eof {
                                    Err(PeerError::UnexpectedEof)
                                } else {
                                    Ok(Step::NeedMore)
                                };
                            };
                            let (size, ext_len) = parse_chunk_line(&input[..end])?;
                            self.ext_bytes += ext_len;
                            if self.ext_bytes > limits.max_chunk_extension_bytes() {
                                return Err(limits.over_chunk_extensions());
                            }
                            consumed += end + 2;
                            size
                        };
                        self.scan = 0;
                        if size == 0 {
                            trailers.reset();
                            self.state = State::Trailers;
                            continue;
                        }
                        // Check the declared size against the budget before a
                        // single data byte is read.
                        self.total = self
                            .total
                            .checked_add(size)
                            .filter(|&t| t <= limits.max_body().0)
                            .ok_or_else(|| limits.max_body().exceeded())?;
                        self.state = State::ChunkData { remaining: size };
                    }
                    State::ChunkDataEnd => match input {
                        [b'\r', b'\n', ..] => {
                            consumed += 2;
                            self.state = State::ChunkSize;
                        }
                        [] | [b'\r'] => {
                            return if eof {
                                Err(PeerError::UnexpectedEof)
                            } else {
                                Ok(Step::NeedMore)
                            };
                        }
                        _ => return Err(PeerError::InvalidChunkTerminator),
                    },
                    State::Trailers => {
                        match trailers.advance(input, limits, HeadKind::Trailer, store)? {
                            // Reporting may have been enabled after entire fields
                            // were discarded. The section is still buffered. Rebuild
                            // its index once, at completion, so toggling the setting
                            // between reads cannot cause repeated rescans.
                            Scan::Done(_)
                                if store && trailers.fields.len() != trailers.field_count() =>
                            {
                                trailers.reset();
                                continue;
                            }
                            Scan::Done(n)
                                if mode != TrailerMode::Discard && trailers.field_count() > 0 =>
                            {
                                // Framing bytes before the section are consumed
                                // now, so the section starts the unread input.
                                self.state = State::TrailersReady { len: n };
                                if store {
                                    crate::parse::scanner::drop_forbidden_trailers(
                                        input,
                                        &mut trailers.fields,
                                    );
                                    if trailers.fields.is_empty() {
                                        continue;
                                    }
                                }
                                return Ok(Step::Trailers(n));
                            }
                            Scan::Done(n) => {
                                consumed += n;
                                self.state = State::Done;
                                return Ok(Step::Done);
                            }
                            Scan::Partial => {
                                return if eof {
                                    Err(PeerError::UnexpectedEof)
                                } else {
                                    Ok(Step::NeedMore)
                                };
                            }
                        }
                    }
                }
            }
        })();
        Progress { consumed, step }
    }
}

/// Reads the `chunk-size` at the start of `input`: 1 to 16 hex digits,
/// leading zeros included, so the size cannot overflow. Returns it and the
/// number of digits. This is the only code that reads a chunk size.
#[inline(always)]
fn chunk_size(input: &[u8]) -> Result<(u64, usize), PeerError> {
    let mut size = 0u64;
    let mut digits = 0;
    while let Some(d) = input.get(digits).and_then(|&b| hex_value(b)) {
        if digits == crate::tuning::MAX_CHUNK_DIGITS {
            return Err(PeerError::OverLimit(crate::OverLimit::CHUNK_DIGITS));
        }
        size = (size << 4) | u64::from(d);
        digits += 1;
    }
    (digits > 0)
        .then_some((size, digits))
        .ok_or(PeerError::InvalidChunkSize)
}

/// A chunk line of a size and CR LF, nothing else: returns the size and the
/// line's length with its CR LF. `None` for any other line, and for one not
/// yet complete, so [`parse_chunk_line`] decides it.
#[inline(always)]
fn bare_chunk_line(input: &[u8]) -> Option<(u64, usize)> {
    let (size, digits) = chunk_size(input).ok()?;
    input[digits..]
        .starts_with(b"\r\n")
        .then_some((size, digits + 2))
}

/// Parses `chunk-size [ chunk-ext ]` (the line without its CRLF), returning
/// the size and the length of the extension part.
///
/// `chunk-ext = *( BWS ";" BWS ext-name [ BWS "=" BWS ext-val ] )`, where
/// `ext-val` is a token or a quoted string. Extensions are validated and
/// discarded: their meaning is defined per extension and none is in use.
pub(crate) fn parse_chunk_line(line: &[u8]) -> Result<(u64, usize), PeerError> {
    let (size, digits) = chunk_size(line)?;
    let mut rest = &line[digits..];
    if rest.first().is_some_and(|&b| b != b';' && !is_ows(b)) {
        return Err(PeerError::InvalidChunkSize);
    }
    while !rest.is_empty() {
        rest = skip_ows(rest);
        let [b';', after @ ..] = rest else {
            return Err(PeerError::InvalidChunkExtension);
        };
        rest = skip_ows(after);
        let name_len = rest.iter().take_while(|&&b| is_tchar(b)).count();
        if name_len == 0 {
            return Err(PeerError::InvalidChunkExtension);
        }
        rest = &rest[name_len..];
        let after_bws = skip_ows(rest);
        if let [b'=', value @ ..] = after_bws {
            rest = skip_value(skip_ows(value)).ok_or(PeerError::InvalidChunkExtension)?;
        }
        // Whitespace that is not followed by another extension is not part
        // of the grammar.
        if !rest.is_empty() && skip_ows(rest).is_empty() {
            return Err(PeerError::InvalidChunkExtension);
        }
    }
    Ok((size, line.len() - digits))
}

/// Bytes still owed by a fixed-length body. A transform that changes the
/// wire length can check the original producer with an independent counter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BodyLength(u64);

impl BodyLength {
    /// Start a body with the given declared length.
    #[must_use]
    pub const fn new(declared: u64) -> Self {
        Self(declared)
    }

    /// Bytes still required before the body can end.
    #[must_use]
    pub const fn remaining(self) -> u64 {
        self.0
    }

    /// Count a block, leaving the counter unchanged on overrun.
    ///
    /// # Errors
    ///
    /// Returns [`UsageError::BodyOverrun`] if the block exceeds the bytes left.
    pub fn consume(&mut self, bytes: usize) -> Result<(), UsageError> {
        self.0 = self
            .0
            .checked_sub(bytes as u64)
            .ok_or(UsageError::BodyOverrun {
                remaining: self.0,
                attempted: bytes,
            })?;
        Ok(())
    }

    /// Check the producer's end of body.
    ///
    /// # Errors
    ///
    /// Returns [`UsageError::BodyIncomplete`] if bytes are still owed.
    pub fn finish(self) -> Result<(), UsageError> {
        if self.0 == 0 {
            Ok(())
        } else {
            Err(UsageError::BodyIncomplete { remaining: self.0 })
        }
    }
}

/// How an outgoing body is written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Encoder {
    Length(BodyLength),
    Chunked,
    /// HTTP/1.0 peer and unknown length: raw bytes, end by closing.
    CloseDelimited,
    /// A client request with no body to send: bytes are dropped. (A server
    /// answer without content never streams: it completes at its head.)
    #[cfg(feature = "client")]
    Discard,
}

impl Encoder {
    #[cfg(feature = "client")]
    pub(crate) fn is_empty(self) -> bool {
        matches!(self, Self::Discard | Self::Length(BodyLength(0)))
    }

    pub(crate) fn write<O: Output + ?Sized>(
        &mut self,
        data: &[u8],
        out: &mut O,
    ) -> Result<(), UsageError> {
        match self {
            Self::Length(length) => {
                length.consume(data.len())?;
                out.put(data);
            }
            Self::Chunked => {
                // An empty chunk would end the body, so it is skipped.
                if !data.is_empty() {
                    push_hex(out, data.len() as u64);
                    out.put(b"\r\n");
                    out.put(data);
                    out.put(b"\r\n");
                }
            }
            Self::CloseDelimited => out.put(data),
            #[cfg(feature = "client")]
            Self::Discard => {}
        }
        Ok(())
    }

    pub(crate) fn finish_with_trailers<O: Output + ?Sized>(
        &mut self,
        trailers: &[(&str, &[u8])],
        out: &mut O,
    ) -> Result<(), UsageError> {
        match self {
            Self::Chunked => crate::wire::push_last_chunk_with_trailers(out, trailers),
            // HTTP/1.0 fallback still validates every discarded trailer.
            Self::CloseDelimited => crate::fields::check_trailers(trailers),
            _ if !trailers.is_empty() => Err(UsageError::TrailerNotAllowed),
            Self::Length(length) => length.finish(),
            #[cfg(feature = "client")]
            Self::Discard => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {

    use super::*;

    #[test]
    fn test_chunk_size_digits() {
        for (line, expected) in [
            (&b"0000000000000005"[..], Some(5)),
            (b"00000000000000005", None),
        ] {
            assert_eq!(straumr_test_http1::reference::chunk_size(line), expected);
            assert_eq!(chunk_size(line).ok().map(|(size, _)| size), expected);
        }
        for (line, size) in [
            (&b"0"[..], Some((0, 1))),
            (b"1aF;x", Some((0x1af, 3))),
            (b"ffffffffffffffff\r\n", Some((u64::MAX, 16))),
            (b"0000000000000005", Some((5, 16))),
            (b"00000000000000005", None),
            (b"1ffffffffffffffff\r\n", None),
            (b"", None),
            (b"\r\n", None),
            (b" 5", None),
            (b"x", None),
        ] {
            assert_eq!(chunk_size(line).ok(), size, "{line:?}");
        }
        assert_eq!(bare_chunk_line(b"5\r\nhello"), Some((5, 3)));
        for line in [&b"5;x\r\n"[..], b"5 \r\n", b"5\r", b"5\n", b"5", b"\r\n"] {
            assert_eq!(bare_chunk_line(line), None, "{line:?}");
        }
        assert_eq!(parse_chunk_line(b"5"), Ok((5, 0)));
        assert_eq!(parse_chunk_line(b"5;x"), Ok((5, 2)));
        assert_eq!(parse_chunk_line(b"5x"), Err(PeerError::InvalidChunkSize));
        assert_eq!(
            parse_chunk_line(b"5 "),
            Err(PeerError::InvalidChunkExtension)
        );
    }

    fn decode_all(
        framing: BodyFraming,
        input: &[u8],
        limits: &Limits,
    ) -> Result<Vec<u8>, PeerError> {
        let mut d = Decoder::new();
        d.start(framing);
        let mut trailers = HeadScanner::new();
        let mut pos = 0;
        let mut body = Vec::new();
        loop {
            let Progress { consumed, step } = d.step(
                &input[pos..],
                true,
                limits,
                &mut trailers,
                TrailerMode::Store,
            );
            pos += consumed;
            match step? {
                Step::Data(n) => {
                    body.extend_from_slice(&input[pos..pos + n]);
                    pos += n;
                }
                // Reported trailers are consumed on the next step.
                Step::Trailers(_) => assert!(!trailers.fields.is_empty()),
                Step::Done => return Ok(body),
                Step::NeedMore => return Err(PeerError::UnexpectedEof),
            }
        }
    }

    #[test]
    fn test_chunked_decodes_with_extensions_and_trailers() {
        let input = b"4;a=b;c=\"q\\\"x\"\r\nWiki\r\n5 ; ext\r\npedia\r\n0\r\nX-T: 1\r\n\r\n";
        let body = decode_all(BodyFraming::Chunked, input, &Limits::new());
        assert_eq!(body.as_deref(), Ok(&b"Wikipedia"[..]));
    }

    #[test]
    fn test_chunk_line_grammar() {
        assert_eq!(parse_chunk_line(b"ff"), Ok((255, 0)));
        assert_eq!(parse_chunk_line(b"0000000000000001"), Ok((1, 0)));
        assert_eq!(
            parse_chunk_line(b"00000000000000001"),
            Err(PeerError::OverLimit(crate::OverLimit::CHUNK_DIGITS))
        );
        assert_eq!(parse_chunk_line(b"ffffffffffffffff"), Ok((u64::MAX, 0)));
        assert_eq!(parse_chunk_line(b""), Err(PeerError::InvalidChunkSize));
        assert_eq!(parse_chunk_line(b" 5"), Err(PeerError::InvalidChunkSize));
        assert_eq!(parse_chunk_line(b"5x"), Err(PeerError::InvalidChunkSize));
        assert_eq!(parse_chunk_line(b"0x5"), Err(PeerError::InvalidChunkSize));
        assert_eq!(
            parse_chunk_line(b"5 "),
            Err(PeerError::InvalidChunkExtension)
        );
        assert_eq!(
            parse_chunk_line(b"5;"),
            Err(PeerError::InvalidChunkExtension)
        );
        assert_eq!(
            parse_chunk_line(b"5;a="),
            Err(PeerError::InvalidChunkExtension)
        );
        assert_eq!(
            parse_chunk_line(b"5;a=\"x"),
            Err(PeerError::InvalidChunkExtension)
        );
        assert_eq!(
            parse_chunk_line(b"5;a b"),
            Err(PeerError::InvalidChunkExtension)
        );
        assert_eq!(parse_chunk_line(b"5 ;a = b ;c"), Ok((5, 10)));
    }

    #[test]
    fn test_chunk_budget_checked_before_data() {
        let limits = Limits::new().with_max_body(crate::BodyLimit(10));
        let r = decode_all(BodyFraming::Chunked, b"b\r\n", &limits);
        assert_eq!(r, Err(crate::BodyLimit(10).exceeded()));
        let r = decode_all(BodyFraming::Chunked, b"5\r\n12345\r\n6\r\n", &limits);
        assert_eq!(r, Err(crate::BodyLimit(10).exceeded()));
        let r = decode_all(
            BodyFraming::Chunked,
            b"5\r\n12345\r\n5\r\n12345\r\n0\r\n\r\n",
            &limits,
        );
        assert_eq!(r.as_deref(), Ok(&b"1234512345"[..]));
    }

    #[test]
    fn test_chunk_terminator_and_eof_errors() {
        let r = decode_all(BodyFraming::Chunked, b"1\r\naXY", &Limits::new());
        assert_eq!(r, Err(PeerError::InvalidChunkTerminator));
        let r = decode_all(BodyFraming::Chunked, b"1\r\na\r", &Limits::new());
        assert_eq!(r, Err(PeerError::UnexpectedEof));
        let r = decode_all(BodyFraming::Length(5), b"abc", &Limits::new());
        assert_eq!(r, Err(PeerError::UnexpectedEof));
        let r = decode_all(BodyFraming::UntilClose, b"abc", &Limits::new());
        assert_eq!(r.as_deref(), Ok(&b"abc"[..]));
        let r = decode_all(
            BodyFraming::UntilClose,
            b"abc",
            &Limits::new().with_max_body(crate::BodyLimit(2)),
        );
        assert_eq!(r, Err(crate::BodyLimit(2).exceeded()));
    }

    #[test]
    fn test_encoder_chunked_skips_empty_and_terminates() {
        let mut out = Vec::new();
        let mut e = Encoder::Chunked;
        e.write(b"", &mut out).unwrap();
        e.write(b"hello world, this is longer", &mut out).unwrap();
        e.finish_with_trailers(&[], &mut out).unwrap();
        assert_eq!(out, b"1b\r\nhello world, this is longer\r\n0\r\n\r\n");
    }

    #[test]
    fn test_encoder_length_mismatch() {
        let mut out = Vec::new();
        let mut e = Encoder::Length(BodyLength::new(3));
        assert_eq!(
            e.write(b"abcd", &mut out),
            Err(UsageError::BodyOverrun {
                remaining: 3,
                attempted: 4
            })
        );
        e.write(b"ab", &mut out).unwrap();
        assert_eq!(
            e.finish_with_trailers(&[], &mut out),
            Err(UsageError::BodyIncomplete { remaining: 1 })
        );
        e.write(b"c", &mut out).unwrap();
        assert_eq!(e.finish_with_trailers(&[], &mut out), Ok(()));
    }
}
