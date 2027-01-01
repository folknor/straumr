//! Body decoding: Content-Length, chunked, read until close.

use super::{
    BodyFraming,
    buffer::Buffer,
    scanner::{HeadKind, HeadScanner, ScanResult, drop_forbidden_trailers, find_line},
};
use crate::{
    HttpRule, Limits, OverLimit,
    grammar::{hex_value, is_ows, is_tchar, skip_ows, skip_value},
    tuning::MAX_CHUNK_DIGITS,
};

pub(crate) struct Decoded {
    pub(crate) consumed: usize,
    pub(crate) step: Result<Step, HttpRule>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DecodeState {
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
    /// The section stays unread until the next step.
    Trailers(std::ops::Range<usize>),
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
    pub(crate) const fn reporting(report: super::Trailers) -> Self {
        match report {
            super::Trailers::Report => Self::Store,
            super::Trailers::Discard => Self::Discard,
        }
    }
}

pub(crate) struct Decoder {
    state: DecodeState,
    scan: usize,
    total: u64,
    /// Chunk-extension bytes seen in this message, against their own
    /// budget: each chunk line is bounded, but their number is not.
    ext_bytes: usize,
}

impl Decoder {
    pub(crate) const fn new() -> Self {
        Self {
            state: DecodeState::Done,
            scan: 0,
            total: 0,
            ext_bytes: 0,
        }
    }

    /// Whether every byte of the message has been read: done, or only the
    /// already-received trailer section is left to hand over.
    pub(crate) fn is_read(&self) -> bool {
        matches!(
            self.state,
            DecodeState::Done | DecodeState::TrailersReady { .. }
        )
    }

    /// Whether the whole body has been decoded and handed over.
    pub(crate) fn is_done(&self) -> bool {
        self.state == DecodeState::Done
    }

    pub(crate) fn read_bound(&self) -> usize {
        match self.state {
            DecodeState::Length { remaining } | DecodeState::ChunkData { remaining } => {
                usize::try_from(remaining).unwrap_or(usize::MAX)
            }
            _ => 1,
        }
    }

    pub(crate) const fn remaining_chunk_data(&self) -> u64 {
        match self.state {
            DecodeState::ChunkData { remaining } => remaining,
            _ => 0,
        }
    }

    /// Both engines advance framing and pin exactly the same body range.
    /// The range is lent only after the connection handles any error.
    pub(crate) fn receive(
        &mut self,
        buf: &mut Buffer,
        limits: &Limits,
        trailers: &mut HeadScanner,
        mode: TrailerMode,
    ) -> Result<Received, HttpRule> {
        let Decoded { consumed, step } =
            self.step(buf.unread(), buf.is_eof(), limits, trailers, mode);
        buf.consume(consumed);
        Ok(match step? {
            Step::Data(n) => Received::Data(buf.take(n)),
            Step::Trailers(n) => Received::Trailers(buf.ahead(n)),
            Step::Done => Received::Done,
            Step::NeedMore => {
                buf.await_body();
                Received::NeedMore
            }
        })
    }

    pub(crate) fn behind<'a>(&self, buf: &'a Buffer) -> &'a [u8] {
        &buf.unread()[self.trailer_len()..]
    }

    pub(crate) fn release(&self, buf: &mut Buffer) {
        buf.consume(self.trailer_len());
    }

    /// The length of the trailer section reported by the last
    /// [`Step::Trailers`] (zero otherwise).
    fn trailer_len(&self) -> usize {
        match self.state {
            DecodeState::TrailersReady { len } => len,
            _ => 0,
        }
    }

    /// If a trailer section was reported, the caller has consumed it itself: the
    /// body is done without consuming it again on the next step.
    pub(crate) fn take_trailers(&mut self) {
        if let DecodeState::TrailersReady { .. } = self.state {
            self.state = DecodeState::Done;
        }
    }

    pub(crate) fn start(&mut self, framing: BodyFraming) {
        self.scan = 0;
        self.total = 0;
        self.ext_bytes = 0;
        self.state = match framing {
            BodyFraming::None => DecodeState::Done,
            BodyFraming::Length(n) => DecodeState::Length { remaining: n.get() },
            BodyFraming::Chunked => DecodeState::ChunkSize,
            BodyFraming::UntilClose => DecodeState::UntilClose,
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
    ) -> Decoded {
        let mut consumed = 0;
        let step = (|| {
            let store = mode == TrailerMode::Store;
            loop {
                let input = &unread[consumed..];
                match self.state {
                    DecodeState::Done => return Ok(Step::Done),
                    DecodeState::TrailersReady { len } => {
                        consumed += len;
                        self.state = DecodeState::Done;
                        return Ok(Step::Done);
                    }
                    DecodeState::Length { remaining } | DecodeState::ChunkData { remaining } => {
                        if input.is_empty() {
                            return if eof {
                                Err(HttpRule::UnexpectedEof)
                            } else {
                                Ok(Step::NeedMore)
                            };
                        }
                        let n = usize::try_from(remaining)
                            .unwrap_or(usize::MAX)
                            .min(input.len());
                        let left = remaining - n as u64;
                        self.state = match self.state {
                            DecodeState::Length { .. } if left == 0 => DecodeState::Done,
                            DecodeState::Length { .. } => DecodeState::Length { remaining: left },
                            _ if left == 0 => DecodeState::ChunkDataEnd,
                            _ => DecodeState::ChunkData { remaining: left },
                        };
                        return Ok(Step::Data(n));
                    }
                    DecodeState::UntilClose => {
                        if input.is_empty() {
                            if eof {
                                self.state = DecodeState::Done;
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
                    DecodeState::ChunkSize => {
                        // The common chunk line, `<hex digits>` CR LF, in one
                        // pass; anything else (an extension, more than 16
                        // digits, a line begun on earlier input) takes the
                        // general path.
                        let fast = if self.scan == 0 {
                            bare_chunk_line(input)
                                .filter(|&(_, len)| len <= limits.max_chunk_line().0)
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
                                limits.max_chunk_line().0,
                                || limits.over_chunk_line().into(),
                            )?
                            else {
                                return if eof {
                                    Err(HttpRule::UnexpectedEof)
                                } else {
                                    Ok(Step::NeedMore)
                                };
                            };
                            let (size, ext_len) = parse_chunk_line(&input[..end])?;
                            self.ext_bytes += ext_len;
                            if self.ext_bytes > limits.max_chunk_extension_bytes().0 {
                                return Err(limits.over_chunk_extensions().into());
                            }
                            consumed += end + 2;
                            size
                        };
                        self.scan = 0;
                        if size == 0 {
                            trailers.reset();
                            self.state = DecodeState::Trailers;
                            continue;
                        }
                        // Check the declared size against the budget before a
                        // single data byte is read.
                        self.total = self
                            .total
                            .checked_add(size)
                            .filter(|&t| t <= limits.max_body().0)
                            .ok_or_else(|| limits.max_body().exceeded())?;
                        self.state = DecodeState::ChunkData { remaining: size };
                    }
                    DecodeState::ChunkDataEnd => match input {
                        [b'\r', b'\n', ..] => {
                            consumed += 2;
                            self.state = DecodeState::ChunkSize;
                        }
                        [] | [b'\r'] => {
                            return if eof {
                                Err(HttpRule::UnexpectedEof)
                            } else {
                                Ok(Step::NeedMore)
                            };
                        }
                        _ => return Err(HttpRule::InvalidChunkTerminator),
                    },
                    DecodeState::Trailers => {
                        let scan = if store {
                            trailers.advance(input, limits, HeadKind::Trailer)?
                        } else {
                            trailers.discard_trailers(input, limits)?
                        };
                        match scan {
                            // Reporting may have been enabled after entire fields
                            // were discarded. The section is still buffered. Rebuild
                            // its index once, at completion, so toggling the setting
                            // between reads cannot cause repeated rescans.
                            ScanResult::Done(_)
                                if store && trailers.fields.len() != trailers.field_count() =>
                            {
                                trailers.reset();
                                continue;
                            }
                            ScanResult::Done(n)
                                if mode != TrailerMode::Discard && trailers.field_count() > 0 =>
                            {
                                // Framing bytes before the section are consumed
                                // now, so the section starts the unread input.
                                self.state = DecodeState::TrailersReady { len: n };
                                if store {
                                    drop_forbidden_trailers(&input[..n], &mut trailers.fields);
                                    if trailers.fields.is_empty() {
                                        continue;
                                    }
                                }
                                return Ok(Step::Trailers(n));
                            }
                            ScanResult::Done(n) => {
                                consumed += n;
                                self.state = DecodeState::Done;
                                return Ok(Step::Done);
                            }
                            ScanResult::Partial => {
                                return if eof {
                                    Err(HttpRule::UnexpectedEof)
                                } else {
                                    Ok(Step::NeedMore)
                                };
                            }
                        }
                    }
                }
            }
        })();
        Decoded { consumed, step }
    }
}

/// Reads the `chunk-size` at the start of `input`: 1 to 16 hex digits,
/// leading zeros included, so the size cannot overflow. Returns it and the
/// number of digits. This is the only code that reads a chunk size.
#[inline(always)]
fn chunk_size(input: &[u8]) -> Result<(u64, usize), HttpRule> {
    let mut size = 0u64;
    let mut digits = 0;
    while let Some(d) = input.get(digits).and_then(|&b| hex_value(b)) {
        if digits == MAX_CHUNK_DIGITS {
            return Err(HttpRule::OverLimit(OverLimit::CHUNK_DIGITS));
        }
        size = (size << 4) | u64::from(d);
        digits += 1;
    }
    (digits > 0)
        .then_some((size, digits))
        .ok_or(HttpRule::InvalidChunkSize)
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
pub(crate) fn parse_chunk_line(line: &[u8]) -> Result<(u64, usize), HttpRule> {
    let (size, digits) = chunk_size(line)?;
    let mut rest = &line[digits..];
    if rest.first().is_some_and(|&b| b != b';' && !is_ows(b)) {
        return Err(HttpRule::InvalidChunkSize);
    }
    while !rest.is_empty() {
        rest = skip_ows(rest);
        let [b';', after @ ..] = rest else {
            return Err(HttpRule::InvalidChunkExtension);
        };
        rest = skip_ows(after);
        let name_len = rest.iter().take_while(|&&b| is_tchar(b)).count();
        if name_len == 0 {
            return Err(HttpRule::InvalidChunkExtension);
        }
        rest = &rest[name_len..];
        let after_bws = skip_ows(rest);
        if let [b'=', value @ ..] = after_bws {
            rest = skip_value(skip_ows(value)).ok_or(HttpRule::InvalidChunkExtension)?;
        }
        // Whitespace that is not followed by another extension is not part
        // of the grammar.
        if !rest.is_empty() && skip_ows(rest).is_empty() {
            return Err(HttpRule::InvalidChunkExtension);
        }
    }
    Ok((size, line.len() - digits))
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
            assert_eq!(straumr_test_support::http1::chunk_size(line), expected);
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
        assert_eq!(parse_chunk_line(b"5x"), Err(HttpRule::InvalidChunkSize));
        assert_eq!(
            parse_chunk_line(b"5 "),
            Err(HttpRule::InvalidChunkExtension)
        );
    }

    fn decode_all(
        framing: BodyFraming,
        input: &[u8],
        limits: &Limits,
    ) -> Result<Vec<u8>, HttpRule> {
        let mut d = Decoder::new();
        d.start(framing);
        let mut trailers = HeadScanner::new();
        let mut pos = 0;
        let mut body = Vec::new();
        loop {
            let Decoded { consumed, step } = d.step(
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
                Step::NeedMore => return Err(HttpRule::UnexpectedEof),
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
            Err(HttpRule::OverLimit(crate::OverLimit::CHUNK_DIGITS))
        );
        assert_eq!(parse_chunk_line(b"ffffffffffffffff"), Ok((u64::MAX, 0)));
        assert_eq!(parse_chunk_line(b""), Err(HttpRule::InvalidChunkSize));
        assert_eq!(parse_chunk_line(b" 5"), Err(HttpRule::InvalidChunkSize));
        assert_eq!(parse_chunk_line(b"5x"), Err(HttpRule::InvalidChunkSize));
        assert_eq!(parse_chunk_line(b"0x5"), Err(HttpRule::InvalidChunkSize));
        assert_eq!(
            parse_chunk_line(b"5 "),
            Err(HttpRule::InvalidChunkExtension)
        );
        assert_eq!(
            parse_chunk_line(b"5;"),
            Err(HttpRule::InvalidChunkExtension)
        );
        assert_eq!(
            parse_chunk_line(b"5;a="),
            Err(HttpRule::InvalidChunkExtension)
        );
        assert_eq!(
            parse_chunk_line(b"5;a=\"x"),
            Err(HttpRule::InvalidChunkExtension)
        );
        assert_eq!(
            parse_chunk_line(b"5;a b"),
            Err(HttpRule::InvalidChunkExtension)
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
        assert_eq!(r, Err(HttpRule::InvalidChunkTerminator));
        let r = decode_all(BodyFraming::Chunked, b"1\r\na\r", &Limits::new());
        assert_eq!(r, Err(HttpRule::UnexpectedEof));
        let r = decode_all(
            BodyFraming::Length(std::num::NonZeroU64::new(5).unwrap()),
            b"abc",
            &Limits::new(),
        );
        assert_eq!(r, Err(HttpRule::UnexpectedEof));
        let r = decode_all(BodyFraming::UntilClose, b"abc", &Limits::new());
        assert_eq!(r.as_deref(), Ok(&b"abc"[..]));
        let r = decode_all(
            BodyFraming::UntilClose,
            b"abc",
            &Limits::new().with_max_body(crate::BodyLimit(2)),
        );
        assert_eq!(r, Err(crate::BodyLimit(2).exceeded()));
    }
}
