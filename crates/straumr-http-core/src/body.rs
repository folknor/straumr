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

impl BodyToken {
    // A connection can move, be reset, or be replaced by another with
    // the same request count. Issue IDs only for streamed bodies and
    // refuse exhaustion before writing the head. Never recycle an ID.
    pub(crate) fn issue() -> Result<Self, UsageError> {
        const EXHAUSTED: UsageError =
            UsageError::InvalidState(crate::InvalidState::BodyTokenExhausted);
        #[cfg(target_has_atomic = "64")]
        {
            use core::sync::atomic::{AtomicU64, Ordering};
            static NEXT: AtomicU64 = AtomicU64::new(0);
            NEXT.try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
                .map(Self)
                .map_err(|_| EXHAUSTED)
        }
        #[cfg(not(target_has_atomic = "64"))]
        {
            use std::sync::{Mutex, PoisonError};
            static NEXT: Mutex<u64> = Mutex::new(0);
            let mut next = NEXT.lock().unwrap_or_else(PoisonError::into_inner);
            let token = Self(*next);
            *next = next.checked_add(1).ok_or(EXHAUSTED)?;
            Ok(token)
        }
    }
}

/// The most hex digits a chunk size may have before it is certain to
/// overflow; leading zeros beyond this are refused too, which costs nothing
/// legitimate and keeps the size check trivially exact.
const MAX_CHUNK_DIGITS: usize = 16;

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

pub(crate) struct Decoder {
    state: State,
    scan: usize,
    total: u64,
    /// Chunk-extension bytes seen in this message, against the header
    /// budget: each chunk line is bounded, but their number is not.
    ext_bytes: usize,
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

    pub(crate) const fn remaining_chunk_data(&self) -> u64 {
        match self.state {
            State::ChunkData { remaining } => remaining,
            _ => 0,
        }
    }

    /// The length of the trailer section reported by the last
    /// [`Step::Trailers`] (zero otherwise).
    pub(crate) fn trailer_len(&self) -> usize {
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

    /// Advances over `unread`, consuming framing bytes through `consume` and
    /// stopping at the first data run or when more input is needed.
    /// `trailers` scans the trailer section; with `report` its fields are
    /// stored and a non-empty section is returned as [`Step::Trailers`]
    /// before [`Step::Done`], otherwise they are validated and discarded.
    pub(crate) fn step(
        &mut self,
        unread: &[u8],
        eof: bool,
        limits: &Limits,
        trailers: &mut HeadScanner,
        report: bool,
        consume: &mut usize,
    ) -> Result<Step, PeerError> {
        let mode = if report {
            TrailerMode::Store
        } else {
            TrailerMode::Discard
        };
        self.step_with(unread, eof, limits, trailers, mode, consume)
    }

    /// As [`step`](Self::step), with the trailer handling spelled out:
    /// [`TrailerMode::Locate`] reports a non-empty trailer section as
    /// [`Step::Trailers`] (its length in [`trailer_len`](Self::trailer_len))
    /// without storing its fields, so nothing is allocated.
    #[inline]
    pub(crate) fn step_with(
        &mut self,
        unread: &[u8],
        eof: bool,
        limits: &Limits,
        trailers: &mut HeadScanner,
        mode: TrailerMode,
        consume: &mut usize,
    ) -> Result<Step, PeerError> {
        let store = mode == TrailerMode::Store;
        loop {
            let input = unread.get(*consume..).unwrap_or(&[]);
            match self.state {
                State::Done => return Ok(Step::Done),
                State::TrailersReady { len } => {
                    *consume += len;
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
                        return Err(PeerError::BodyTooLarge);
                    }
                    let n = usize::try_from(room).unwrap_or(usize::MAX).min(input.len());
                    self.total += n as u64;
                    return Ok(Step::Data(n));
                }
                State::ChunkSize => {
                    // The common chunk line, `<hex digits>` CR LF, in one
                    // pass; anything else (an extension, more than 16
                    // digits, a line begun on earlier input) takes the
                    // general path, which decides exactly as before.
                    let fast = if self.scan == 0 {
                        fast_chunk_size(input).filter(|&(_, len)| len <= limits.max_chunk_line())
                    } else {
                        None
                    };
                    let size = if let Some((size, len)) = fast {
                        *consume += len;
                        size
                    } else {
                        let Some(end) = find_line(
                            input,
                            0,
                            &mut self.scan,
                            limits.max_chunk_line(),
                            PeerError::ChunkLineTooLong,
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
                            return Err(PeerError::ChunkExtensionsTooLarge);
                        }
                        *consume += self.scan;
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
                        .ok_or(PeerError::BodyTooLarge)?;
                    self.state = State::ChunkData { remaining: size };
                }
                State::ChunkDataEnd => match input {
                    [b'\r', b'\n', ..] => {
                        *consume += 2;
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
                        Scan::Done(n)
                            if mode != TrailerMode::Discard && trailers.field_count() > 0 =>
                        {
                            // Framing bytes before the section are consumed
                            // now, so the section starts the unread input.
                            self.state = State::TrailersReady { len: n };
                            return Ok(Step::Trailers);
                        }
                        Scan::Done(n) => {
                            *consume += n;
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
    }
}

/// Parses `chunk-size [ chunk-ext ]` (the line without its CRLF), returning
/// the size and the length of the extension part.
///
/// `chunk-ext = *( BWS ";" BWS ext-name [ BWS "=" BWS ext-val ] )`, where
/// `ext-val` is a token or a quoted string. Extensions are validated and
/// discarded: their meaning is defined per extension and none is in use.
/// A chunk line of hex digits and CR LF, nothing else: returns the size and
/// the line's length with its CR LF. `None` for any other line, and for one
/// not yet complete, so the general path decides it. At most 16 digits, so
/// the size cannot overflow; the general path refuses longer sizes.
#[inline(always)]
fn fast_chunk_size(input: &[u8]) -> Option<(u64, usize)> {
    let mut size = 0u64;
    for (i, &b) in input.iter().enumerate().take(MAX_CHUNK_DIGITS + 1) {
        match hex_value(b) {
            Some(d) => size = (size << 4) | u64::from(d),
            None if i > 0 && b == b'\r' && input.get(i + 1) == Some(&b'\n') => {
                return Some((size, i + 2));
            }
            None => return None,
        }
    }
    None
}

pub(crate) fn parse_chunk_line(line: &[u8]) -> Result<(u64, usize), PeerError> {
    let digits = line.iter().take_while(|b| b.is_ascii_hexdigit()).count();
    if digits == 0 || digits > MAX_CHUNK_DIGITS {
        return Err(PeerError::InvalidChunkSize);
    }
    let mut size: u64 = 0;
    for &b in &line[..digits] {
        let d = hex_value(b).ok_or(PeerError::InvalidChunkSize)?;
        size = size
            .checked_mul(16)
            .and_then(|s| s.checked_add(u64::from(d)))
            .ok_or(PeerError::InvalidChunkSize)?;
    }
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
    /// Returns [`UsageError::BodyLengthMismatch`] if the block exceeds the bytes left.
    pub fn consume(&mut self, bytes: usize) -> Result<(), UsageError> {
        self.0 = self
            .0
            .checked_sub(bytes as u64)
            .ok_or(UsageError::BodyLengthMismatch)?;
        Ok(())
    }

    /// Check the producer's end of body.
    ///
    /// # Errors
    ///
    /// Returns [`UsageError::BodyLengthMismatch`] if bytes are still owed.
    pub fn finish(self) -> Result<(), UsageError> {
        if self.0 == 0 {
            Ok(())
        } else {
            Err(UsageError::BodyLengthMismatch)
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

    pub(crate) fn finish<O: Output + ?Sized>(&mut self, out: &mut O) -> Result<(), UsageError> {
        match self {
            Self::Length(length) => length.finish(),
            Self::Chunked => {
                out.put(b"0\r\n\r\n");
                Ok(())
            }
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::*;

    #[test]
    fn test_fast_chunk_size_agrees_with_the_general_path() {
        const BYTES: &[u8] = b"0123456789abcdefABCDEFg; =\t\r\n\"x";
        let mut state = 0x853c_49e6_748f_ea9bu64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let mut fast = 0;
        for i in 0..200_000usize {
            #[expect(
                clippy::cast_possible_truncation,
                reason = "remainders of small lengths"
            )]
            let mut line: Vec<u8> = (0..(i % 20))
                .map(|_| {
                    if next() % 6 == 0 {
                        BYTES[(next() % BYTES.len() as u64) as usize]
                    } else {
                        BYTES[(next() % 22) as usize]
                    }
                })
                .collect();
            if i % 3 != 0 {
                line.extend_from_slice(b"\r\n");
            }
            let Some((size, len)) = fast_chunk_size(&line) else {
                continue;
            };
            fast += 1;
            let mut scan = 0;
            let end = find_line(&line, 0, &mut scan, 8192, PeerError::ChunkLineTooLong)
                .expect("an accepted line ends")
                .expect("an accepted line is complete");
            assert_eq!(scan, len, "{line:?}");
            assert_eq!(parse_chunk_line(&line[..end]), Ok((size, 0)), "{line:?}");
        }
        assert!(fast > 10_000, "the fast path accepted only {fast} lines");
        // Sixteen digits are the most; seventeen go to the general path,
        // which refuses them.
        assert_eq!(
            fast_chunk_size(b"ffffffffffffffff\r\n"),
            Some((u64::MAX, 18))
        );
        assert_eq!(fast_chunk_size(b"1ffffffffffffffff\r\n"), None);
        assert_eq!(fast_chunk_size(b"\r\n"), None);
        assert_eq!(fast_chunk_size(b"5;x\r\n"), None);
        assert_eq!(fast_chunk_size(b"5\r"), None);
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
            let mut consumed = 0;
            let step = d.step(
                &input[pos..],
                true,
                limits,
                &mut trailers,
                true,
                &mut consumed,
            )?;
            pos += consumed;
            match step {
                Step::Data(n) => {
                    body.extend_from_slice(&input[pos..pos + n]);
                    pos += n;
                }
                // Reported trailers are consumed on the next step.
                Step::Trailers => assert!(!trailers.fields.is_empty()),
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
            Err(PeerError::InvalidChunkSize)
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
        assert_eq!(r, Err(PeerError::BodyTooLarge));
        let r = decode_all(BodyFraming::Chunked, b"5\r\n12345\r\n6\r\n", &limits);
        assert_eq!(r, Err(PeerError::BodyTooLarge));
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
        assert_eq!(r, Err(PeerError::BodyTooLarge));
    }

    #[test]
    fn test_encoder_chunked_skips_empty_and_terminates() {
        let mut out = Vec::new();
        let mut e = Encoder::Chunked;
        e.write(b"", &mut out).unwrap();
        e.write(b"hello world, this is longer", &mut out).unwrap();
        e.finish(&mut out).unwrap();
        assert_eq!(out, b"1b\r\nhello world, this is longer\r\n0\r\n\r\n");
    }

    #[test]
    fn test_encoder_length_mismatch() {
        let mut out = Vec::new();
        let mut e = Encoder::Length(BodyLength::new(3));
        assert_eq!(
            e.write(b"abcd", &mut out),
            Err(UsageError::BodyLengthMismatch)
        );
        e.write(b"ab", &mut out).unwrap();
        assert_eq!(e.finish(&mut out), Err(UsageError::BodyLengthMismatch));
        e.write(b"c", &mut out).unwrap();
        assert_eq!(e.finish(&mut out), Ok(()));
    }
}
