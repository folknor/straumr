//! A standalone chunked-body decoder, for code that holds the bytes itself
//! (a proxy streaming a body through, a client built on another buffer).
//!
//! It runs the connection's own decoder: the same chunk-size grammar (at
//! most 16 hex digits, checked arithmetic), extension grammar and per-message
//! extension budget, body budget checked before each chunk's data, CRLF
//! after the data, and trailer validation with the trailer budgets.

use super::{
    BodyFraming, ParseError,
    decoder::{Decoded, Decoder, Step, TrailerMode},
    scanner::HeadScanner,
};
use crate::{HttpRule, Limits};

/// One step of [`ChunkedDecoder::decode`], with explicit byte accounting so
/// a caller can decode in place in its own buffer. Offsets are relative to
/// the `input` of that call.
///
/// # Examples
///
/// See [`ChunkedDecoder`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ChunkStep {
    /// Skip `skip` framing bytes, then `len` bytes are body data; consume
    /// both (`skip + len`) and call again with what follows.
    Data {
        /// Framing bytes before the data.
        skip: usize,
        /// Body data bytes.
        len: usize,
    },
    /// More input is needed: drop the first `consumed` bytes (framing that
    /// was read), keep the rest, append more, and call again.
    NeedMore {
        /// Framing bytes consumed.
        consumed: usize,
    },
    /// Skip `skip` framing bytes, then `len` bytes are the trailer section
    /// (its field lines and the blank line), already validated; consume
    /// both, and the next call reports [`ChunkStep::Done`]. Only reported for
    /// a section that has at least one field.
    ///
    /// **These are the bytes as they came.** They are validated, not filtered: a section may hold the fields
    /// that the connections drop from their trailer events, such as
    /// `content-length` or `authorization`
    /// ([`is_trailer_forbidden`](crate::fields::is_trailer_forbidden)).
    /// A proxy must not relay these bytes as they are; re-emit the fields it
    /// keeps with `end_body_with_trailers`, which refuses those names.
    Trailers {
        /// Framing bytes before the section.
        skip: usize,
        /// Bytes of the trailer section, the final CRLF included.
        len: usize,
    },
    /// The body is complete after `consumed` more bytes (the last chunk and
    /// an empty trailer section); what follows belongs to the next message.
    Done {
        /// Bytes consumed.
        consumed: usize,
    },
}

/// Decodes a chunked body (RFC 9112 section 7.1) from input the caller owns,
/// with the exact grammar and budgets of the connections. Nothing is
/// allocated.
///
/// It completes [`parse_request_head`](super::parse_request_head) and
/// [`parse_response_head`](super::parse_response_head), for whoever reads a message without a
/// connection. Those say that a body is chunked, and a chunked body that is read by other rules
/// than its head is how a request is smuggled.
///
/// # Examples
///
/// ```
/// use straumr_http_core::{Limits, h1::{ChunkStep, ChunkedDecoder}};
///
/// let wire = b"4\r\nWiki\r\n5;ext=1\r\npedia\r\n0\r\nDigest: x\r\n\r\nNEXT";
/// let mut decoder = ChunkedDecoder::new(&Limits::new());
/// let (mut pos, mut body) = (0, Vec::new());
/// loop {
///     match decoder.decode(&wire[pos..], false)? {
///         ChunkStep::Data { skip, len } => {
///             body.extend_from_slice(&wire[pos + skip..pos + skip + len]);
///             pos += skip + len;
///         }
///         ChunkStep::Trailers { skip, len } => {
///             assert_eq!(&wire[pos + skip..pos + skip + len], b"Digest: x\r\n\r\n");
///             pos += skip + len;
///         }
///         ChunkStep::Done { consumed } => {
///             pos += consumed;
///             break;
///         }
///         ChunkStep::NeedMore { .. } => unreachable!("the whole body is here"),
///         _ => unreachable!(),
///     }
/// }
/// assert_eq!(body, b"Wikipedia");
/// assert_eq!(&wire[pos..], b"NEXT");
/// assert!(decoder.is_done());
/// assert_eq!(decoder.total(), 9);
/// # Ok::<(), std::io::Error>(())
/// ```
pub struct ChunkedDecoder {
    decoder: Decoder,
    /// Scans trailer sections; with [`TrailerMode::Locate`] it stores no
    /// fields, so its field vector never allocates.
    trailers: HeadScanner,
    limits: Limits,
    total: u64,
    failure: Option<HttpRule>,
    /// How many bytes the caller was told to keep and add to.
    kept: usize,
}

/// Shows progress and limits; never body bytes.
impl std::fmt::Debug for ChunkedDecoder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChunkedDecoder")
            .field("total", &self.total)
            .field("done", &self.is_done())
            .field("limits", &self.limits)
            .finish()
    }
}

impl ChunkedDecoder {
    /// A decoder for one chunked body, with `limits` (body size, chunk-size
    /// line, extension budget, trailer budgets).
    ///
    /// # Examples
    ///
    /// ```
    /// let decoder = straumr_http_core::h1::ChunkedDecoder::new(&straumr_http_core::Limits::new().with_max_body(straumr_http_core::BodyLimit(64)));
    /// assert!(!decoder.is_done());
    /// ```
    #[must_use]
    pub fn new(limits: &Limits) -> Self {
        let mut decoder = Decoder::new();
        decoder.start(BodyFraming::Chunked);
        Self {
            decoder,
            trailers: HeadScanner::new(),
            limits: *limits,
            total: 0,
            failure: None,
            kept: 0,
        }
    }

    /// Decodes from `input`, which starts where the previous call's consumed
    /// bytes ended. `eof` says no more input will come.
    ///
    /// # Errors
    ///
    /// [`ParseError::ShortInput`] if `input` has fewer bytes than the last
    /// [`ChunkStep::NeedMore`] left. Call again with those and what follows them.
    ///
    /// As [`ParseError::Peer`], every chunk error of the connections: [`HttpRule::InvalidChunkSize`],
    /// [`HttpRule::InvalidChunkExtension`],
    /// [`HttpRule::InvalidChunkTerminator`], [`HttpRule::BareLf`],
    /// [`HttpRule::OverLimit`]; the field errors of the trailer section;
    /// [`HttpRule::UnexpectedEof`] when `eof` comes before the end. After an
    /// error the body cannot be resynchronised: drop the connection.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{HttpRule, Limits, h1::{ChunkStep, ChunkedDecoder, ParseError}};
    ///
    /// let mut d = ChunkedDecoder::new(&Limits::new());
    /// // A partial chunk-size line: nothing consumed, more needed.
    /// assert_eq!(d.decode(b"1", false)?, ChunkStep::NeedMore { consumed: 0 });
    /// assert_eq!(d.decode(b"1", true), Err(ParseError::Peer(HttpRule::UnexpectedEof)));
    ///
    /// let mut d = ChunkedDecoder::new(&Limits::new());
    /// assert_eq!(d.decode(b"5\nhello", false), Err(ParseError::Peer(HttpRule::BareLf)));
    /// # Ok::<(), std::io::Error>(())
    /// ```
    pub fn decode(&mut self, input: &[u8], eof: bool) -> Result<ChunkStep, ParseError> {
        if let Some(error) = self.failure {
            return Err(error.into());
        }
        if input.len() < self.kept {
            return Err(ParseError::ShortInput {
                kept: self.kept,
                given: input.len(),
            });
        }
        self.kept = 0;
        self.decoder.take_trailers();
        let Decoded { consumed, step } = self.decoder.step(
            input,
            eof,
            &self.limits,
            &mut self.trailers,
            TrailerMode::Locate,
        );
        let step = step.inspect_err(|&error| self.failure = Some(error))?;
        Ok(match step {
            Step::Data(len) => {
                self.total += len as u64;
                ChunkStep::Data {
                    skip: consumed,
                    len,
                }
            }
            Step::Trailers(len) => ChunkStep::Trailers {
                skip: consumed,
                len,
            },
            Step::Done => ChunkStep::Done { consumed },
            Step::NeedMore => {
                self.kept = input[consumed..].len();
                ChunkStep::NeedMore { consumed }
            }
        })
    }

    /// Payload bytes remaining in the current chunk, if the size is known.
    /// A driver can read up to this many bytes without crossing a chunk boundary.
    #[must_use]
    pub const fn remaining_chunk_data(&self) -> u64 {
        self.decoder.remaining_chunk_data()
    }

    /// Whether the whole body, trailers included, has been decoded.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{Limits, h1::{ChunkStep, ChunkedDecoder}};
    ///
    /// let mut d = ChunkedDecoder::new(&Limits::new());
    /// assert_eq!(d.decode(b"0\r\n\r\n", false)?, ChunkStep::Done { consumed: 5 });
    /// assert!(d.is_done());
    /// # Ok::<(), std::io::Error>(())
    /// ```
    #[must_use]
    pub fn is_done(&self) -> bool {
        self.decoder.is_done()
    }

    /// The body bytes delivered so far, after chunked decoding.
    ///
    /// # Examples
    ///
    /// ```
    /// use straumr_http_core::{Limits, h1::ChunkedDecoder};
    ///
    /// let mut d = ChunkedDecoder::new(&Limits::new());
    /// let _ = d.decode(b"3\r\nabc\r\n", false)?;
    /// assert_eq!(d.total(), 3);
    /// # Ok::<(), std::io::Error>(())
    /// ```
    #[must_use]
    pub fn total(&self) -> u64 {
        self.total
    }
}

#[cfg(test)]
mod tests {

    use super::{ChunkStep, ChunkedDecoder, HttpRule, Limits, ParseError};

    /// The body, the trailer bytes, and what followed.
    type Decoded = (Vec<u8>, Vec<u8>, Vec<u8>);

    /// Feeds `wire` in `piece`-sized appends, as a caller with its own buffer
    /// would.
    fn run(wire: &[u8], piece: usize, limits: &Limits) -> Result<Decoded, ParseError> {
        let mut d = ChunkedDecoder::new(limits);
        let mut buf: Vec<u8> = Vec::new();
        let mut fed = 0;
        let (mut body, mut trailers) = (Vec::new(), Vec::new());
        loop {
            let eof = fed == wire.len();
            match d.decode(&buf, eof)? {
                ChunkStep::Data { skip, len } => {
                    body.extend_from_slice(&buf[skip..skip + len]);
                    let _ = buf.drain(..skip + len);
                }
                ChunkStep::Trailers { skip, len } => {
                    trailers.extend_from_slice(&buf[skip..skip + len]);
                    let _ = buf.drain(..skip + len);
                }
                ChunkStep::Done { consumed } => {
                    let _ = buf.drain(..consumed);
                    buf.extend_from_slice(&wire[fed..]);
                    return Ok((body, trailers, buf));
                }
                ChunkStep::NeedMore { consumed } => {
                    let _ = buf.drain(..consumed);
                    let end = (fed + piece).min(wire.len());
                    buf.extend_from_slice(&wire[fed..end]);
                    fed = end;
                }
            }
        }
    }

    #[test]
    fn test_decode_any_split_gives_the_same_body_and_trailers() {
        let wire = b"4;a=b\r\nWiki\r\n5\r\npedia\r\n0\r\nX-T: 1\r\nY: 2\r\n\r\nGET";
        let whole = run(wire, wire.len(), &Limits::new()).unwrap();
        assert_eq!(whole.0, b"Wikipedia");
        assert_eq!(whole.1, b"X-T: 1\r\nY: 2\r\n\r\n");
        assert_eq!(whole.2, b"GET");
        for piece in 1..wire.len() {
            assert_eq!(run(wire, piece, &Limits::new()).unwrap(), whole, "{piece}");
        }
    }

    #[test]
    fn test_decode_without_trailers_reports_done() {
        let (body, trailers, rest) = run(b"1\r\nx\r\n0\r\n\r\n", 3, &Limits::new()).unwrap();
        assert_eq!(body, b"x");
        assert!(trailers.is_empty());
        assert!(rest.is_empty());
    }

    /// Bytes that the decoder has searched and the caller has lost would move
    /// the framing. The call is refused, and the body can go on.
    #[test]
    fn input_without_the_bytes_to_keep_is_the_callers_fault() {
        let mut d = ChunkedDecoder::new(&Limits::new());
        for (input, step) in [
            (&b"1;ab"[..], Ok(ChunkStep::NeedMore { consumed: 0 })),
            (b"1;a", Err(ParseError::ShortInput { kept: 4, given: 3 })),
            (b"", Err(ParseError::ShortInput { kept: 4, given: 0 })),
            (b"1;ab", Ok(ChunkStep::NeedMore { consumed: 0 })),
            (b"1;ab\r\nx", Ok(ChunkStep::Data { skip: 6, len: 1 })),
            // Nothing is left of what was to be kept.
            (b"", Ok(ChunkStep::NeedMore { consumed: 0 })),
            (b"\r\n0\r\nT: ", Ok(ChunkStep::NeedMore { consumed: 5 })),
            (b"T:", Err(ParseError::ShortInput { kept: 3, given: 2 })),
            (b"T: v\r\n\r\n", Ok(ChunkStep::Trailers { skip: 0, len: 8 })),
            (b"", Ok(ChunkStep::Done { consumed: 0 })),
        ] {
            assert_eq!(d.decode(input, false), step, "{input:?}");
        }
        assert!(d.is_done());
    }

    #[test]
    fn chunk_failure_is_terminal() {
        let mut decoder = ChunkedDecoder::new(&Limits::new());
        assert_eq!(
            decoder.decode(b"x\r\n", false),
            Err(HttpRule::InvalidChunkSize.into())
        );
        assert_eq!(
            decoder.decode(b"0\r\n\r\n", false),
            Err(HttpRule::InvalidChunkSize.into())
        );
    }

    #[test]
    fn test_decode_errors_match_the_connection_grammar() {
        let cases: &[(&[u8], HttpRule)] = &[
            (b"x\r\n", HttpRule::InvalidChunkSize),
            (
                b"00000000000000001\r\n",
                HttpRule::OverLimit(crate::OverLimit::CHUNK_DIGITS),
            ),
            (b"5;\r\n", HttpRule::InvalidChunkExtension),
            (b"1\r\naX", HttpRule::InvalidChunkTerminator),
            (b"5;a=b\nX", HttpRule::BareLf),
            (b"0\r\nBad Name: x\r\n\r\n", HttpRule::InvalidHeaderName),
            (b"0\r\n folded\r\n\r\n", HttpRule::ObsFold),
            (b"3\r\nab", HttpRule::UnexpectedEof),
        ];
        for (wire, err) in cases {
            assert_eq!(
                run(wire, wire.len(), &Limits::new()).err(),
                Some((*err).into()),
                "{wire:?}"
            );
        }
        let limits = Limits::new().with_max_body(crate::BodyLimit(4));
        assert_eq!(
            run(b"5\r\nhello\r\n0\r\n\r\n", 64, &limits).err(),
            Some(crate::BodyLimit(4).exceeded().into())
        );
        let limits = Limits::new()
            .try_with_max_trailer_fields(crate::FieldCount(1))
            .unwrap();
        assert_eq!(
            run(b"0\r\nA: 1\r\nB: 2\r\n\r\n", 64, &limits).err(),
            Some(HttpRule::from(limits.over_trailer_fields()).into())
        );
    }

    #[test]
    fn test_total_and_done_track_the_body() {
        let mut d = ChunkedDecoder::new(&Limits::new());
        assert_eq!(
            d.decode(b"2\r\nab\r\n", false),
            Ok(ChunkStep::Data { skip: 3, len: 2 })
        );
        assert_eq!(d.total(), 2);
        assert!(!d.is_done());
        assert_eq!(
            d.decode(b"\r\n0\r\nT: v\r\n\r\n", false),
            Ok(ChunkStep::Trailers { skip: 5, len: 8 })
        );
        assert!(!d.is_done());
        assert_eq!(d.decode(b"", false), Ok(ChunkStep::Done { consumed: 0 }));
        assert!(d.is_done());
        assert_eq!(
            d.decode(b"more", false),
            Ok(ChunkStep::Done { consumed: 0 })
        );
    }
}
