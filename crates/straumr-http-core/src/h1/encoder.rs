//! Body encoding, and the identity of a body that is streamed.

use super::lines::{push_hex, push_last_chunk_with_trailers};
use crate::{BodyLength, Output, UsageError, fields::check_trailers};

/// Identifies one streamed request or response. Use the token returned
/// by `ClientConn::send_request` or in [`crate::h1::BodyPlan::Stream`] for
/// every write and for the end of that body. A successful end or a
/// connection reset invalidates all copies.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct BodyToken(u64);

#[cfg(not(target_has_atomic = "64"))]
compile_error!("HTTP body identities require 64-bit atomic operations");

use straumr_base::ids::Numbers;

impl BodyToken {
    pub(crate) fn issue() -> Self {
        // Plans can be abandoned, and a connection can be reset or replaced.
        // No identity is ever recycled, even on exhaustion.
        static IDS: Numbers = Numbers::new();
        Self(IDS.issue("HTTP body identity space exhausted").get())
    }
}

/// How an outgoing body is written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Encoder {
    Length(BodyLength),
    Chunked,
    /// HTTP/1.0 peer and unknown length: raw bytes, end by closing.
    CloseDelimited,
}

/// The immutable declaration on this hop. Absence is distinct from an
/// explicit zero length. Only an open stream needs a running counter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum StreamFraming {
    Length(u64),
    Chunked,
    UntilClose,
}

impl StreamFraming {
    pub(super) fn resolve(
        announced: crate::message::Announced,
        version: super::Version,
    ) -> Option<Self> {
        use crate::message::Announced;
        match announced {
            Announced::Length(n) => Some(Self::Length(n)),
            Announced::Unmeasured if version == super::Version::Http10 => Some(Self::UntilClose),
            Announced::Unmeasured => Some(Self::Chunked),
            Announced::Nothing => None,
        }
    }

    pub(super) fn start(self) -> Encoder {
        match self {
            Self::Length(n) => Encoder::Length(BodyLength::new(n)),
            Self::Chunked => Encoder::Chunked,
            Self::UntilClose => Encoder::CloseDelimited,
        }
    }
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
        }
        Ok(())
    }

    pub(crate) fn finish_with_trailers<O: Output + ?Sized>(
        &mut self,
        trailers: &[(&str, &[u8])],
        out: &mut O,
    ) -> Result<(), UsageError> {
        match self {
            Self::Chunked => push_last_chunk_with_trailers(out, trailers),
            // HTTP/1.0 fallback still validates every discarded trailer.
            Self::CloseDelimited => check_trailers(trailers),
            _ if !trailers.is_empty() => Err(UsageError::TrailerNotAllowed),
            Self::Length(length) => length.finish(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn abandoned_body_identities_do_not_wrap() {
        let ids = Numbers::after(u64::MAX - 2);
        let abandoned = ids.try_issue().unwrap();
        assert_ne!(abandoned, ids.try_issue().unwrap());
        assert_eq!(ids.try_issue(), None);
        assert_eq!(ids.try_issue(), None);
    }
}
