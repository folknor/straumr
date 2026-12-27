//! TLS wire encoding/decoding: a small cursor + length-prefix helpers, plus
//! record framing and handshake message structures.

mod alert;
mod certificate;
pub(crate) mod extension;
mod handshake;
pub(crate) mod handshake12;
pub(crate) mod offer;
mod primitives;
mod record;

pub(crate) use alert::{AlertAction, InboundAlertPolicy};
pub(crate) use certificate::{CertificateFormat, CertificateList};

pub(crate) use crate::tls::limits::{MAX_PLAINTEXT_FRAGMENT, RECORD_HEADER_LEN};
#[cfg(test)]
pub(crate) use handshake::NewSessionTicket;
pub(crate) use handshake::{
    CertificateVerify, ClientHello, DOWNGRADE_SENTINEL_TLS11_OR_BELOW, DOWNGRADE_SENTINEL_TLS12,
    EncryptedExtensions, Finished, HANDSHAKE_HEADER_LEN, HRR_RANDOM, KeyUpdate, RawExtension,
    ServerHello, encode_certificate_request, handshake_len, hs_type, parse_extensions,
    read_handshake, validate_new_session_ticket,
};
#[cfg(test)]
pub(crate) use handshake12::{CertificateRequest12, ServerKeyExchange, signed_message};
pub(crate) use primitives::{CipherSuite, NamedGroup, Random};
pub use primitives::{ExtensionType, SignatureScheme};
pub(crate) use record::{
    Framing, ParsedRecord, RecordHeader, encode_header, fragments, is_legal_record_version,
    read_record, read_record_with, write_record,
};

use super::{ContentType, Error, FormRule, Place, ProtocolFault};
use alloc::vec::Vec;

/// Checks whether the first byte is a recognized TLS record content type.
pub(crate) fn could_start_tls(first: u8) -> bool {
    !matches!(ContentType::from_u8(first), ContentType::Unknown(_))
}

/// A cursor over a byte slice for decoding TLS structures. Every read is told what it reads, and
/// puts that into the error if there are not enough bytes.
pub(crate) struct Cursor<'a> {
    rest: &'a [u8],
    /// What it is called if the bytes run out.
    short: FormRule,
}

impl<'a> Cursor<'a> {
    pub(crate) fn new(data: &'a [u8]) -> Self {
        Self {
            rest: data,
            short: FormRule::Short,
        }
    }

    /// Over the entries of a list, which is there as a whole. If the bytes run out it is one of
    /// them that is cut.
    pub(crate) fn entries(list: &'a [u8]) -> Self {
        Self {
            rest: list,
            short: FormRule::CutEntry,
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    pub(crate) fn take(&mut self, n: usize, place: Place) -> Result<&'a [u8], Error> {
        let (taken, rest) = self
            .rest
            .split_at_checked(n)
            .ok_or_else(|| place.breaks(self.short))?;
        self.rest = rest;
        Ok(taken)
    }

    fn array<const N: usize>(&mut self, place: Place) -> Result<[u8; N], Error> {
        let (taken, rest) = self
            .rest
            .split_first_chunk()
            .ok_or_else(|| place.breaks(self.short))?;
        self.rest = rest;
        Ok(*taken)
    }

    pub(crate) fn u8(&mut self, place: Place) -> Result<u8, Error> {
        self.array(place).map(u8::from_be_bytes)
    }

    pub(crate) fn u16(&mut self, place: Place) -> Result<u16, Error> {
        self.array(place).map(u16::from_be_bytes)
    }

    pub(crate) fn u32(&mut self, place: Place) -> Result<u32, Error> {
        self.array(place).map(u32::from_be_bytes)
    }

    /// Reads a `u8`-length-prefixed byte string.
    pub(crate) fn vec_u8(&mut self, place: Place) -> Result<&'a [u8], Error> {
        let n = usize::from(self.u8(place)?);
        self.take(n, place)
    }

    /// Reads a `u16`-length-prefixed byte string.
    pub(crate) fn vec_u16(&mut self, place: Place) -> Result<&'a [u8], Error> {
        let n = usize::from(self.u16(place)?);
        self.take(n, place)
    }

    /// Reads a `u24`-length-prefixed byte string.
    pub(crate) fn vec_u24(&mut self, place: Place) -> Result<&'a [u8], Error> {
        let n = u24(self.array(place)?);
        self.take(n, place)
    }

    /// Succeeds only if all input has been consumed. `place` is what ends here.
    pub(crate) fn end(&self, place: Place) -> Result<(), Error> {
        if self.is_empty() {
            Ok(())
        } else {
            Err(place.breaks(FormRule::Trailing))
        }
    }
}

fn u24([high, mid, low]: [u8; 3]) -> usize {
    usize::from(high) << 16 | usize::from(mid) << 8 | usize::from(low)
}

/// A [`Cursor`] for the list of SCTs, which is no part of a TLS message where it is read and has
/// errors of its own. Its reader knows what it was reading, and the one error here says only that
/// the bytes ran out.
pub(crate) struct ReadCursor<'a>(&'a [u8]);

impl<'a> ReadCursor<'a> {
    pub(crate) fn new(data: &'a [u8]) -> Self {
        Self(data)
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let (taken, rest) = self
            .0
            .split_at_checked(n)
            .ok_or(ProtocolFault::CutMessage)?;
        self.0 = rest;
        Ok(taken)
    }

    pub(crate) fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }

    pub(crate) fn vec_u16(&mut self) -> Result<&'a [u8], Error> {
        let high = usize::from(self.u8()?);
        let low = usize::from(self.u8()?);
        self.take(high << 8 | low)
    }
}

#[inline]
pub(crate) fn put_u8(out: &mut Vec<u8>, v: u8) {
    out.push(v);
}

#[inline]
pub(crate) fn put_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_be_bytes());
}

/// Writes a block produced by `f`, prefixed by its `u8` length.
///
/// The produced block must fit in 255 bytes. Today every caller controls
/// the payload (local config, our own randomness, or AEAD-bounded
/// ciphertext) so the upper bound is structurally enforced; the runtime
/// check below guards against future callers letting an unchecked length
/// flow in and silently corrupting the wire image via a truncated length
/// field. We `assert!` (not `debug_assert!`) so release builds also fail
/// loudly rather than producing malformed output a peer would reject as
/// a `decode_error` alert with no diagnostic.
pub(crate) fn with_len_u8(out: &mut Vec<u8>, f: impl FnOnce(&mut Vec<u8>)) {
    let pos = out.len();
    out.push(0);
    f(out);
    let len = out.len() - pos - 1;
    assert!(len <= 0xFF, "with_len_u8: block of {len} bytes exceeds 255");
    out[pos] = u8::try_from(len).expect("length fits the checked wire field");
}

/// Writes a block produced by `f`, prefixed by its `u16` length.
///
/// See [`with_len_u8`] for the rationale on the runtime check: a release
/// build that silently truncates a 16-bit length would emit a frame the
/// peer rejects, and we would rather panic loudly at the encoder than
/// debug a tag-mismatch / decode-error post-mortem.
pub(crate) fn with_len_u16(out: &mut Vec<u8>, f: impl FnOnce(&mut Vec<u8>)) {
    let pos = out.len();
    out.extend_from_slice(&[0, 0]);
    f(out);
    let inner = out.len() - pos - 2;
    assert!(
        inner <= 0xFFFF,
        "with_len_u16: block of {inner} bytes exceeds 65535",
    );
    let len = u16::try_from(inner).expect("length fits the checked wire field");
    out[pos..pos + 2].copy_from_slice(&len.to_be_bytes());
}

/// Writes a block produced by `f`, prefixed by its `u24` length.
///
/// See [`with_len_u8`] for the rationale on the runtime check.
pub(crate) fn with_len_u24(out: &mut Vec<u8>, f: impl FnOnce(&mut Vec<u8>)) {
    let pos = out.len();
    out.extend_from_slice(&[0, 0, 0]);
    f(out);
    let inner = out.len() - pos - 3;
    assert!(
        inner <= 0xFF_FFFF,
        "with_len_u24: block of {inner} bytes exceeds 16_777_215",
    );
    let len = u32::try_from(inner).expect("length fits the checked wire field");
    out[pos..pos + 3].copy_from_slice(&len.to_be_bytes()[1..]);
}
