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

/// An untrusted version in a hello. Preserve even unknown numbers for retry checks.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct VersionCode(u16);
impl VersionCode {
    pub(crate) const fn from_u16(code: u16) -> Self {
        Self(code)
    }
    pub(crate) const fn as_u16(self) -> u16 {
        self.0
    }
    pub(crate) const fn supported(self) -> Option<crate::version::ProtocolVersion> {
        crate::version::ProtocolVersion::from_codepoint(self.0)
    }
}
impl From<crate::version::ProtocolVersion> for VersionCode {
    fn from(version: crate::version::ProtocolVersion) -> Self {
        Self(version.as_u16())
    }
}

pub(crate) use alert::{AlertAction, InboundAlertPolicy, ReceivePhase};
pub(crate) use certificate::{CertificateFormat, CertificateList};

pub(crate) use crate::tls::limits::{MAX_PLAINTEXT_FRAGMENT, RECORD_HEADER_LEN};
pub use extension::OfferedName;
pub(crate) use handshake::{
    CertificateVerify, ClientHello, ClientRandom, DOWNGRADE_SENTINEL_TLS11_OR_BELOW,
    DOWNGRADE_SENTINEL_TLS12, EncryptedExtensions, Finished, HANDSHAKE_HEADER_LEN, HRR_RANDOM,
    KeyUpdate, Randoms, RawExtension, ServerHello, ServerRandom, VerifyData,
    encode_certificate_request, handshake_header, message_hash, parse_certificate_request_13,
    parse_extensions, read_handshake, validate_new_session_ticket,
};
#[cfg(test)]
pub(crate) use handshake::{NewSessionTicket, SessionId, hs_type};
#[cfg(test)]
pub(crate) use handshake12::{CertificateRequest12, ServerKeyExchange, signed_message};
pub use primitives::ExtensionType;
pub(crate) use primitives::{CipherSuite, GroupCode, legacy_suite_name};
pub(crate) use record::{
    Framing, ParsedRecord, RecordHeader, encode_header, fragments, read_record, read_record_with,
    write_record,
};

use crate::tls::error::Error;
use crate::tls::fault::{FormRule, Place};
use crate::version::ContentType;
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

#[inline]
pub(crate) fn put_u8(out: &mut Vec<u8>, v: u8) {
    out.push(v);
}

#[inline]
pub(crate) fn put_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_be_bytes());
}

/// The closure appends the body. Measure it in place and discard the
/// entire field if its body or the enclosing length fails.
fn framed<const N: usize, E>(
    out: &mut Vec<u8>,
    overflow: impl FnOnce() -> E,
    body: impl FnOnce(&mut Vec<u8>) -> Result<(), E>,
) -> Result<(), E> {
    let start = out.len();
    out.extend_from_slice(&[0; N]);
    let from = out.len();
    let result = body(out).and_then(|()| {
        let length = out.len() - from;
        if length >= 1usize << (8 * N) {
            return Err(overflow());
        }
        let bytes = length.to_be_bytes();
        out[start..from].copy_from_slice(&bytes[bytes.len() - N..]);
        Ok(())
    });
    if result.is_err() {
        out.truncate(start);
    }
    result
}

fn bounded<const N: usize>(out: &mut Vec<u8>, body: impl FnOnce(&mut Vec<u8>)) {
    // Callers prove the bound for their particular field. Keep a release
    // assertion here so that a missed bound cannot truncate a wire length.
    assert!(
        framed::<N, _>(
            out,
            || (),
            |b| {
                body(b);
                Ok(())
            }
        )
        .is_ok(),
        "TLS field exceeds its {N}-byte prefix"
    );
}
pub(crate) fn with_len_u8(out: &mut Vec<u8>, body: impl FnOnce(&mut Vec<u8>)) {
    bounded::<1>(out, body);
}
pub(crate) fn with_len_u16(out: &mut Vec<u8>, body: impl FnOnce(&mut Vec<u8>)) {
    bounded::<2>(out, body);
}
pub(crate) fn with_len_u24(out: &mut Vec<u8>, body: impl FnOnce(&mut Vec<u8>)) {
    bounded::<3>(out, body);
}
