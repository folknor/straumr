//! The nonce that ties a response to its request (RFC 6960 §4.4.1, RFC 9654 §2.1).
use crate::x509::{Error, Extension, Fault, oid};
use alloc::vec::Vec;
use straumr_crypto::der::{OidBuf, Reader, encode_octet_string};

/// The nonce in the value of its extension. RFC 9654 §2.1 wraps it in an OCTET STRING of
/// its own and gives it 1 to 128 octets. Any other shape is refused, so that a
/// responder cannot smuggle arbitrary DER through the nonce slot.
pub(super) fn read_nonce(value: &[u8]) -> Result<&[u8], Error> {
    let mut value = Reader::new(value);
    let nonce = value.read_octet_string()?;
    value.finish()?;
    Ok(ResponseNonce::new(nonce)?.0)
}

pub(in crate::x509) const MIN_RESPONSE_NONCE: usize = 1;
pub(in crate::x509) const MIN_REQUEST_NONCE: usize = 32;
pub(in crate::x509) const MAX_NONCE: usize = 128;
// Only the requester minimum lies in the mandatory responder acceptance band.
pub(super) const RANDOM_NONCE_LEN: usize = MIN_REQUEST_NONCE;

#[derive(Clone)]
pub(super) struct RequestNonce(pub(super) Vec<u8>);

impl RequestNonce {
    pub(super) fn new(bytes: &[u8]) -> Result<Self, Error> {
        if !(MIN_REQUEST_NONCE..=MAX_NONCE).contains(&bytes.len()) {
            return Err(Error::Malformed(Fault::RequestNonceLength));
        }
        Ok(Self(bytes.to_vec()))
    }
}

#[derive(Clone, Copy)]
pub(crate) struct ResponseNonce<T>(pub(crate) T);

impl<'a> ResponseNonce<&'a [u8]> {
    pub(crate) fn new(bytes: &'a [u8]) -> Result<Self, Error> {
        if !(MIN_RESPONSE_NONCE..=MAX_NONCE).contains(&bytes.len()) {
            return Err(Error::Malformed(Fault::ResponseNonceLength));
        }
        Ok(Self(bytes))
    }
    pub(crate) fn owned(self) -> ResponseNonce<Vec<u8>> {
        ResponseNonce(self.0.to_vec())
    }
}

pub(super) fn nonce_extension(bytes: &[u8]) -> Extension {
    Extension {
        oid: OidBuf::from_static(oid::ID_PKIX_OCSP_NONCE),
        critical: false,
        value: encode_octet_string(bytes),
    }
}
