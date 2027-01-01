//! Asking a responder about one certificate.
#[cfg(doc)]
use super::OcspResponse;
use super::id::{CertId, OcspHash};
use super::nonce::{RANDOM_NONCE_LEN, RequestNonce, nonce_extension};
use crate::x509::extension::encode_extensions;
use crate::x509::{Certificate, Error};
use alloc::vec::Vec;
use straumr_crypto::der::{encode_context, encode_sequence};
use straumr_crypto::rng::CryptoRng;

/// An unsigned RFC 6960 §4.1 `OCSPRequest` covering a single
/// `(leaf, issuer)` pair, optionally carrying a client-chosen nonce.
///
/// Only the unsigned form (no `optionalSignature`) is emitted: it is what
/// the great majority of responders accept and what the OCSP-over-HTTP
/// profile (RFC 6960 §A.1) defines. Once built, the wire DER is exposed via
/// [`to_der`](Self::to_der) and the nonce, if any, via
/// [`nonce`](Self::nonce) so the caller can later pass it to
/// [`OcspResponse::check_for_cert_with_nonce`].
///
/// ASN.1 (RFC 6960 §4.1.1):
///
/// ```text
/// OCSPRequest ::= SEQUENCE {
///     tbsRequest                  TBSRequest,
///     optionalSignature   [0]     EXPLICIT Signature OPTIONAL }
///
/// TBSRequest ::= SEQUENCE {
///     version             [0]     EXPLICIT Version DEFAULT v1,
///     requestorName       [1]     EXPLICIT GeneralName OPTIONAL,
///     requestList                 SEQUENCE OF Request,
///     requestExtensions   [2]     EXPLICIT Extensions OPTIONAL }
///
/// Request ::= SEQUENCE {
///     reqCert                     CertID,
///     singleRequestExtensions [0] EXPLICIT Extensions OPTIONAL }
/// ```
#[derive(Clone)]
pub struct OcspRequest {
    der: Vec<u8>,
    nonce: Option<RequestNonce>,
}

impl core::fmt::Debug for OcspRequest {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OcspRequest")
            .field(
                "nonce_bytes",
                &self.nonce.as_ref().map(|nonce| nonce.0.len()),
            )
            .field("der_bytes", &self.der.len())
            .finish()
    }
}

/// Builder for an [`OcspRequest`]. Configure the hash algorithm and the
/// nonce (if any), then call [`build`](Self::build).
#[derive(Clone)]
pub struct OcspRequestBuilder {
    id: CertId,
    nonce: Option<RequestNonce>,
}

impl core::fmt::Debug for OcspRequestBuilder {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OcspRequestBuilder")
            .field(
                "nonce_bytes",
                &self.nonce.as_ref().map(|nonce| nonce.0.len()),
            )
            .field("hash", &self.id.hash)
            .finish()
    }
}

impl OcspRequestBuilder {
    /// Starts a builder for a `(leaf, issuer)` pair. Defaults to SHA-1 for
    /// the CertID hash (the RFC 6960 §4.3 baseline; most responders accept
    /// SHA-256 too but SHA-1 maximises interop).
    pub fn new(leaf: &Certificate, issuer: &Certificate) -> Self {
        OcspRequestBuilder {
            id: CertId::new(leaf, issuer),
            nonce: None,
        }
    }

    /// Switches the CertID hash algorithm. Accepted: `id-sha1`, `id-sha256`,
    /// `id-sha384`, `id-sha512`.
    pub fn hash_algorithm(mut self, hash: OcspHash) -> Self {
        self.id.hash = hash;
        self
    }

    /// Embeds `nonce` verbatim as the `id-pkix-ocsp-nonce` extension
    /// (RFC 6960 §4.4.1, RFC 9654 §2.1). The nonce body must be 32-128 octets;
    /// other lengths are rejected by this setter.
    ///
    /// The same nonce is later passed to
    /// [`OcspResponse::check_for_cert_with_nonce`] to bind request and
    /// response, preventing replay of a stale-but-still-fresh-looking
    /// stapled response.
    pub fn nonce(mut self, nonce: &[u8]) -> Result<Self, Error> {
        self.nonce = Some(RequestNonce::new(nonce)?);
        Ok(self)
    }

    /// Generates a 32-byte nonce from `rng`. A failed draw returns
    /// [`Error::Entropy`] and discards any partially written bytes.
    pub fn random_nonce<R: CryptoRng>(mut self, rng: &mut R) -> Result<Self, Error> {
        let mut buf = [0u8; RANDOM_NONCE_LEN];
        rng.try_fill_bytes(&mut buf).map_err(Error::Entropy)?;
        self.nonce = Some(RequestNonce::new(&buf)?);
        Ok(self)
    }

    /// Encodes the `OCSPRequest` DER. Performs no signature - the request
    /// is unsigned (RFC 6960 §4.1.2 leaves `optionalSignature` truly
    /// optional, and real-world responders accept the unsigned form).
    pub fn build(self) -> Result<OcspRequest, Error> {
        let cert_id = self.id.to_der();

        // Request ::= SEQUENCE { reqCert CertID, singleRequestExtensions? }
        let request_one = encode_sequence(&cert_id);
        // requestList SEQUENCE OF Request - exactly one entry here.
        let request_list = encode_sequence(&request_one);

        // requestExtensions [2] EXPLICIT Extensions OPTIONAL.
        let mut tbs = Vec::new();
        tbs.extend_from_slice(&request_list);
        if let Some(bytes) = &self.nonce {
            let extensions = encode_extensions(&[nonce_extension(&bytes.0)]);
            tbs.extend_from_slice(&encode_context::<2>(&extensions));
        }
        let tbs_request = encode_sequence(&tbs);

        // OCSPRequest ::= SEQUENCE { tbsRequest, optionalSignature? } - we
        // omit the signature.
        let der = encode_sequence(&tbs_request);
        Ok(OcspRequest {
            der,
            nonce: self.nonce,
        })
    }
}

impl OcspRequest {
    /// The DER encoding ready to POST to the responder
    /// (`application/ocsp-request`, RFC 6960 §A.1).
    pub fn to_der(&self) -> &[u8] {
        &self.der
    }

    /// Returns the nonce body the builder embedded, if any. Pass this to
    /// [`OcspResponse::check_for_cert_with_nonce`] when validating the
    /// matching response.
    pub fn nonce(&self) -> Option<&[u8]> {
        self.nonce.as_ref().map(|nonce| nonce.0.as_slice())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_omits_payloads() {
        let request = OcspRequest {
            der: alloc::vec![219;4096],
            nonce: Some(RequestNonce::new(&[219; 32]).unwrap()),
        };
        let text = alloc::format!("{request:?} {request:#?}");
        assert!(text.len() < 512 && !text.contains("219"));
    }
}
