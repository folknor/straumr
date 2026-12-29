//! Issue complete CRLs.
use super::*;
use crate::x509::extension::{authority_key_identifier, subject_key_identifier};
use crate::x509::serial::IssuableNumber;

/// Builder for a [`CertificateRevocationList`].
pub struct CrlBuilder {
    issuer: Name,
    this_update: Time,
    next_update: Option<Time>,
    entries: Vec<RevokedCertificate>,
    /// The number allocated by the issuer.
    crl_number: IssuableNumber,
}

impl CrlBuilder {
    /// Starts a new CRL of `issuer`: the subject of the CA's certificate, as
    /// [`Certificate::subject`](crate::x509::Certificate::subject) gives it. It is
    /// [`Error::Malformed`] if that is empty (RFC 5280 §5.1.2.3) or has nothing
    /// but white space in its attributes, or if `next_update` is before
    /// `this_update`.
    ///
    /// RFC 5280 §5.2.3 requires conforming CRL issuers to include a
    /// `cRLNumber` extension, and the chain validator refuses a CRL without
    /// one. Allocate the next number from the issuer's persistent sequence
    /// before construction. Construction refuses numbers wider
    /// than 159 bits. The issuer coordinates allocation across processes.
    ///
    /// §5.1.2.5 requires a `nextUpdate` as well: by then there is a newer
    /// list, and after it this one counts for nothing any more.
    pub fn new(
        issuer: &dyn ToName,
        crl_number: CrlNumber,
        this_update: Time,
        next_update: Time,
    ) -> Result<Self, Error> {
        let issuer = issuer.to_field(NameField::Issuer)?;
        if issuer.is_empty() {
            return Err(NameField::Issuer.breaks(NameRule::Empty));
        }
        issuer.check_for_signing(NameField::Issuer)?;
        check_window(&this_update, Some(&next_update))?;
        Ok(CrlBuilder {
            issuer,
            this_update,
            next_update: Some(next_update),
            entries: Vec::new(),
            crl_number: crl_number.for_issuance()?,
        })
    }

    /// Leaves `nextUpdate` out, as no CA may.
    #[cfg(test)]
    pub(crate) fn undated(mut self) -> Self {
        self.next_update = None;
        self
    }

    /// Lists an existing serial, even one too wide to issue here.
    /// Signing and preparation reject [`CrlReason::RemoveFromCRL`]
    /// because the builder produces complete CRLs.
    pub fn revoke(
        &mut self,
        serial: SerialNumber,
        revocation_date: Time,
        reason: Option<CrlReason>,
    ) -> &mut Self {
        self.entries.push(RevokedCertificate {
            serial,
            revocation_date,
            reason,
        });
        self
    }

    /// Signs the accumulated CRL with `signer`, producing a
    /// [`CertificateRevocationList`]. Uses the method 1 identifier of the
    /// signing key (RFC 5280 §4.2.1.2). If the CA certificate uses another
    /// identifier, pass it to [`Self::prepare`] and use [`PreparedCrl::sign_with_rng`].
    pub fn sign(self, signer: &CertSigner<'_>) -> Result<CertificateRevocationList, CrlError> {
        // system source: `sign_with_rng` takes another
        self.sign_with_rng(signer, &mut straumr_crypto::rng::OsRng)
    }

    /// Like [`Self::sign`] with a caller-supplied source for signing and blinding.
    pub fn sign_with_rng(
        self,
        signer: &CertSigner<'_>,
        rng: &mut (impl straumr_crypto::rng::RngCore + straumr_crypto::rng::CryptoRng),
    ) -> Result<CertificateRevocationList, CrlError> {
        let ski = subject_key_identifier(&signer.public_key())?;
        let identifier = Reader::new(&ski.value).read_octet_string()?;
        let prepared = self.prepare(signer.algorithm(), identifier)?;
        prepared.sign_with_rng(signer, rng)
    }

    /// Begins two-phase signing for a CA key held outside the process
    /// (TPM/HSM): encodes the `TBSCertList` with the `sig_alg` algorithm
    /// identifier and returns a [`PreparedCrl`] exposing the exact bytes to
    /// sign. The caller signs [`PreparedCrl::tbs`] with its external key and
    /// calls [`PreparedCrl::finish`] with the signature to assemble the CRL.
    ///
    /// No key material is required here - `sig_alg` must match the algorithm
    /// the external signer will use, since it is written into both the inner
    /// `signature` field and the outer `signatureAlgorithm`.
    ///
    /// Supply the issuer certificate's subject key identifier as raw octets
    /// for the mandatory authority key identifier (RFC 5280 §5.2.1).
    pub fn prepare(self, sig_alg: SignatureAlgId, issuer_ski: &[u8]) -> Result<PreparedCrl, Error> {
        if issuer_ski.is_empty() {
            return Err(straumr_crypto::der::Error::Malformed.into());
        }
        let algid = sig_alg.algorithm_identifier();
        let tbs = encode_tbs_cert_list(
            self.issuer.to_der(),
            &self.this_update,
            self.next_update.as_ref(),
            &self.entries,
            &[
                crl_number_extension(self.crl_number.magnitude()),
                authority_key_identifier(issuer_ski),
            ],
            &algid,
        )?;
        Ok(PreparedCrl {
            tbs,
            algorithm: sig_alg,
            entries: self.entries.len(),
        })
    }
}

/// A `TBSCertList` awaiting an externally produced signature.
///
/// Returned by [`CrlBuilder::prepare`]. Sign [`tbs`](Self::tbs) with the CA's
/// out-of-process key, then call [`finish`](Self::finish) with the resulting
/// signature to obtain the complete [`CertificateRevocationList`].
pub struct PreparedCrl {
    pub(super) tbs: Vec<u8>,
    pub(super) algorithm: SignatureAlgId,
    entries: usize,
}

impl PreparedCrl {
    /// Signs with the supplied source after checking the prepared algorithm.
    /// The caller must select the correct key among keys of that algorithm.
    pub fn sign_with_rng(
        self,
        signer: &crate::x509::CertSigner<'_>,
        rng: &mut (impl straumr_crypto::rng::RngCore + straumr_crypto::rng::CryptoRng),
    ) -> Result<CertificateRevocationList, CrlError> {
        let signature = self.algorithm.sign(signer, self.tbs(), rng)?;
        self.finish(&signature)
    }

    /// The DER `TBSCertList` bytes the external signer must sign. The signer
    /// applies the hash/padding of the algorithm passed to
    /// [`CrlBuilder::prepare`]; these bytes are unhashed.
    pub fn tbs(&self) -> &[u8] {
        &self.tbs
    }

    /// Assembles the final `CertificateList` from the externally produced
    /// `signature` (the raw `signatureValue` bytes, encoding as documented on
    /// the [`SignatureAlgId`] variant).
    /// Checks structure without verifying the signature. The list was already
    /// built locally, so no input budget can refuse it after signing.
    pub fn finish(self, signature: &[u8]) -> Result<CertificateRevocationList, CrlError> {
        let der = encode_sequence(&crate::x509::signed::signed_fields(
            self.tbs,
            &self.algorithm.algorithm_identifier(),
            signature,
        ));
        let budget = crate::x509::ParseBudget {
            bytes: der.len(),
            records: self.entries,
        };
        CertificateRevocationList::from_der_with_budget(der, budget)
    }
}

/// Encodes a `cRLReason` per-entry extension carrying an ENUMERATED.
pub(super) fn crl_reason_extension(reason: CrlReason) -> crate::x509::Extension {
    // ENUMERATED ::= a single-byte body for the reason code.
    let enumerated = straumr_crypto::der::encode_enumerated(
        straumr_crypto::der::SmallCode::new(reason as u8).expect("small status or reason"),
    );
    crate::x509::Extension {
        oid: OidBuf::from_static(oid::CRL_REASON_CODE),
        critical: false,
        value: enumerated,
    }
}

/// Encodes one row of `revokedCertificates`.
fn encode_revoked(entry: &RevokedCertificate) -> Result<Vec<u8>, Error> {
    let serial = encode_integer(entry.serial.magnitude());
    let rdate = entry
        .revocation_date
        .to_der_choice(TimeField::RevocationDate)?;
    let mut body = Vec::new();
    body.extend_from_slice(&serial);
    body.extend_from_slice(&rdate);
    if let Some(reason) = entry.reason
        && reason != CrlReason::Unspecified
    {
        // `crlEntryExtensions ::= Extensions ::= SEQUENCE OF Extension`.
        let ext = crl_reason_extension(reason.in_complete_crl()?);
        body.extend_from_slice(&crate::x509::extension::encode_extensions(&[ext]));
    }
    Ok(encode_sequence(&body))
}

/// Encodes the non-critical `cRLNumber` top-level extension carrying the
/// unsigned big-endian `number` as a DER INTEGER.
fn crl_number_extension(number: &[u8]) -> crate::x509::Extension {
    crate::x509::Extension {
        oid: OidBuf::from_static(oid::CRL_NUMBER),
        critical: false,
        value: encode_integer(number),
    }
}

/// Encodes a `TBSCertList`, with the inner `signature` algid set to `algid`
/// (DER bytes - the outer `signatureAlgorithm` must equal this).
pub(super) fn encode_tbs_cert_list(
    issuer_der: &[u8],
    this_update: &Time,
    next_update: Option<&Time>,
    entries: &[RevokedCertificate],
    extensions: &[crate::x509::Extension],
    algid: &[u8],
) -> Result<Vec<u8>, Error> {
    // A serial listed twice makes a CRL no parser here accepts: refused
    // before anything is signed.
    let serials = entries.iter().map(|e| e.serial.magnitude());
    sort_distinct(serials.map(SortedSerial::new).collect())?;
    let mut body = Vec::new();
    // version = v2 (1) - required when extensions or v2 fields are present.
    body.extend_from_slice(&encode_integer(&[1]));
    body.extend_from_slice(algid);
    body.extend_from_slice(issuer_der);
    body.extend_from_slice(&this_update.to_der_choice(TimeField::ThisUpdate)?);
    if let Some(n) = next_update {
        body.extend_from_slice(&n.to_der_choice(TimeField::NextUpdate)?);
    }
    if !entries.is_empty() {
        let mut list = Vec::new();
        for e in entries {
            list.extend_from_slice(&encode_revoked(e)?);
        }
        body.extend_from_slice(&encode_sequence(&list));
    }
    // `crlExtensions [0] EXPLICIT Extensions OPTIONAL`.
    if !extensions.is_empty() {
        let exts = crate::x509::extension::encode_extensions(extensions);
        body.extend_from_slice(&encode_context::<0>(&exts));
    }
    Ok(encode_sequence(&body))
}
