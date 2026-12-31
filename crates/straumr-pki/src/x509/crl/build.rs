//! Issue complete CRLs.
use super::*;
#[cfg(any(test, feature = "test-support"))]
use crate::x509::KeyIdentifier;
use crate::x509::extension::authority_key_identifier;
use crate::x509::serial::IssuableNumber;
use crate::x509::{IssueError, Issuer, KeyUsageBit, Prepared};

/// A complete, numbered CRL bound to its issuing CA.
pub struct Crl<'a> {
    issuer: &'a Issuer<'a>,
    number: IssuableNumber,
    this: Time,
    next: Time,
    entries: Vec<RevokedCertificate>,
}
impl Issuer<'_> {
    /// Allocate a fresh number from the CA's persistent sequence.
    pub fn crl(&self, number: CrlNumber, this: Time, next: Time) -> Result<Crl<'_>, IssueError> {
        self.ca(KeyUsageBit::CrlSign)?;
        self.at(this)?;
        self.at(next)?;
        check_window(&this, Some(&next))?;
        Ok(Crl {
            issuer: self,
            number: number.for_issuance()?,
            this,
            next,
            entries: Vec::new(),
        })
    }
}
impl Crl<'_> {
    /// Lists an existing serial, even one too wide to issue here.
    /// Pass `None` to omit the reason.
    pub fn revoke(
        &mut self,
        serial: SerialNumber,
        revocation_date: Time,
        reason: Option<RevocationReason>,
    ) -> &mut Self {
        self.entries.push(RevokedCertificate {
            serial,
            revocation_date,
            reason,
        });
        self
    }
    pub fn sign(self) -> Result<CertificateRevocationList, IssueError> {
        let signer = self.issuer.signer();
        self.prepare()?
            .sign_with_rng(signer, &mut straumr_base::entropy::OsRng) // system source: Prepared::sign_with_rng accepts another
    }
    pub fn prepare(self) -> Result<Prepared<CertificateRevocationList, IssueError>, IssueError> {
        let cert = self.issuer.certificate();
        let algorithm = self.issuer.signer().algorithm();
        cert.subject().check_for_signing(NameField::Issuer)?;
        let records = self.entries.len();
        for entry in &self.entries {
            if !entry.serial.is_positive() {
                return Err(Error::Malformed(Fault::SerialZero).into());
            }
            if entry.revocation_date.unix_seconds() > self.this.unix_seconds() {
                return Err(IssueError::Validity);
            }
        }
        let tbs = encode_tbs_cert_list(
            cert.subject_der(),
            &self.this,
            Some(&self.next),
            &self.entries,
            &[
                crl_number_extension(self.number.magnitude()),
                authority_key_identifier(self.issuer.identifier()),
            ],
            &algorithm.algorithm_identifier(),
        )?;
        Ok(Prepared::new(
            tbs,
            algorithm,
            cert.decoded_key(),
            move |fields| {
                let der = encode_sequence(&fields);
                let budget = crate::x509::ParseBudget {
                    bytes: der.len(),
                    records,
                };
                CertificateRevocationList::from_der_with_budget(der, budget)
                    .map_err(IssueError::Crl)
            },
        )?)
    }
}

pub(super) fn crl_reason_extension(reason: RevocationReason) -> crate::x509::Extension {
    crate::x509::Extension {
        oid: OidBuf::from_static(oid::CRL_REASON_CODE),
        critical: false,
        value: reason.to_der(),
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
    if let Some(reason) = entry.reason {
        // `crlEntryExtensions ::= Extensions ::= SEQUENCE OF Extension`.
        let ext = crl_reason_extension(reason);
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
    issuer_der: crate::x509::NameRef<'_>,
    this_update: &Time,
    next_update: Option<&Time>,
    entries: &[RevokedCertificate],
    extensions: &[crate::x509::Extension],
    algid: &[u8],
) -> Result<Vec<u8>, Error> {
    // A serial listed twice makes a CRL no parser here accepts: refused
    // before anything is signed.
    let serials = entries.iter().map(|e| e.serial.magnitude());
    sort_distinct(serials.map(|s| (SortedSerial::new(s), ())).collect())?;
    let mut body = Vec::new();
    // version = v2 (1) - required when extensions or v2 fields are present.
    body.extend_from_slice(&encode_integer(&[1]));
    body.extend_from_slice(algid);
    body.extend_from_slice(issuer_der.as_bytes());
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

#[cfg(any(test, feature = "test-support"))]
pub(super) mod fixtures {
    use super::*;
    pub struct CrlFixture {
        issuer: Name,
        this_update: Time,
        next_update: Option<Time>,
        entries: Vec<RevokedCertificate>,
        crl_number: IssuableNumber,
    }

    impl CrlFixture {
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
            Ok(CrlFixture {
                issuer,
                this_update,
                next_update: Some(next_update),
                entries: Vec::new(),
                crl_number: crl_number.for_issuance()?,
            })
        }

        #[cfg(any(test, feature = "test-support"))]
        pub fn undated(mut self) -> Self {
            self.next_update = None;
            self
        }

        pub fn revoke(
            &mut self,
            serial: SerialNumber,
            revocation_date: Time,
            reason: Option<RevocationReason>,
        ) -> &mut Self {
            self.entries.push(RevokedCertificate {
                serial,
                revocation_date,
                reason,
            });
            self
        }

        pub fn sign(self, signer: &CertSigner<'_>) -> Result<CertificateRevocationList, CrlError> {
            // system source: `sign_with_rng` takes another
            self.sign_with_rng(signer, &mut straumr_base::entropy::OsRng)
        }

        pub fn sign_with_rng(
            self,
            signer: &CertSigner<'_>,
            rng: &mut impl straumr_crypto::rng::CryptoRng,
        ) -> Result<CertificateRevocationList, CrlError> {
            let identifier = KeyIdentifier::of(&signer.public_key())?;
            let prepared = self.prepare(signer.algorithm(), &identifier)?;
            prepared.sign_with_rng(signer, rng)
        }

        pub fn prepare(
            self,
            sig_alg: SignatureAlgorithm,
            issuer_ski: &KeyIdentifier,
        ) -> Result<CrlTbs, Error> {
            crate::x509::signer::check_issuance(sig_alg)?;
            let algid = sig_alg.algorithm_identifier();
            let tbs = encode_tbs_cert_list(
                self.issuer.encoded(),
                &self.this_update,
                self.next_update.as_ref(),
                &self.entries,
                &[
                    crl_number_extension(self.crl_number.magnitude()),
                    authority_key_identifier(issuer_ski),
                ],
                &algid,
            )?;
            Ok(CrlTbs {
                tbs,
                algorithm: sig_alg,
                entries: self.entries.len(),
            })
        }
    }

    pub struct CrlTbs {
        pub(crate) tbs: Vec<u8>,
        pub(crate) algorithm: SignatureAlgorithm,
        entries: usize,
    }

    impl CrlTbs {
        pub fn sign_with_rng(
            self,
            signer: &crate::x509::CertSigner<'_>,
            rng: &mut impl straumr_crypto::rng::CryptoRng,
        ) -> Result<CertificateRevocationList, CrlError> {
            let signature = signer.sign_as(self.algorithm, self.tbs(), rng)?;
            self.finish(&signature)
        }

        pub fn tbs(&self) -> &[u8] {
            &self.tbs
        }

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
}
