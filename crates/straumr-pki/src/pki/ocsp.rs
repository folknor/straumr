//! Authenticate OCSP signers and evaluate a response for one certificate.
use crate::pki::profile::CaRole;
use crate::signature_registry::{SignaturePolicy, Use};
use crate::x509::{
    Certificate, Error, KeyPurpose, KeyUsage, NameRef, OcspError, OcspRequest, SerialNumber,
    SpkiRef, Time, UnsupportedExtension, Unverified,
    cert::CertFields,
    ocsp::{EmbeddedIndex, OcspCertStatus, OcspResponse, ResponseNonce},
};
use crate::x509::{
    Window,
    ocsp::{Embedded, KeyBits, Target},
    time::MissingNextUpdate,
};
use alloc::{borrow::Cow, vec::Vec};
use straumr_base::time::UnixSecond;
use straumr_crypto::keys::AnyPublicKey;

/// The key that authenticated a response. An embedded certificate by
/// itself says nothing about which key signed it.
#[derive(Debug, PartialEq, Eq)]
pub enum OcspSigner {
    Issuer,
    /// Beside a revocation, extensions of this certificate can be unreadable that have no part
    /// in what a responder may do. Its accessors leave those out, except for
    /// [`Certificate::extensions`].
    Delegated(Certificate),
}

/// Outcome of a successful OCSP check. The relying party still applies
/// its local distrust and revocation policy to a delegated responder.
#[derive(Debug, PartialEq, Eq)]
#[must_use = "check the authenticated certificate status"]
pub struct VerifiedStaple {
    status: OcspCertStatus,
    signer: OcspSigner,
}

impl VerifiedStaple {
    pub(crate) fn authenticated(status: OcspCertStatus, signer: OcspSigner) -> Self {
        Self { status, signer }
    }

    /// Status across all matching rows. Among equally ranked results the
    /// first supplies the details, including any revocation time and reason.
    pub fn status(&self) -> &OcspCertStatus {
        &self.status
    }

    /// The signer whose signature and authority were checked.
    pub fn signer(&self) -> &OcspSigner {
        &self.signer
    }

    /// Keep the authenticated signer only for a good status.
    pub fn require_good(self) -> Result<OcspSigner, OcspCertStatus> {
        match self.status {
            OcspCertStatus::Good => Ok(self.signer),
            status => Err(status),
        }
    }

    pub fn into_status(self) -> OcspCertStatus {
        self.status
    }
}

/// Why a response could not establish certificate status. A verified
/// revoked or unknown status is an [`OcspCertStatus`], not a check error.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum OcspCheckError {
    /// Position among all embedded certificates, counting from zero.
    Embedded(EmbeddedIndex, Error),
    /// A certificate, a key or a signature algorithm that the check needs cannot be read or
    /// is not supported.
    X509(Error),
    /// The signature policy does not permit the key of the issuer, or a signature of the
    /// response or of the responder's certificate. Nothing was verified with it.
    SignaturePolicy,
    /// The key is outside the signature policy.
    KeyPolicy,
    /// The signature verification budget ran out.
    SignatureLimit,
    /// The signature of the response does not verify with the key of the signer that was tried.
    InvalidSignature(Error),
    /// The response names a signer that is neither the issuer nor among the
    /// certificates it came with.
    ResponderId,
    ResponderIssuer,
    ResponderKeyUsage,
    ResponderCa,
    /// The signature on the certificate of the responder does not verify with the key of the
    /// issuer.
    ResponderSignature(Error),
    ResponderPurpose,
    ResponderCriticalExtension(UnsupportedExtension),
    ResponderValidity,
    NoMatchingResponse,
    InvalidTime,
    FutureThisUpdate,
    Stale,
    MaxAgeExceeded,
    NonceMissing,
    /// The expected nonce supplied by the caller has an invalid length, or a nonce was
    /// expected and that of the response cannot be read.
    InvalidNonce(Error),
    NonceMismatch,
    /// An extension without a part in the status cannot be read, see
    /// [`OcspResponse::check_extensions`]. The status is authentic and current, and is not
    /// revoked, which would have counted all the same.
    Extension(OcspError),
}

impl From<crate::signature_registry::SignatureRefusal> for OcspCheckError {
    fn from(refusal: crate::signature_registry::SignatureRefusal) -> Self {
        use crate::signature_registry::SignatureRefusal;
        match refusal {
            SignatureRefusal::Mismatch => Self::ResponderSignature(Error::KeyMismatch),
            SignatureRefusal::UnsupportedAlgorithm => Self::X509(Error::UnsupportedAlgorithm),
            SignatureRefusal::DisallowedAlgorithm => Self::SignaturePolicy,
            SignatureRefusal::DisallowedKey => Self::KeyPolicy,
        }
    }
}

impl From<Error> for OcspCheckError {
    fn from(error: Error) -> Self {
        match error {
            Error::DisallowedAlgorithm => Self::SignaturePolicy,
            Error::DisallowedKey => Self::KeyPolicy,
            error => Self::X509(error),
        }
    }
}

impl From<Unverified> for OcspCheckError {
    fn from(error: Unverified) -> Self {
        match error {
            Unverified::DisallowedAlgorithm => Self::SignaturePolicy,
            Unverified::DisallowedKey => Self::KeyPolicy,
            Unverified::Unchecked(error) => error.into(),
            Unverified::Failed(cause) => Self::InvalidSignature(cause),
        }
    }
}

impl core::fmt::Display for OcspCheckError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Embedded(index, _) => {
                return write!(f, "cannot read OCSP signer certificate {index}");
            }
            Self::X509(_) => "a certificate, key or algorithm for the OCSP check cannot be used",
            Self::KeyPolicy => "OCSP key outside policy",
            Self::SignaturePolicy => "OCSP signature outside policy",
            Self::SignatureLimit => "OCSP signature verification limit exceeded",
            Self::InvalidSignature(_) => "the signature of the OCSP response does not verify",
            Self::ResponderId => "nobody known has the name the OCSP response gives its signer",
            Self::ResponderIssuer => "wrong OCSP responder issuer",
            Self::ResponderKeyUsage => "invalid OCSP responder key usage",
            Self::ResponderCa => "OCSP responder has CA authority",
            Self::ResponderSignature(_) => {
                "the signature on the certificate of the OCSP responder does not verify"
            }
            Self::ResponderPurpose => "missing OCSP signing purpose",
            Self::ResponderCriticalExtension(_) => "unsupported critical responder extension",
            Self::ResponderValidity => "responder outside validity period",
            Self::NoMatchingResponse => "no OCSP status for this certificate",
            Self::InvalidTime => "invalid OCSP time",
            Self::FutureThisUpdate => "OCSP thisUpdate is in the future",
            Self::Stale => "OCSP nextUpdate has passed",
            Self::MaxAgeExceeded => "OCSP status exceeds maximum age",
            Self::NonceMissing => "missing OCSP nonce",
            Self::InvalidNonce(_) => "the OCSP nonce cannot be read",
            Self::NonceMismatch => "OCSP nonce mismatch",
            Self::Extension(_) => "an extension of the OCSP response cannot be read",
        })
    }
}

impl core::error::Error for OcspCheckError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::X509(error)
            | Self::Embedded(_, error)
            | Self::InvalidSignature(error)
            | Self::ResponderSignature(error)
            | Self::InvalidNonce(error) => Some(error),
            Self::Extension(error) => Some(error),
            _ => None,
        }
    }
}
impl straumr_base::QuotesNobody for OcspCheckError {}

/// Options for [`OcspResponse::check_for_cert_with_options`].
///
/// Provide a verification time for both response freshness and delegated
/// responder validity.
/// The nonce is optional. The maximum age has a default.
///
/// ```no_run
/// use straumr_pki::signature_registry::SignaturePolicy;
/// use straumr_pki::{OcspCheckOptions,x509::{Certificate, OcspResponse, Time}};
///
/// # fn check(resp: &OcspResponse, leaf: &Certificate, issuer: &Certificate,
/// #          policy: &SignaturePolicy, now: &Time, nonce: &[u8]) {
/// let opts = OcspCheckOptions::new(policy, now).with_nonce(nonce).unwrap();
/// let _status = resp.check_for_cert_with_options(leaf, issuer, &opts).unwrap();
/// # }
/// ```
#[derive(Clone)]
pub struct OcspCheckOptions<'a> {
    pub(crate) policy: &'a SignaturePolicy,
    pub(crate) now: &'a Time,
    pub(crate) nonce: Option<ResponseNonce<&'a [u8]>>,
    pub(crate) max_age: MissingNextUpdate,
}

impl<'a> OcspCheckOptions<'a> {
    /// How long after its `thisUpdate` a response counts that names no
    /// `nextUpdate`, unless [`with_max_age`](Self::with_max_age) says
    /// otherwise. The handshake holds stapled responses to the same.
    ///
    /// Such a response says that newer information is always to be had (RFC 6960
    /// section 4.2.2.1), so whoever hands over an old one keeps something back.
    /// Firefox allows the same day. A revocation ages like the rest, since a hold
    /// can be lifted.
    pub const DEFAULT_MAX_AGE: core::time::Duration = super::limits::OCSP_MAX_AGE;

    /// New options gating every verified signature - the BasicOCSPResponse
    /// signature and any delegated-responder cert signature - by `policy`.
    /// The same instant governs response freshness and responder validity. A
    /// response without `nextUpdate` counts for [`DEFAULT_MAX_AGE`](Self::DEFAULT_MAX_AGE).
    ///
    /// ```compile_fail
    /// use straumr_pki::{signature_registry::SignaturePolicy, OcspCheckOptions};
    /// let policy = SignaturePolicy::modern();
    /// let options = OcspCheckOptions::new(&policy);
    /// ```
    pub fn new(policy: &'a SignaturePolicy, now: &'a Time) -> Self {
        Self {
            policy,
            now,
            nonce: None,
            max_age: MissingNextUpdate::AtMost(Self::DEFAULT_MAX_AGE),
        }
    }

    /// Requires the response to echo `nonce` byte-for-byte (RFC 6960 §4.4.1).
    /// Use when a fresh `OCSPRequest` is dispatched over a network; a missing
    /// or mismatched nonce fails closed. Stapled-OCSP callers leave this unset.
    pub fn with_nonce(mut self, nonce: &'a [u8]) -> Result<Self, OcspCheckError> {
        self.nonce = Some(ResponseNonce::new(nonce).map_err(OcspCheckError::InvalidNonce)?);
        Ok(self)
    }

    /// Bind to the nonce actually sent. A request without one cannot establish freshness this way.
    pub fn with_request(self, request: &'a OcspRequest) -> Result<Self, OcspCheckError> {
        self.with_nonce(request.nonce().ok_or(OcspCheckError::NonceMissing)?)
    }

    /// Caps how old a response with **no `nextUpdate`** may be, in
    /// place of [`DEFAULT_MAX_AGE`](Self::DEFAULT_MAX_AGE).
    ///
    /// RFC 6960 §4.2.2.1 makes `nextUpdate` optional, and its absence means
    /// "newer status information is always available" - a responder saying
    /// the answer has no stated expiry. Without an upper bound such a
    /// response never goes stale, so a single captured `good` staple stays
    /// replayable for the life of the certificate. With `max_age` set, a
    /// response whose `nextUpdate` is absent is rejected once
    /// `now - thisUpdate` exceeds it.
    ///
    /// This only affects responses lacking `nextUpdate`: when the field is
    /// present it remains the responder-stated bound. Ages are compared in whole seconds,
    /// so a fractional limit rounds down.
    pub fn with_max_age(mut self, max_age: core::time::Duration) -> Self {
        self.max_age = MissingNextUpdate::AtMost(max_age);
        self
    }

    /// Lets a response without `nextUpdate` count for ever. A captured `good` can
    /// then be replayed for the life of the certificate, see
    /// [`with_max_age`](Self::with_max_age).
    pub fn without_max_age(mut self) -> Self {
        self.max_age = MissingNextUpdate::Unbounded;
        self
    }
}

impl OcspResponse {
    /// Checks the response using [`SignaturePolicy::modern()`] for every signature.
    /// Prefer the options form when you need to supply your own policy (e.g.
    /// the TLS layer threads its configured `signature_policy`) or a request
    /// nonce.
    pub fn check_for_cert(
        &self,
        leaf: &Certificate,
        issuer: &Certificate,
        now: &Time,
    ) -> Result<VerifiedStaple, OcspCheckError> {
        let policy = SignaturePolicy::modern();
        self.check_for_cert_with_options(leaf, issuer, &OcspCheckOptions::new(&policy, now))
    }

    /// End-to-end validation of a stapled OCSP response. Combines the
    /// signature verification, freshness check, and `(leaf, issuer)`
    /// match into a single call returning the status and authenticated signer.
    ///
    /// - Signature verification: under the key of whoever the response names as
    ///   its signer (RFC 6960 §4.2.2.3). That is the issuer, or a delegated
    ///   responder whose certificate came with the response. Such a certificate
    ///   is verified against the issuer, and has to carry the
    ///   `id-kp-OCSPSigning` EKU (RFC 6960 §4.2.2.2) and be inside its own
    ///   validity period.
    /// - Freshness: requires `thisUpdate <= now` and `now < nextUpdate`. Without
    ///   a `nextUpdate`, `thisUpdate` may be no older than the maximum age in
    ///   `opts`.
    /// - Match: every `SingleResponse` about the certificate counts. A current
    ///   one that says revoked decides, and one that is not current is an
    ///   error even beside a good one.
    ///
    /// That `issuer` issued `leaf` is for the caller to have established: only
    /// the key, not the names, is held against the two here.
    ///
    /// [`OcspCheckError`] distinguishes signature and authorization
    /// failures from stale status, a missing row or a nonce mismatch.
    /// Policy gates both the response signature and any delegation.
    /// For ML-DSA an issuer's key usage must allow signing responses
    /// directly or signing the delegate's certificate, as applicable.
    /// The usage is that of its certificate. For classical issuers the caller
    /// establishes it.
    pub fn check_for_cert_with_options(
        &self,
        leaf: &Certificate,
        issuer: &Certificate,
        opts: &OcspCheckOptions<'_>,
    ) -> Result<VerifiedStaple, OcspCheckError> {
        let pair = Pair::of(
            leaf,
            issuer.subject_der(),
            issuer.spki_der(),
            opts,
            Some(issuer),
            issuer.key_usage(),
        )?;
        self.check_with_allowance(&pair, opts)
    }

    /// [`check_for_cert_with_options`](Self::check_for_cert_with_options)
    /// for an issuer known only by its identity rather than a full
    /// certificate: `issuer_name_der` is the issuer's subject `Name` (full
    /// DER TLV) and `issuer_spki_der` its `SubjectPublicKeyInfo` (full DER
    /// TLV), both byte-exact as encoded in the issuing certificate.
    ///
    /// The caller must establish the issuer's key `usage` independently. Here only that of
    /// an ML-DSA issuer is held against what it signed.
    /// The `CertID` hashes are
    /// computed over the issuer Name TLV and the `subjectPublicKey` BIT STRING
    /// content (RFC 6960 §4.1.1), and the issuer key verifies the response
    /// (or a delegated responder certificate). It lets a relying party whose
    /// leaf anchors *directly* on a trust anchor - of which only the Name and
    /// SPKI are retained - validate the staple against the anchor instead of
    /// against whatever unvalidated certificate the peer happened to send
    /// after the leaf.
    ///
    /// Returns both the status and the authenticated signer so the caller
    /// can apply local policy to the exact delegated certificate checked.
    pub fn check_for_cert_with_issuer_info(
        &self,
        leaf: &Certificate,
        issuer_name_der: NameRef<'_>,
        issuer_spki_der: SpkiRef<'_>,
        usage: KeyUsage,
        opts: &OcspCheckOptions<'_>,
    ) -> Result<VerifiedStaple, OcspCheckError> {
        let pair = Pair::of(leaf, issuer_name_der, issuer_spki_der, opts, None, usage)?;
        self.check_with_allowance(&pair, opts)
    }

    /// A check by itself, with all that may be spent on one.
    fn check_with_allowance(
        &self,
        pair: &Pair<'_>,
        opts: &OcspCheckOptions<'_>,
    ) -> Result<VerifiedStaple, OcspCheckError> {
        let mut budget = super::limits::SignatureBudget::new();
        self.check_pair(pair, opts, || budget.charge().map_err(Into::into))
    }

    /// The check of a response about the lower one of `pair`. `charge` is asked before each
    /// signature check and says [`OcspCheckError::SignatureLimit`] if there may be no more. That
    /// ends the check, whoever else could have signed.
    pub(crate) fn check_pair(
        &self,
        pair: &Pair<'_>,
        opts: &OcspCheckOptions<'_>,
        mut charge: impl FnMut() -> Result<(), OcspCheckError>,
    ) -> Result<VerifiedStaple, OcspCheckError> {
        let (signer, status) = pair.evaluate(self, opts, |candidate| {
            authenticate(self, candidate, &pair.authority, opts, &mut charge).map(|cert| match cert
            {
                None => OcspSigner::Issuer,
                Some(cert) => OcspSigner::Delegated(cert.clone()),
            })
        })?;
        Ok(VerifiedStaple::authenticated(status, signer))
    }

    /// Like [`check_for_cert`](Self::check_for_cert), but additionally
    /// requires the response to echo the `expected_nonce` that the client
    /// embedded in its `OCSPRequest`. Use this when a fresh OCSPRequest is
    /// dispatched over a network (RFC 6960 §4.4.1): without nonce binding a
    /// captured stapled response can be replayed against a fresh request,
    /// defeating freshness even when `nextUpdate` is short.
    ///
    /// `expected_nonce` is the raw nonce value the client placed in the
    /// request (see [`crate::x509::OcspRequestBuilder::nonce`]). It must be:
    /// - present in the response;
    /// - byte-equal to `expected_nonce`.
    ///
    /// Missing and mismatched nonces have distinct errors. Callers that
    /// retrieve OCSP via stapling (RFC 6066 §8 / RFC 8446 §4.4.2.1) should
    /// stick with [`check_for_cert`](Self::check_for_cert) - the TLS layer
    /// has no fresh nonce to compare against - and rely on `nextUpdate`
    /// freshness instead.
    pub fn check_for_cert_with_nonce(
        &self,
        leaf: &Certificate,
        issuer: &Certificate,
        now: &Time,
        expected_nonce: &[u8],
    ) -> Result<VerifiedStaple, OcspCheckError> {
        let policy = SignaturePolicy::modern();
        self.check_for_cert_with_options(
            leaf,
            issuer,
            &OcspCheckOptions::new(&policy, now).with_nonce(expected_nonce)?,
        )
    }
}

/// What a response is checked by: of a certificate what tells it from others, and of the one
/// that issued it what verifies. Nothing else in the two certificates matters here.
pub(crate) struct Pair<'a> {
    target: StatusTarget<'a>,
    pub(crate) authority: Authority<'a>,
}

struct StatusTarget<'a> {
    serial: Cow<'a, SerialNumber>,
    // Preserve the child's encoding for CertID even on platforms that
    // link names with different encodings.
    issuer_name: NameRef<'a>,
}

pub(crate) struct Authority<'a> {
    subject: NameRef<'a>,
    spki: SpkiRef<'a>,
    key: Cow<'a, AnyPublicKey>,
    /// Only counts for a key with [usage rules](needs_usage).
    usage: KeyUsage,
}

fn needs_usage(key: &AnyPublicKey) -> bool {
    !crate::x509::extension::usage_rules(key).is_empty()
}

pub(crate) enum Failure {
    Ordinary,
    Responder,
    Exhausted,
}

pub(crate) trait SignerFailure: From<OcspCheckError> {
    fn kind(&self) -> Failure;
}

impl SignerFailure for OcspCheckError {
    fn kind(&self) -> Failure {
        match self {
            Self::SignatureLimit => Failure::Exhausted,
            _ => Failure::Ordinary,
        }
    }
}

#[cfg(feature = "system-trust")]
impl<'a> Pair<'a> {
    pub(crate) fn issuer_digest(&self) -> crate::SpkiSha256 {
        self.authority.spki.fingerprint()
    }

    pub(crate) fn platform(
        serial: SerialNumber,
        issuer_name: NameRef<'a>,
        subject: NameRef<'a>,
        spki: SpkiRef<'a>,
        policy: &SignaturePolicy,
        usage: impl FnOnce() -> Option<KeyUsage>,
    ) -> Option<Self> {
        let key = policy.key_from_spki(Use::Chain, spki.as_bytes()).ok()?;
        let usage = if needs_usage(&key) {
            usage()?
        } else {
            KeyUsage::Absent
        };
        Some(Self {
            target: StatusTarget {
                serial: Cow::Owned(serial),
                issuer_name,
            },
            authority: Authority {
                subject,
                spki,
                key: Cow::Owned(key),
                usage,
            },
        })
    }
}

impl<'a> Pair<'a> {
    fn of(
        cert: &'a Certificate,
        subject: NameRef<'a>,
        spki: SpkiRef<'a>,
        opts: &OcspCheckOptions<'_>,
        issuer: Option<&Certificate>,
        usage: KeyUsage,
    ) -> Result<Self, OcspCheckError> {
        let key = match issuer {
            Some(issuer) => {
                opts.policy.admit_key(Use::Chain, issuer.decoded_key())?;
                issuer.decoded_key().clone()
            }
            None => opts.policy.key_from_spki(Use::Chain, spki.as_bytes())?,
        };
        let target = StatusTarget {
            issuer_name: cert.issuer_der(),
            serial: Cow::Owned(cert.serial_number()),
        };
        Ok(Self {
            target,
            authority: Authority {
                subject,
                spki,
                key: Cow::Owned(key),
                usage,
            },
        })
    }

    pub(crate) fn edge(
        cert: &'a CertFields<'_>,
        subject: NameRef<'a>,
        spki: SpkiRef<'a>,
        key: &'a AnyPublicKey,
        usage: KeyUsage,
    ) -> Self {
        Self {
            target: StatusTarget {
                serial: Cow::Borrowed(&cert.serial),
                issuer_name: cert.issuer_der(),
            },
            authority: Authority {
                subject,
                spki,
                key: Cow::Borrowed(key),
                usage,
            },
        }
    }

    pub(crate) fn evaluate<'r, T, E: SignerFailure>(
        &self,
        response: &'r OcspResponse,
        opts: &OcspCheckOptions<'_>,
        mut judge: impl FnMut(CandidateSigner<'r>) -> Result<T, E>,
    ) -> Result<(T, OcspCertStatus), E> {
        let authority = &self.authority;
        let names = [authority.subject, self.target.issuer_name];
        let mut failure = E::from(OcspCheckError::ResponderId);
        for signer in response.signers(&names, authority.spki)? {
            // Usage belongs to this certificate, even on a cache hit by key.
            let result = issuer_usage(&authority.key, authority.usage, signer)
                .map_err(E::from)
                .and_then(|()| judge(signer));
            let error = match result {
                Ok(verified) => {
                    let status = response.checked_status(
                        &self.target.serial,
                        self.target.issuer_name,
                        authority.spki,
                        opts,
                    )?;
                    // A revocation is final. What has no part in it must not hide it from
                    // a caller who passes over a response that he cannot use.
                    if matches!(status, OcspCertStatus::Revoked { .. }) {
                        return Ok((verified, status));
                    }
                    response
                        .check_extensions()
                        .map_err(OcspCheckError::Extension)?;
                    match signer.fault() {
                        None => return Ok((verified, status)),
                        Some(fault) => E::from(OcspCheckError::from(fault)),
                    }
                }
                Err(error) => error,
            };
            match error.kind() {
                Failure::Exhausted => return Err(error),
                _ if matches!(failure.kind(), Failure::Responder) => {}
                _ => failure = error,
            }
        }
        Err(failure)
    }
}

/// Whether `signer`, one of [`OcspResponse::signers`], signed the response: the
/// issuer itself, or a responder it certified for that, whose
/// certificate is returned as it was read. Both the `BasicOCSPResponse` signature and the
/// responder certificate's are gated by the policy. `charge` is asked
/// before each signature check, and what it says ends the matter.
///
/// What the relying party thinks of the responder beyond that, its
/// distrust and its revocation, is still to be asked.
pub(crate) fn authenticate<'r, E: From<OcspCheckError>>(
    response: &OcspResponse,
    signer: CandidateSigner<'r>,
    authority: &Authority<'_>,
    opts: &OcspCheckOptions<'_>,
    mut charge: impl FnMut() -> Result<(), E>,
) -> Result<Option<&'r Certificate>, E> {
    let policy = opts.policy;
    let issuer_key = authority.key.as_ref();
    // The response owns its signed envelope. Ask the same policy about
    // its exact algorithm and key before debiting the verification.
    let verify_response =
        |key: &AnyPublicKey, charge: &mut dyn FnMut() -> Result<(), E>| -> Result<(), E> {
            policy
                .check_chain_signature(key, &response.signature_algorithm())
                .map_err(crate::x509::AdmissionFailure::Policy)
                .map_err(Unverified::from)
                .map_err(OcspCheckError::from)?;
            charge()?;
            response
                .verify_signature_with_policy(key, policy)
                .map_err(OcspCheckError::from)?;
            Ok(())
        };
    let CandidateSigner::Delegate(embedded) = signer else {
        verify_response(issuer_key, &mut charge)?;
        return Ok(None);
    };
    let responder = embedded.checked(opts.now)?;
    check_responder(responder, authority.subject)?;
    // The responder cert chains back to the issuer (single hop - RFC 6960
    // §4.2.2.2 requires the delegation come from the same CA that issued
    // the certificate the response covers). Gate the responder cert's own
    // signatureAlgorithm through `policy` before verifying it.
    let admitted = responder
        .input()
        .admit(issuer_key, policy)
        .map_err(OcspCheckError::from)?;
    charge()?;
    admitted
        .verify()
        .map_err(OcspCheckError::ResponderSignature)?;
    verify_response(responder.decoded_key(), &mut charge)?;
    Ok(Some(responder))
}

// An ML-DSA signature authorizing a responder is a certificate signature.
// A response signed by the issuer itself has the responder's usage instead.
fn issuer_usage(
    key: &AnyPublicKey,
    usage: KeyUsage,
    signer: CandidateSigner<'_>,
) -> Result<(), OcspCheckError> {
    let role = match signer {
        CandidateSigner::Delegate(_) => CaRole::Intermediate,
        CandidateSigner::Issuer => CaRole::OcspResponder,
    };
    let permitted =
        !needs_usage(key) || (usage.forbidden_for(key).is_none() && role.permits_usage(usage));
    if permitted {
        Ok(())
    } else {
        Err(OcspCheckError::ResponderKeyUsage)
    }
}

impl CandidateSigner<'_> {
    /// Why the certificate of a responder that may revoke cannot vouch for anybody.
    fn fault(self) -> Option<crate::x509::Error> {
        match self {
            Self::Issuer => None,
            Self::Delegate(embedded) => embedded.cert.as_ref().ok()?.fault,
        }
    }
}

impl<'a> Embedded<'a> {
    pub(crate) fn checked(self, now: &Time) -> Result<&'a Certificate, OcspCheckError> {
        let responder = self.cert.as_ref().map_err(|e| match e {
            crate::x509::cert::AdmissionError::Forbidden(_) => OcspCheckError::ResponderKeyUsage,
            _ => OcspCheckError::from(e.x509()),
        })?;
        check_responder_fields(&responder.cert, now)?;
        Ok(&responder.cert)
    }
}

/// A serial number of zero is among the faults of [`CandidateSigner::fault`]: it takes nothing
/// from the authority to revoke.
fn check_responder_fields(cert: &Certificate, now: &Time) -> Result<(), OcspCheckError> {
    CaRole::OcspResponder
        .check_critical(cert.critical())
        .map_err(OcspCheckError::ResponderCriticalExtension)?;
    cert.validity()
        .check(now)
        .map_err(|_| OcspCheckError::ResponderValidity)
}

/// Whether a certificate has what a delegated responder of the CA named
/// `issuer_name_der` needs, its signature aside.
fn check_responder(
    responder: &Certificate,
    issuer_name_der: NameRef<'_>,
) -> Result<(), OcspCheckError> {
    // RFC 5280 §4.2.1.12 allows digitalSignature or nonRepudiation.
    let role = CaRole::OcspResponder;
    if responder.issuer_der() != issuer_name_der {
        return Err(OcspCheckError::ResponderIssuer);
    }
    let usage = responder.key_usage();
    if !role.permits_usage(usage) {
        return Err(OcspCheckError::ResponderKeyUsage);
    }
    // A delegated responder may sign status responses. Its
    // basicConstraints and keyUsage must permit the responder role.
    if !role.permits(responder.ca_status(), usage) {
        return Err(OcspCheckError::ResponderCa);
    }
    if !role.permits_eku(&responder.extended_key_usages(), &KeyPurpose::OCSP_SIGNING) {
        return Err(OcspCheckError::ResponderPurpose);
    }
    Ok(())
}

impl OcspResponse {
    /// The status of a certificate once the response's signer is authenticated:
    /// the rows about it, their freshness and the request binding.
    /// `issuer_name_der` is the name the certificate gives its issuer, which is
    /// what a `CertID` hashes (RFC 6960 §4.1.1).
    ///
    /// Several rows can be about one certificate, under different hashes for
    /// instance, and all of them count, in whatever order: a current revocation
    /// wins, then a row that is not current, then an unknown status.
    pub(crate) fn checked_status(
        &self,
        serial: &SerialNumber,
        issuer_name_der: NameRef<'_>,
        issuer_spki_der: SpkiRef<'_>,
        opts: &OcspCheckOptions<'_>,
    ) -> Result<OcspCertStatus, OcspCheckError> {
        fn weight(status: &Result<OcspCertStatus, OcspCheckError>) -> u8 {
            match status {
                Ok(OcspCertStatus::Good) => 0,
                Ok(OcspCertStatus::Unknown) => 1,
                Err(_) => 2,
                Ok(OcspCertStatus::Revoked { .. }) => 3,
            }
        }
        let status = self
            .rows_about(Target {
                serial: serial.clone(),
                issuer: issuer_name_der,
                key: KeyBits(issuer_spki_der.key_bits()),
            })
            .map(|row| {
                let window = (&row.this_update, row.next_update.as_ref());
                check_current(window, opts.max_age, opts.now).map(|()| row.status.clone())
            })
            .reduce(|kept, next| {
                if weight(&next) > weight(&kept) {
                    next
                } else {
                    kept
                }
            })
            .ok_or(OcspCheckError::NoMatchingResponse)??;

        // Optional nonce binding (RFC 6960 §4.4.1). When the caller set a
        //    nonce via `OcspCheckOptions::with_nonce`, the response MUST echo
        //    it byte-for-byte: a missing nonce is as much a replay-window hole
        //    as a mismatched one (the responder can ignore the request nonce
        //    and return a fresh-looking cached staple), so both fail closed.
        if let Some(expected_nonce) = opts.nonce {
            match self.nonce().map_err(OcspCheckError::InvalidNonce)? {
                Some(got) if got == expected_nonce.0 => {}
                Some(_) => return Err(OcspCheckError::NonceMismatch),
                None => return Err(OcspCheckError::NonceMissing),
            }
        }

        Ok(status)
    }
}
/// Whether a row speaks about the time of the check, by its `thisUpdate` and
/// `nextUpdate`.
///
/// RFC 6960 §3.2 requires a stated nextUpdate to be later than now. The
/// caller's max_age supplies an inclusive ceiling only when the response omits
/// nextUpdate. Dates are validated during decoding. Pre-epoch dates are refused
/// here: no responder is that old.
pub(crate) fn check_current(
    (this_update, next_update): (&Time, Option<&Time>),
    max_age: MissingNextUpdate,
    now: &Time,
) -> Result<(), OcspCheckError> {
    for time in [Some(now), Some(this_update), next_update] {
        if time.is_some_and(|time| time.unix_second() < UnixSecond::EPOCH) {
            return Err(OcspCheckError::InvalidTime);
        }
    }
    Window::ocsp(this_update, next_update, max_age)
        .check(now)
        .map_err(|bound| match bound {
            crate::x509::ValidityError::NotYetValid => OcspCheckError::FutureThisUpdate,
            crate::x509::ValidityError::Expired if next_update.is_some() => OcspCheckError::Stale,
            crate::x509::ValidityError::Expired => OcspCheckError::MaxAgeExceeded,
        })
}

/// Issuance has no relying-party algorithm policy. It shares the responder
/// profile and requires proof of direct delegation under this exact key.
pub(crate) fn authorize_response(
    ca: &Certificate,
    delegate: Option<&Certificate>,
    now: &Time,
) -> Result<(), OcspCheckError> {
    if let Some(cert) = delegate {
        if !cert.serial_number().is_positive() {
            return Err(crate::x509::cert::AdmissionError::Serial.x509().into());
        }
        check_responder_fields(cert, now)?;
        check_responder(cert, ca.subject_der())?;
        cert.verify_signature_with(ca.decoded_key())
            .map_err(OcspCheckError::ResponderSignature)
    } else if CaRole::OcspResponder.permits_usage(ca.key_usage()) {
        Ok(())
    } else {
        Err(OcspCheckError::ResponderKeyUsage)
    }
}

#[derive(Clone, Copy)]
pub(crate) enum CandidateSigner<'a> {
    Issuer,
    Delegate(Embedded<'a>),
}

impl OcspResponse {
    /// Who may have signed the response by what it says itself (RFC 6960
    /// §4.2.2.3): the issuer and then whoever it brought along. Each
    /// of `issuer_names` is a name of the issuer. The key that the hash of a
    /// `byKey` is compared with is the one in `issuer_spki_der`, as it is spelled
    /// there.
    fn signers(
        &self,
        issuer_names: &[NameRef<'_>],
        issuer_spki_der: SpkiRef<'_>,
    ) -> Result<Vec<CandidateSigner<'_>>, OcspCheckError> {
        let bits = issuer_spki_der.key_bits();
        let issuer = issuer_names
            .iter()
            .any(|name| self.names(*name, KeyBits(bits)));
        let signers: Vec<_> = issuer
            .then_some(CandidateSigner::Issuer)
            .into_iter()
            .chain(
                self.named(issuer)
                    .map_err(|(i, e)| OcspCheckError::Embedded(i, e))?
                    .into_iter()
                    .map(CandidateSigner::Delegate),
            )
            .collect();
        if signers.is_empty() {
            return Err(OcspCheckError::ResponderId);
        }
        Ok(signers)
    }
}

#[cfg(test)]
mod tests;
