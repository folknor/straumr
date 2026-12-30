//! Authenticate OCSP signers and evaluate a response for one certificate.
use super::{
    Embedded, KeyBits, MissingNextUpdate, OcspHash, OcspSingleResponse, ResponderId, Target,
    Window, sha1,
};
use crate::signature_registry::{SignaturePolicy, Use};
use crate::tls::pki::profile::CaRole;
use crate::x509::{
    Certificate, KeyPurpose, KeyUsage, NameRef, SerialNumber, SpkiRef, Time, VerifiedStaple,
    cert::CertFields,
    ocsp::{
        CandidateSigner, OcspCertStatus, OcspCheckError, OcspCheckOptions, OcspResponse, OcspSigner,
    },
};
use alloc::{borrow::Cow, vec::Vec};
use straumr_crypto::keys::AnyPublicKey;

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
    ) -> Result<OcspCertStatus, OcspCheckError> {
        let policy = SignaturePolicy::modern();
        self.check_for_cert_with_options(leaf, issuer, &OcspCheckOptions::new(&policy, now))
    }

    /// End-to-end validation of a stapled OCSP response. Combines the
    /// signature verification, freshness check, and `(leaf, issuer)`
    /// match into a single call returning the asserted `CertStatus`.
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
    /// For classical issuers the caller establishes the issuer's key usage.
    pub fn check_for_cert_with_options(
        &self,
        leaf: &Certificate,
        issuer: &Certificate,
        opts: &OcspCheckOptions<'_>,
    ) -> Result<OcspCertStatus, OcspCheckError> {
        let pair = Pair::of(
            leaf,
            issuer.subject_der(),
            issuer.spki_der(),
            opts,
            Some(issuer),
        )?;
        Ok(self.check_with_allowance(&pair, opts)?.into_status())
    }

    /// [`check_for_cert_with_options`](Self::check_for_cert_with_options)
    /// for an issuer known only by its identity rather than a full
    /// certificate: `issuer_name_der` is the issuer's subject `Name` (full
    /// DER TLV) and `issuer_spki_der` its `SubjectPublicKeyInfo` (full DER
    /// TLV), both byte-exact as encoded in the issuing certificate.
    ///
    /// The caller must establish the issuer's key usage independently.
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
        opts: &OcspCheckOptions<'_>,
    ) -> Result<VerifiedStaple, OcspCheckError> {
        let pair = Pair::of(leaf, issuer_name_der, issuer_spki_der, opts, None)?;
        self.check_with_allowance(&pair, opts)
    }

    /// A check by itself, with all that may be spent on one.
    fn check_with_allowance(
        &self,
        pair: &Pair<'_>,
        opts: &OcspCheckOptions<'_>,
    ) -> Result<VerifiedStaple, OcspCheckError> {
        let mut budget = crate::x509::SignatureBudget::new();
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
    ) -> Result<OcspCertStatus, OcspCheckError> {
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
    usage: Usage,
}

#[derive(Clone, Copy)]
enum Usage {
    Established,
    Certificate(KeyUsage),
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

impl<'a> Pair<'a> {
    #[cfg(all(feature = "system-trust", any(windows, target_os = "macos", test)))]
    pub(crate) fn issuer_digest(&self) -> crate::SpkiSha256 {
        self.authority.spki.fingerprint()
    }

    fn of(
        cert: &'a Certificate,
        subject: NameRef<'a>,
        spki: SpkiRef<'a>,
        opts: &OcspCheckOptions<'_>,
        issuer: Option<&Certificate>,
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
        let usage = match issuer {
            Some(issuer) if needs_usage(&key) => Usage::Certificate(issuer.key_usage()),
            _ => Usage::Established,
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

    #[cfg(all(feature = "system-trust", any(windows, target_os = "macos", test)))]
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
            Usage::Certificate(usage()?)
        } else {
            Usage::Established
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
                usage: Usage::Certificate(usage),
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
    let CandidateSigner::Delegate(embedded) = signer else {
        charge()?;
        response.verify_signature_with_policy(issuer_key, policy)?;
        return Ok(None);
    };
    let responder = embedded.checked(opts.now)?;
    check_responder(responder, authority.subject)?;
    // The responder cert chains back to the issuer (single hop - RFC 6960
    // §4.2.2.2 requires the delegation come from the same CA that issued
    // the certificate the response covers). Gate the responder cert's own
    // signatureAlgorithm through `policy` before verifying it.
    charge()?;
    responder
        .input()
        .admit(issuer_key, policy)
        .map_err(OcspCheckError::from)?
        .verify()
        .map_err(OcspCheckError::ResponderSignature)?;
    charge()?;
    response.verify_signature_with_policy(responder.decoded_key(), policy)?;
    Ok(Some(responder))
}

// An ML-DSA signature authorizing a responder is a certificate signature.
// A response signed by the issuer itself has the responder's usage instead.
fn issuer_usage(
    key: &AnyPublicKey,
    usage: Usage,
    signer: CandidateSigner<'_>,
) -> Result<(), OcspCheckError> {
    let Usage::Certificate(usage) = usage else {
        return Ok(());
    };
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
        responder.cert.check_responder_fields(now)?;
        Ok(&responder.cert)
    }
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
    if !responder.ca_status().permits(usage, role) {
        return Err(OcspCheckError::ResponderCa);
    }
    if !role.permits_eku(&responder.extended_key_usages(), &KeyPurpose::OCSP_SIGNING) {
        return Err(OcspCheckError::ResponderPurpose);
    }
    Ok(())
}

impl OcspResponse {
    /// Whether the response names whoever has this name and key as its signer.
    pub(super) fn names(&self, subject: NameRef<'_>, key_bits: KeyBits<&[u8]>) -> bool {
        match &self.responder {
            ResponderId::Name(name) => name.as_slice() == subject.as_bytes(),
            ResponderId::Key(hash) => hash.as_slice() == sha1(key_bits.0),
        }
    }

    /// The certificates in `BasicOCSPResponse.certs` that the response names as its
    /// signer. There can be more than one: a renewed one keeps its name, or its key. They
    /// come in any order, with others among them. Report the first unreadable candidate
    /// only when neither the issuer nor any readable certificate matches.
    pub(super) fn named(&self, issuer_matches: bool) -> Result<Vec<Embedded<'_>>, OcspCheckError> {
        if !issuer_matches
            && self.certs.is_empty()
            && let Some((index, error)) = self.unreadable
        {
            return Err(OcspCheckError::Embedded(index, error));
        }
        Ok(self
            .certs
            .iter()
            .map(|c| Embedded {
                index: c.index,
                cert: &c.cert,
            })
            .collect())
    }

    /// Who may have signed the response by what it says itself (RFC 6960
    /// §4.2.2.3): the issuer and then whoever it brought along. Each
    /// of `issuer_names` is a name of the issuer. The key that the hash of a
    /// `byKey` is compared with is the one in `issuer_spki_der`, as it is spelled
    /// there.
    pub(crate) fn signers(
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
                self.named(issuer)?
                    .into_iter()
                    .map(CandidateSigner::Delegate),
            )
            .collect();
        if signers.is_empty() {
            return Err(OcspCheckError::ResponderId);
        }
        Ok(signers)
    }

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

    /// Every `SingleResponse` about the certificate with this serial number,
    /// issuer `Name` TLV and issuer `subjectPublicKey` BIT STRING content, the
    /// inputs of an RFC 6960 §4.1.1 `CertID`.
    pub(super) fn rows_about<'r, 'q>(
        &'r self,
        target: Target<&'q [u8]>,
    ) -> impl Iterator<Item = &'r OcspSingleResponse> + use<'r, 'q> {
        // Rows mostly share an algorithm, so each pair is hashed once.
        let mut hashed = alloc::collections::BTreeMap::new();
        self.rows.iter().filter(move |row| {
            if row.id.serial != target.serial {
                return false;
            }
            // Unknown wire algorithms cannot match this certificate.
            let Some(hash) = OcspHash::from_oid(row.id.hash_alg_oid.as_oid()) else {
                return false;
            };
            let digests = hashed.entry(hash).or_insert_with(|| target.digests(hash));
            row.id.issuer_name_hash == digests.name && row.id.issuer_key_hash == digests.key
        })
    }
}

/// Whether a row speaks about the time of the check, by its `thisUpdate` and
/// `nextUpdate`.
///
/// RFC 6960 §3.2 requires a stated nextUpdate to be later than now. The
/// caller's max_age supplies an inclusive ceiling only when the response omits
/// nextUpdate. Dates are validated during decoding. Pre-epoch dates are refused
/// here since the age policy uses unsigned seconds.
pub(super) fn check_current(
    (this_update, next_update): (&Time, Option<&Time>),
    max_age: MissingNextUpdate,
    now: &Time,
) -> Result<(), OcspCheckError> {
    let seconds = |time: &Time| time.to_unix_checked().ok_or(OcspCheckError::InvalidTime);
    let now = seconds(now)?;
    let start = seconds(this_update)?;
    Window::ocsp(start, next_update.map(seconds).transpose()?, max_age)
        .check(&now)
        .map_err(|bound| match bound {
            crate::x509::ValidityError::NotYetValid => OcspCheckError::FutureThisUpdate,
            crate::x509::ValidityError::Expired if next_update.is_some() => OcspCheckError::Stale,
            crate::x509::ValidityError::Expired => OcspCheckError::MaxAgeExceeded,
        })
}
