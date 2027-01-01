//! What a certificate chain of our own shows of who signed it, worked out once for every
//! configuration that uses it.
//!
//! Hidden, since it is for straumr-tls, which adds the rules of the protocol for an identity.

use crate::IdentityIndex;
use crate::pki::profile::CertRole;
use crate::signature_registry::SignaturePolicy;
use crate::x509::cert::{AdmissionError, CertificateRef};
use crate::x509::{KeptAlgorithm, SignatureAlgorithmIdentifier};
use alloc::vec::Vec;
use straumr_crypto::keys::AnyPublicKey;

/// Admit a local OCSP staple before publishing it. Authentication of the
/// signer, freshness and the status of the certificate are for the recipient.
pub fn ocsp_staple(der: Vec<u8>) -> Result<Vec<u8>, crate::x509::OcspError> {
    let response = crate::x509::OcspResponse::from_der(der)?;
    response.check_extensions()?;
    Ok(response.into_der())
}

/// One certificate, as far as it can be read. What cannot is `None`: peers can know more
/// than this crate does.
#[derive(Clone)]
struct Link {
    algorithm: KeptAlgorithm,
    /// Without a floor for its size. That is for a policy to judge.
    key: AnyPublicKey,
    /// An issuer that verifiers accept as one.
    authority: bool,
    /// By its own key. The names alone do not say that: a certificate for the next key of an
    /// authority has the same two.
    self_signed: bool,
    /// The places of those whose key made the signature.
    signers: Vec<IdentityIndex>,
}

impl Link {
    /// Of the signature on it.
    fn algorithm(&self) -> SignatureAlgorithmIdentifier<'_> {
        self.algorithm.get()
    }
}

/// Reads each certificate of a chain of our own strictly, and keeps why one cannot be read.
/// Whoever makes an identity does this once and takes everything from it.
pub(crate) fn read_chain(chain: &[Vec<u8>]) -> Vec<Result<CertificateRef<'_>, AdmissionError>> {
    chain
        .iter()
        .map(|der| CertificateRef::with_positive_serial(der))
        .collect()
}

pub struct ShownChain(Vec<Option<Link>>);

impl ShownChain {
    /// What [`read_chain`] made of the chain, with every certificate in its place.
    pub(crate) fn of(
        certs: &[Result<CertificateRef<'_>, AdmissionError>],
    ) -> Result<Self, LocalError> {
        Self::with_limit(certs, crate::pki::limits::MAX_OWN_LINK_CHECKS)
    }

    fn with_limit(
        certs: &[Result<CertificateRef<'_>, AdmissionError>],
        maximum: usize,
    ) -> Result<Self, LocalError> {
        use alloc::collections::BTreeMap;
        let mut subjects = BTreeMap::<crate::x509::NameRef<'_>, Vec<IdentityIndex>>::new();
        let mut first = BTreeMap::new();
        for (at, cert) in certs.iter().enumerate() {
            let at = IdentityIndex(at);
            if let Ok(cert) = cert
                && *first.entry(cert.fields.der).or_insert(at) == at
            {
                subjects
                    .entry(cert.fields.subject_der())
                    .or_default()
                    .push(at);
            }
        }
        let mut links: Vec<Option<Link>> = Vec::with_capacity(certs.len());
        let mut remaining = maximum;
        for (at, cert) in certs.iter().enumerate() {
            let at = IdentityIndex(at);
            let Ok(cert) = cert else {
                links.push(None);
                continue;
            };
            let fields = &cert.fields;
            // Identical certificates have the same signers and authority.
            // Keep each position, checking only the first copy in either role.
            let original = first[fields.der];
            if at != original {
                links.push(links[original.0].clone());
                continue;
            }
            let mut signers = Vec::new();
            for &by in subjects.get(&fields.issuer_der()).into_iter().flatten() {
                remaining = remaining
                    .checked_sub(1)
                    .ok_or(LocalError::Links { maximum })?;
                if certs[by.0]
                    .as_ref()
                    .is_ok_and(|issuer| fields.verify_signature_with(&issuer.key).is_ok())
                {
                    signers.push(by);
                }
            }
            let issues = |role: CertRole| role.permits(fields.constraints.status, fields.usage);
            links.push(Some(Link {
                algorithm: fields.signed.algorithm().keep(),
                key: cert.key.clone(),
                authority: issues(CertRole::Intermediate) || issues(CertRole::Anchor),
                self_signed: signers.contains(&at),
                signers,
            }));
        }
        Ok(Self(links))
    }

    /// Such a signature vouches for nothing, and nobody relies on it.
    pub(crate) fn is_self_signed(&self, at: IdentityIndex) -> bool {
        self.link(at).is_some_and(|link| link.self_signed)
    }

    fn link(&self, at: IdentityIndex) -> Option<&Link> {
        self.0.get(at.0)?.as_ref()
    }

    /// The certificate whose signature `policy` forbids, if every path from the leaf comes to
    /// one.
    ///
    /// Only pairs of a certificate and its issuer are judged, and only if both are here. An
    /// issuer that is left out, or that this crate cannot read, says nothing: peers can have
    /// it, trust the certificate below it as itself, or know its algorithm. One that is no
    /// authority is no way out, since no verifier goes over it. A loop leads nowhere and is
    /// no way out either, but if nothing in it is forbidden, neither is the chain: that no
    /// verifier gets anywhere with it is not for a policy to say.
    pub fn forbidden_by(&self, policy: &SignaturePolicy) -> Option<IdentityIndex> {
        let mut forbidden = None;
        let mut paths = alloc::vec![IdentityIndex(0)];
        let mut visited = alloc::vec![false; self.0.len()];
        *visited.first_mut()? = true;
        let mut next = 0;
        while let Some(&at) = paths.get(next) {
            next += 1;
            let link = self.link(at)?;
            let mut issuers = link
                .signers
                .iter()
                .filter_map(|&by| Some((by, self.link(by).filter(|issuer| issuer.authority)?)))
                .peekable();
            if link.self_signed || issuers.peek().is_none() {
                return None;
            }
            for (by, issuer) in issuers {
                let verdict = policy.check_chain_signature(&issuer.key, &link.algorithm());
                if verdict.is_err() {
                    forbidden.get_or_insert(at);
                } else if !core::mem::replace(&mut visited[by.0], true) {
                    paths.push(by);
                }
            }
        }
        forbidden
    }

    /// Visit all possible signing authorities, including an unknown one when omitted.
    pub fn signatures<T>(
        &self,
        mut names: impl FnMut(
            &SignatureAlgorithmIdentifier<'_>,
            Option<&AnyPublicKey>,
        ) -> Option<Vec<T>>,
    ) -> Option<Vec<T>> {
        let mut needed = Vec::new();
        for link in &self.0 {
            let link = link.as_ref()?;
            if link.self_signed {
                continue;
            }
            // Disclose the chain only if the peer accepts every possible
            // authority form. A non-authority namesake cannot narrow the
            // conservative list used when the issuer was omitted.
            let mut known = false;
            for issuer in link
                .signers
                .iter()
                .filter_map(|&by| self.link(by))
                .filter(|issuer| issuer.authority)
            {
                known = true;
                needed.extend(names(&link.algorithm(), Some(&issuer.key))?);
            }
            if !known {
                needed.extend(names(&link.algorithm(), None)?);
            }
        }
        Some(needed)
    }
    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    pub fn fixture(chain: &[Vec<u8>]) -> Self {
        Self::of(&read_chain(chain)).unwrap()
    }
}
#[derive(Debug, PartialEq, Eq)]
pub enum LocalError {
    Links {
        maximum: usize,
    },
    Certificate {
        index: IdentityIndex,
        cause: crate::x509::Error,
    },
    WeakSignature {
        index: IdentityIndex,
    },
    KeyUsage,
    KeyMismatch,
}
pub struct LocalChain {
    pub shown: ShownChain,
    pub leaf: AnyPublicKey,
    pub validity: crate::x509::Validity,
    pub exclusion: Option<(IdentityIndex, bool)>,
}
use crate::x509::{KeyUsageBit, cert::certifies};
type Allowed = for<'a> fn(straumr_crypto::der::Oid<'a>) -> bool;
// Check the algorithm identifiers even for links that ShownChain cannot
// verify. An omitted issuer does not hide the algorithm of its signature.
fn eligible_member(
    allowed: Allowed,
    cert: &crate::x509::CertificateInspection,
) -> Result<bool, crate::x509::Error> {
    let signature = cert.signature_algorithm_oid()?;
    cert.issuer()?;
    cert.validity()?;
    cert.subject()?;
    let spki = straumr_crypto::keys::SubjectPublicKeyInfo::from_der(cert.spki_der()?.as_bytes())?;
    let subject = spki.algorithm().oid();
    Ok(allowed(signature) && allowed(subject))
}

impl LocalChain {
    pub fn check(
        chain: &crate::CertChain,
        public: Option<&AnyPublicKey>,
        allowed: Allowed,
    ) -> Result<Self, LocalError> {
        let unreadable = |index| move |cause| LocalError::Certificate { index, cause };
        let mut exclusion = None;
        // Inspect only failed reads. An unsupported issuer above the leaf
        // can still be sent if it passes the independent identity checks.
        let mut read = read_chain(chain.as_slice());
        let shown = ShownChain::of(&read)?;
        for (index, (der, strict)) in chain.as_slice().iter().zip(&read).enumerate() {
            let index = IdentityIndex(index);
            let (eligible, broken) = match strict {
                Ok(cert) => {
                    let eligible = allowed(cert.fields.signed.algorithm().oid())
                        && match &cert.key {
                            AnyPublicKey::MlDsa(key) => allowed(key.parameter_set().oid()),
                            AnyPublicKey::Rsa(_)
                            | AnyPublicKey::RsaPss(..)
                            | AnyPublicKey::Ecdsa(_)
                            | AnyPublicKey::X25519(_) => true,
                        };
                    (Ok(eligible), cert.fields.broken_hash.clone())
                }
                Err(error) => {
                    let certificate = crate::x509::CertificateInspection::from_der(der.clone())
                        .map_err(unreadable(index))?;
                    error
                        .clone()
                        .check_identity(&certificate)
                        .map_err(unreadable(index))?;
                    (
                        eligible_member(allowed, &certificate),
                        certificate.signed_with_broken_hash(),
                    )
                }
            };
            if exclusion.is_none() {
                exclusion = match eligible {
                    Ok(true) => None,
                    Ok(false) => Some((index, false)),
                    Err(_) => Some((index, true)),
                };
            }
            // An opt-in for legacy peer chains never authorizes sending a
            // broken signature ourselves. A root signing itself vouches
            // for no other certificate with that signature.
            if broken.map_err(unreadable(index))? && !shown.is_self_signed(index) {
                return Err(LocalError::WeakSignature { index });
            }
        }
        // There is a leaf. The others have been judged before it, whatever is wrong with it.
        let CertificateRef {
            key: leaf, fields, ..
        } = read
            .swap_remove(0)
            .map_err(|error| unreadable(IdentityIndex(0))(error.x509()))?;
        if !fields.usage.permits(KeyUsageBit::DigitalSignature) {
            return Err(LocalError::KeyUsage);
        }
        if public.is_some_and(|public| !certifies(&leaf, public)) {
            return Err(LocalError::KeyMismatch);
        }
        Ok(Self {
            validity: fields.validity,
            shown,
            leaf,
            exclusion,
        })
    }
}
#[cfg(feature = "test-support")]
#[doc(hidden)]
impl ShownChain {
    pub fn check_duplicate_budget(chain: &[Vec<u8>]) {
        let parsed = read_chain(chain);
        assert!(matches!(
            Self::with_limit(&parsed, 0),
            Err(LocalError::Links { maximum: 0 })
        ));
        let shown = Self::with_limit(&parsed, 1).unwrap();
        assert!(shown.is_self_signed(IdentityIndex(chain.len() - 1)));
    }
    pub fn pss_fixture(key: &straumr_crypto::rsa::RsaPublicKey, signers: Vec<usize>) -> Self {
        use alloc::vec;
        use straumr_crypto::{hash::HashId, keys::PssRestriction, rsa::PssParams};

        let link = |key, authority, self_signed, signers| {
            Some(Link {
                algorithm: SignatureAlgorithmIdentifier::rsa_pss(PssParams::for_hash(
                    HashId::Sha256,
                ))
                .keep(),
                key,
                authority,
                self_signed,
                signers,
            })
        };
        let restricted = || AnyPublicKey::RsaPss(key.clone(), PssRestriction::Unrestricted);
        ShownChain(vec![
            link(
                AnyPublicKey::Rsa(key.clone()),
                false,
                false,
                signers.into_iter().map(IdentityIndex).collect(),
            ),
            link(AnyPublicKey::Rsa(key.clone()), true, true, vec![]),
            link(restricted(), true, true, vec![]),
            link(restricted(), false, true, vec![]),
        ])
    }
}
