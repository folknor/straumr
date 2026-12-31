//! Who this end is: a certificate chain and what signs for its leaf.

use super::codec::SignatureScheme;
use super::config::ConfigError;
use super::crypto::SigKind;
use super::pki::StapledCrl;
use super::shown::{ShownChain, read_chain};
use super::signer::HandshakeSigner;
use super::{CertChain, ProtocolVersion};
use crate::signature_registry::{SignaturePolicy, Use, find_by_tls_scheme, in_tls12};
#[cfg(test)]
use crate::x509::Certificate;
#[cfg(test)]
use crate::x509::Fault;
use crate::x509::cert::{CertificateRef, certifies};
use crate::x509::{KeyUsageBit, OcspResponse};
use alloc::sync::Arc;
use alloc::vec::Vec;
use straumr_crypto::ec::EcdsaPrivateKey;
use straumr_crypto::keys::{AnyPrivateKey, AnyPublicKey};
use straumr_crypto::rsa::RsaPrivateKey;

/// A signing key for the local endpoint (server certificate signing, or
/// client mTLS signing).
///
/// This enum is held once per [`Identity`], so any variant-size disparity
/// `clippy::large_enum_variant` flags is a non-issue.
#[allow(clippy::large_enum_variant)]
#[derive(Clone)]
#[non_exhaustive]
pub enum SigningKey {
    /// RSA key; signs RSASSA-PSS under the scheme family the leaf
    /// certificate's SPKI calls for (RFC 8446 §4.2.3): `rsa_pss_rsae_*`
    /// when the leaf carries the key as `rsaEncryption`, `rsa_pss_pss_*`
    /// when as `id-RSASSA-PSS` (RFC 4055) - over the digest the SPKI's
    /// restriction names, preferring SHA-256 when unrestricted. TLS 1.2
    /// also supports PKCS#1 v1.5 for rsaEncryption.
    Rsa(RsaPrivateKey),
    /// ECDSA key; the scheme is chosen from the curve at sign time.
    Ecdsa(EcdsaPrivateKey),
    /// Pure ML-DSA in TLS 1.3, with the parameter set of the leaf.
    MlDsa(straumr_crypto::mldsa::PrivateKey),
    /// An **external** signing key: no key material is held in-process. When the
    /// handshake needs the `CertificateVerify` signature it suspends; the caller fetches the bytes via
    /// [`Connection::signature_request`](crate::tls::Connection::signature_request),
    /// signs them out-of-band (e.g. on a TPM/HSM, synchronously or `.await`ed),
    /// and resumes with
    /// [`Connection::provide_signature`](crate::tls::Connection::provide_signature).
    ///
    /// This is the low-level seam. For a transparent, key-agnostic experience -
    /// where the caller installs a [`HandshakeSigner`] and
    /// drives the handshake with [`Connection::drive`](crate::tls::Connection::drive),
    /// never hand-managing the signature - use [`Identity::with_signer`] instead.
    ///
    /// `schemes` lists the IANA `SignatureScheme` code points the external key
    /// can produce (RFC 8446 §4.2.3 - e.g. `0x0804` rsa_pss_rsae_sha256,
    /// `0x0809` rsa_pss_pss_sha256, `0x0403` ecdsa_secp256r1_sha256), most-preferred
    /// first. What does not fit the key of the leaf is dropped, so an RSA signer may
    /// list both PSS families. The endpoint signs with the first one that its policy
    /// permits and the peer offered. Without a match a server cannot sign and
    /// fails the handshake. A client sends an empty certificate list, so the
    /// handshake can still succeed if client authentication is optional.
    /// TLS 1.2 cannot wait for such a signature, so it is off with this key.
    External {
        /// IANA `SignatureScheme` code points the key can produce, preferred
        /// first.
        schemes: Vec<SignatureScheme>,
    },
    /// A brokered signature. Only Identity::with_signer binds the device and
    /// checks its declared key against the leaf.
    #[non_exhaustive]
    Device {
        schemes: Vec<SignatureScheme>,
        signer: Arc<dyn HandshakeSigner>,
    },
}

/// This identity needs a caller to supply its signatures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ManualSigner;
impl core::fmt::Display for ManualSigner {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("the identity needs a caller that signs, and there is none")
    }
}
impl core::error::Error for ManualSigner where Self: Send + Sync + 'static {}

/// What a driver must do when an engine suspends for a signature.
/// Never retain a local private key in the driver after engine teardown.
#[derive(Clone)]
pub(crate) enum Broker {
    Inline,
    Manual,
    Device(Arc<dyn HandshakeSigner>),
}
impl Broker {
    pub(crate) fn for_key(key: &SigningKey) -> Self {
        match key {
            SigningKey::Device { signer, .. } => Self::Device(Arc::clone(signer)),
            SigningKey::External { .. } => Self::Manual,
            SigningKey::Rsa(_) | SigningKey::Ecdsa(_) | SigningKey::MlDsa(_) => Self::Inline,
        }
    }
    pub(crate) fn automatic(&self) -> Result<(), ManualSigner> {
        match self {
            Self::Manual => Err(ManualSigner),
            Self::Inline | Self::Device(_) => Ok(()),
        }
    }
}

/// A private key intended for key agreement cannot sign a handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotSigningKey;
impl core::fmt::Display for NotSigningKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("a key of this kind cannot sign")
    }
}
impl core::error::Error for NotSigningKey where Self: Send + Sync + 'static {}
impl TryFrom<AnyPrivateKey> for SigningKey {
    type Error = NotSigningKey;
    fn try_from(key: AnyPrivateKey) -> Result<Self, Self::Error> {
        Ok(match key {
            AnyPrivateKey::Ecdsa(key) => Self::Ecdsa(key),
            AnyPrivateKey::Rsa(key) => Self::Rsa(key),
            AnyPrivateKey::MlDsa(key) => Self::MlDsa(key),
            AnyPrivateKey::X25519(_) => return Err(NotSigningKey),
        })
    }
}
/// Why a leaf, chain or signing source cannot form an identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IdentityError {
    /// The certificate list of the [`Identity`] is empty.
    ChainEmpty,
    /// Too many entries to parse as a local identity.
    Entries { count: usize, maximum: usize },
    /// Too many distinct candidate issuer links.
    Links { maximum: usize },
    /// The certificates of the [`Identity`] do not fit into a message.
    ChainTooLarge { size: usize, maximum: usize },
    /// A certificate of the [`Identity`], counted from the leaf at zero, cannot be read.
    /// For issuers this covers the signature identifier and the key usage
    /// of a recognized ML-DSA public key.
    Certificate {
        index: crate::tls::IdentityIndex,
        cause: crate::x509::Error,
    },
    /// This certificate of the [`Identity`] is signed with SHA-1, MD5 or something older, and
    /// not by itself. That it did is known only if this crate can check it, which of these it
    /// can for RSA with SHA-1 alone. A root can always be left out. A server may not send one to clients that do not ask for it (RFC 8446
    /// section 4.4.2.2), and nobody should accept it.
    WeakSignature { index: crate::tls::IdentityIndex },
    /// The leaf certificate of the [`Identity`] says what its key is for, and signing is not
    /// among it. Every handshake here is signed.
    KeyUsage,
    /// The public key that a [`HandshakeSigner`](crate::tls::HandshakeSigner)
    /// declares cannot be read.
    SignerKey(crate::x509::Error),
    /// The key of an [`Identity`], or the one that a
    /// [`HandshakeSigner`](crate::tls::HandshakeSigner) declares, is not the key that the leaf
    /// certificate certifies. Unchecked, only the *peer* would find out, as a signature
    /// that does not verify.
    KeyMismatch,
}
impl core::fmt::Display for IdentityError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let text = match self {
            IdentityError::Entries { count, maximum } => {
                return write!(f, "identity has {count} certificates, maximum {maximum}");
            }
            IdentityError::Links { maximum } => {
                return write!(f, "identity requires more than {maximum} issuer checks");
            }
            IdentityError::ChainEmpty => "the identity has no certificate",
            IdentityError::ChainTooLarge { size, maximum } => {
                return write!(
                    f,
                    "framed certificate list has {size} bytes, maximum {maximum}"
                );
            }
            IdentityError::Certificate { index, .. } => {
                return write!(f, "certificate {index} of the identity cannot be read");
            }
            IdentityError::WeakSignature { index } => {
                return write!(
                    f,
                    "certificate {index} of the identity is signed with a broken hash"
                );
            }
            IdentityError::KeyUsage => {
                "the leaf certificate of the identity does not permit its key to sign"
            }
            IdentityError::SignerKey(_) => "the public key of the handshake signer cannot be read",
            IdentityError::KeyMismatch => {
                "the signing key does not match the public key of the leaf certificate"
            }
        };
        f.write_str(text)
    }
}
impl core::error::Error for IdentityError
where
    Self: Send + Sync + 'static,
{
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Certificate { cause, .. } | Self::SignerKey(cause) => Some(cause),
            _ => None,
        }
    }
}
impl SigningKey {
    /// The public half of this key as an algorithm-agnostic [`AnyPublicKey`], or
    /// `None` for [`SigningKey::External`], which holds no key material in-process.
    pub fn public_key(&self) -> Option<AnyPublicKey> {
        use straumr_crypto::keys::SigningKeyRef;
        let local = match self {
            Self::Rsa(k) => SigningKeyRef::Rsa(k),
            Self::Ecdsa(k) => SigningKeyRef::Ecdsa(k),
            Self::MlDsa(k) => SigningKeyRef::MlDsa(k),
            Self::External { .. } | Self::Device { .. } => return None,
        };
        Some(local.public_key())
    }
}

/// A certificate chain and the key of its leaf, which go together.
///
/// Whether a policy lets it sign is for the `build` of a configuration to say. It is
/// held to what the policy permits the *peer* in a handshake: neither end can
/// authenticate with less than it asks for.
#[derive(Clone)]
pub struct Identity {
    validity: crate::x509::Validity,
    chain: CertChain,
    key: Arc<SigningKey>,
    /// The key of the leaf, with the restrictions that it has there.
    leaf: AnyPublicKey,
    shown: Arc<ShownChain>,
    /// The entire transmitted list must be eligible, even beyond a pin.
    tls12_exclusion: Option<IdentityExclusion>,
    /// Signs under this whatever anybody permits or asks for.
    #[cfg(test)]
    insists: Option<SignatureScheme>,
}

// Check the algorithm identifiers even for links that ShownChain cannot
// verify. An omitted issuer does not hide the algorithm of its signature.
fn chain_member_in_tls12(
    cert: &crate::x509::CertificateInspection,
) -> Result<bool, crate::x509::Error> {
    let signature = cert.signature_algorithm_oid()?;
    cert.issuer()?;
    cert.validity()?;
    cert.subject()?;
    let spki = straumr_crypto::keys::SubjectPublicKeyInfo::from_der(cert.spki_der()?.as_bytes())?;
    let subject = spki.algorithm().oid();
    Ok(in_tls12(signature) && in_tls12(subject))
}

/// Why none of the requested versions can use this identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdentityRefusal {
    Tls12(IdentityExclusion),
    Tls13(IdentityExclusion),
    Both {
        tls12: IdentityExclusion,
        tls13: IdentityExclusion,
    },
}
impl core::fmt::Display for IdentityRefusal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Tls12(reason) => write!(f, "TLS 1.2 {reason}"),
            Self::Tls13(reason) => write!(f, "TLS 1.3 {reason}"),
            Self::Both { tls12, tls13 } => write!(f, "TLS 1.2 {tls12}, TLS 1.3 {tls13}"),
        }
    }
}

/// Why a requested version cannot use this identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdentityExclusion {
    /// The signing mode is unavailable in this version.
    SigningMode,
    /// No signature scheme remains for the certified key.
    NoScheme,
    /// A known algorithm cannot be sent in this version.
    Chain {
        /// Zero-based position, leaf first.
        index: IdentityIndex,
    },
    /// A chain member did not supply readable eligibility evidence.
    Unreadable {
        /// Zero-based position, leaf first.
        index: IdentityIndex,
    },
}

impl core::fmt::Display for IdentityExclusion {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::SigningMode => f.write_str("cannot use this signing mode"),
            Self::NoScheme => f.write_str("has no permitted signature scheme"),
            Self::Chain { index } => write!(f, "cannot send certificate {index}"),
            Self::Unreadable { index } => {
                write!(f, "cannot establish eligibility of certificate {index}")
            }
        }
    }
}
impl Identity {
    pub(crate) fn exclusion(&self, version: ProtocolVersion) -> IdentityExclusion {
        if !self.key.supports_signing_version(version) {
            return IdentityExclusion::SigningMode;
        }
        if version == ProtocolVersion::TLSv1_2
            && let Some(reason) = self.tls12_exclusion
        {
            return reason;
        }
        IdentityExclusion::NoScheme
    }

    /// DER certificates, leaf first, and the key of the leaf.
    ///
    /// It checks that
    ///
    /// * there is a leaf ([`IdentityError::ChainEmpty`]) and all
    ///   certificates fit a message
    ///   ([`IdentityError::ChainTooLarge`]);
    /// * no entry is empty, every serial is positive, the leaf and every signature identifier can be
    ///   read, and ML-DSA subject keys carry no usage forbidden by RFC 9881
    ///   ([`IdentityError::Certificate`]);
    /// * the leaf lets its key sign, if it says what the key is for
    ///   ([`IdentityError::KeyUsage`]);
    /// * none is signed with SHA-1, MD5 or older
    ///   ([`IdentityError::WeakSignature`]). One that signed itself is exempt, as a root
    ///   at the end can be. A root that an older one signed is not, and can be left out;
    /// * `key` is that of the leaf ([`IdentityError::KeyMismatch`]). Differences
    ///   in encoding do not matter, as between `id-RSASSA-PSS` and `rsaEncryption`. A
    ///   [`SigningKey::External`] says nothing of its key, so there the first signature
    ///   shows it.
    ///
    /// Whether the policy permits the issuers in the chain is for `build` to say, see
    /// [`ConfigError::IdentityIssuerNotPermitted`]. A signature by an algorithm that this crate
    /// does not know is no fault.
    ///
    /// TLS 1.2 is disabled if a certificate uses an ML-DSA key or signature,
    /// or its subject algorithm identifier cannot be read.
    ///
    /// Local construction accepts at most 256 entries and 1024 candidate issuer checks.
    /// A peer can take less than fits a message. This crate reads 64 certificates, and
    /// in a message 128 KiB unless [more is
    /// configured](super::ClientConfigBuilder::max_certificate_message).
    pub fn new(chain: Vec<Vec<u8>>, key: SigningKey) -> Result<Self, IdentityError> {
        let public = key.public_key();
        Self::checked(chain, key, public.as_ref())
    }

    /// The same with a [`HandshakeSigner`], such as a device, that signs for the leaf.
    /// [`Connection::drive`](super::Connection::drive) asks it when it is time, so nobody
    /// has to handle the signature by hand. TLS 1.2 cannot wait for it and is off.
    ///
    /// If the signer tells its public key, with
    /// [`HandshakeSigner::public_key_spki`], that has to be the leaf's. An RSA key can always
    /// be told as `rsaEncryption`. One told as `id-RSASSA-PSS`, for such a leaf, has to have
    /// the same restrictions. One that cannot be read is [`IdentityError::SignerKey`].
    pub fn with_signer(
        chain: Vec<Vec<u8>>,
        signer: Arc<dyn HandshakeSigner>,
    ) -> Result<Self, IdentityError> {
        // Our own key: it is only compared, so its size does not matter here.
        let declared = signer
            .public_key_spki()
            .map(|spki| AnyPublicKey::parse_spki(&spki));
        let declared = declared
            .transpose()
            .map_err(|error| IdentityError::SignerKey(error.into()))?;
        let key = SigningKey::Device {
            schemes: signer.schemes(),
            signer,
        };
        Self::checked(chain, key, declared.as_ref())
    }

    fn checked(
        chain: Vec<Vec<u8>>,
        key: SigningKey,
        public: Option<&AnyPublicKey>,
    ) -> Result<Self, IdentityError> {
        let unreadable = |index| move |cause| IdentityError::Certificate { index, cause };
        let maximum = super::limits::MAX_OWN_CERTIFICATES;
        if chain.len() > maximum {
            return Err(IdentityError::Entries {
                count: chain.len(),
                maximum,
            });
        }
        // Reject empty entries before allocating or checking issuer links.
        if let Some(index) = chain.iter().position(Vec::is_empty) {
            return Err(unreadable(IdentityIndex(index))(
                straumr_crypto::der::Error::Truncated.into(),
            ));
        }
        // Each has three bytes of length, and two for its extensions in TLS 1.3.
        let size = chain.iter().map(|der| der.len().saturating_add(5));
        let size = size.fold(0, usize::saturating_add);
        let maximum = super::limits::MAX_OWN_CHAIN;
        if size > maximum {
            return Err(IdentityError::ChainTooLarge { size, maximum });
        }
        let chain = CertChain::new(chain).ok_or(IdentityError::ChainEmpty)?;

        let mut tls12_exclusion = None;
        // Inspect only failed reads. An unsupported issuer above the leaf
        // can still be sent if it passes the independent identity checks.
        let mut read = read_chain(chain.as_slice());
        let shown = ShownChain::of(&read)?;
        for (index, (der, strict)) in chain.as_slice().iter().zip(&read).enumerate() {
            let index = IdentityIndex(index);
            let (eligible, broken) = match strict {
                Ok(cert) => {
                    let allowed = in_tls12(cert.fields.signed.algorithm().oid())
                        && match &cert.key {
                            AnyPublicKey::MlDsa(key) => in_tls12(key.parameter_set().oid()),
                            AnyPublicKey::Rsa(_)
                            | AnyPublicKey::RsaPss(..)
                            | AnyPublicKey::Ecdsa(_)
                            | AnyPublicKey::X25519(_) => true,
                        };
                    (Ok(allowed), cert.fields.broken_hash)
                }
                Err(error) => {
                    let certificate = crate::x509::CertificateInspection::from_der(der.clone())
                        .map_err(unreadable(index))?;
                    error
                        .check_identity(&certificate)
                        .map_err(unreadable(index))?;
                    (
                        chain_member_in_tls12(&certificate),
                        certificate.signed_with_broken_hash(),
                    )
                }
            };
            if tls12_exclusion.is_none() {
                tls12_exclusion = match eligible {
                    Ok(true) => None,
                    Ok(false) => Some(IdentityExclusion::Chain { index }),
                    Err(_) => Some(IdentityExclusion::Unreadable { index }),
                };
            }
            if broken.map_err(unreadable(index))? && !shown.is_self_signed(index) {
                return Err(IdentityError::WeakSignature { index });
            }
        }
        // There is a leaf. The others have been judged before it, whatever is wrong with it.
        let CertificateRef {
            key: leaf, fields, ..
        } = read
            .swap_remove(0)
            .map_err(|error| unreadable(IdentityIndex(0))(error.x509()))?;
        if !fields.usage.permits(KeyUsageBit::DigitalSignature) {
            return Err(IdentityError::KeyUsage);
        }
        if public.is_some_and(|public| !certifies(&leaf, public)) {
            return Err(IdentityError::KeyMismatch);
        }
        // Retain only usable codes, once each, in the device's preference order.
        // Rebuild the vector so a long caller list does not set its capacity.
        let mut key = key;
        match &mut key {
            SigningKey::External { schemes } | SigningKey::Device { schemes, .. } => {
                let mut usable = Vec::new();
                for &scheme in schemes.iter() {
                    if !usable.contains(&scheme)
                        && find_by_tls_scheme(ProtocolVersion::TLSv1_3, Use::Handshake, scheme)
                            .and_then(|id| id.with_key(&leaf))
                            .is_some()
                    {
                        usable.push(scheme);
                    }
                }
                *schemes = usable;
            }
            SigningKey::Rsa(_) | SigningKey::Ecdsa(_) | SigningKey::MlDsa(_) => {}
        };
        Ok(Self {
            validity: fields.validity,
            chain,
            key: Arc::new(key),
            leaf,
            shown: Arc::new(shown),
            tls12_exclusion,
            #[cfg(test)]
            insists: None,
        })
    }

    #[cfg(test)]
    fn test_validity(chain: &[Vec<u8>]) -> crate::x509::Validity {
        use crate::x509::{Time, Validity};
        Certificate::from_der(chain[0].clone())
            .map(|cert| cert.validity())
            .unwrap_or_else(|_| Validity::new(Time::from_unix(0), Time::from_unix(0)).unwrap())
    }

    /// The leaf's validity as read when this identity was checked. The owner
    /// can compare this with its clock even if a peer never asks for a certificate.
    pub fn validity(&self) -> &crate::x509::Validity {
        &self.validity
    }

    /// The certificates, leaf first.
    pub fn chain(&self) -> &CertChain {
        &self.chain
    }

    /// Whether a handshake may have to wait for a signature outside this
    /// process. A manual [`SigningKey::External`] always counts. A
    /// [`HandshakeSigner`] counts unless it [declares itself local](HandshakeSigner::is_local).
    /// This declaration informs the application. Drivers handle pending
    /// signatures regardless of locality.
    /// Either kind of signer installed with [`Self::with_signer`] requires TLS 1.3.
    pub fn is_external(&self) -> bool {
        match self.key.as_ref() {
            SigningKey::Device { signer, .. } => !signer.is_local(),
            SigningKey::External { .. } => true,
            SigningKey::Rsa(_) | SigningKey::Ecdsa(_) | SigningKey::MlDsa(_) => false,
        }
    }

    pub(crate) fn key(&self) -> &Arc<SigningKey> {
        &self.key
    }

    pub(crate) fn shown(&self) -> &ShownChain {
        &self.shown
    }

    #[cfg(not(test))]
    pub(crate) fn leaf_key(&self) -> &AnyPublicKey {
        &self.leaf
    }

    #[cfg(test)]
    /// The key that a peer checks the handshake with. `None` for one that means to be
    /// caught.
    pub(crate) fn leaf_key(&self) -> Option<&AnyPublicKey> {
        #[cfg(test)]
        if self.insists.is_some() {
            return None;
        }
        Some(&self.leaf)
    }

    /// The certificate whose issuer, as the chain shows it, `policy` does not permit. Neither
    /// end can authenticate with less than it asks for.
    pub(crate) fn forbidden_issuer(&self, policy: &SignaturePolicy) -> Option<IdentityIndex> {
        #[cfg(test)]
        if self.insists.is_some() {
            return None;
        }
        self.shown.forbidden_by(policy)
    }

    /// The suites of TLS 1.2 that the leaf goes with.
    pub(crate) fn sig_kind(&self) -> Option<SigKind> {
        SigKind::of(&self.leaf)
    }

    /// What this identity can sign a handshake of `version` with and `policy` permits, in
    /// the order of the key. The real key decides, as it does where the peer checks the
    /// signature: a scheme alone says nothing of sizes, and in TLS 1.2 not which curve.
    pub(crate) fn schemes(
        &self,
        version: ProtocolVersion,
        policy: &SignaturePolicy,
    ) -> Vec<SignatureScheme> {
        #[cfg(test)]
        if let Some(scheme) = self.insists {
            return if version == ProtocolVersion::TLSv1_3 {
                alloc::vec![scheme]
            } else {
                Vec::new()
            };
        }
        if version == ProtocolVersion::TLSv1_2 && self.tls12_exclusion.is_some() {
            return Vec::new();
        }
        // Intrinsic preferences first. The registry binds each operation to the
        // checked leaf, including its RSA family and PSS restrictions.
        self.key.schemes(version, &self.leaf, policy)
    }

    /// An identity whose leaf is somebody else's or no certificate at all, to see what
    /// the peer makes of it.
    #[cfg(test)]
    pub(crate) fn unchecked(chain: Vec<Vec<u8>>, key: SigningKey) -> Self {
        Self {
            // Test fixtures may deliberately present an unreadable leaf.
            validity: Self::test_validity(&chain),
            shown: Arc::new(ShownChain::of(&read_chain(&chain)).unwrap()),
            tls12_exclusion: None,
            chain: CertChain::new(chain).unwrap(),
            leaf: key.public_key().unwrap(),
            key: Arc::new(key),
            insists: None,
        }
    }

    /// One that shows `chain`, whatever that is, and says in TLS 1.3 that it signs under
    /// `scheme`, whatever the peer offered. The bytes come from `signer`.
    #[cfg(test)]
    pub(crate) fn hostile(
        chain: Vec<Vec<u8>>,
        scheme: SignatureScheme,
        signer: Arc<dyn HandshakeSigner>,
    ) -> Self {
        let leaf = crate::test_util::p384_key(b"hostile").public_key();
        Self {
            // Test fixtures may deliberately present an unreadable leaf.
            validity: Self::test_validity(&chain),
            shown: Arc::new(ShownChain::of(&read_chain(&chain)).unwrap()),
            tls12_exclusion: None,
            chain: CertChain::new(chain).unwrap(),
            key: Arc::new(SigningKey::Device {
                schemes: alloc::vec![scheme],
                signer,
            }),
            leaf: AnyPublicKey::Ecdsa(leaf),
            insists: Some(scheme),
        }
    }

    #[cfg(test)]
    pub(crate) fn insists(&self) -> bool {
        self.insists.is_some()
    }
}

/// Who a server is, with what it staples to its certificate for clients that ask. The two
/// go together, so a server that takes another one drops the staples of the one before.
///
/// An [`Identity`] is one that staples nothing. To renew one staple change a copy of the whole,
/// which keeps the other. What [`identity`](Self::identity) gives has neither.
///
/// ```no_run
/// use straumr_tls::tls::{ConfigError, ServerConfig};
/// fn renew(server: &ServerConfig, response: Vec<u8>) -> Result<ServerConfig, ConfigError> {
///     let own = server.identity().clone().stapled_ocsp_response(response)?;
///     server.to_builder().identity(own).build()
/// }
/// ```
#[derive(Clone)]
pub struct ServerIdentity {
    identity: Identity,
    pub(super) ocsp_response: Option<Arc<[u8]>>,
    pub(super) crl: Option<Arc<[u8]>>,
}

impl From<Identity> for ServerIdentity {
    fn from(identity: Identity) -> Self {
        Self::new(identity)
    }
}

impl ServerIdentity {
    /// With nothing stapled.
    pub fn new(identity: Identity) -> Self {
        Self {
            identity,
            ocsp_response: None,
            crl: None,
        }
    }

    /// DER bytes of an OCSP response to staple to
    /// the leaf cert (RFC 6066 §8). The server only emits it when the
    /// client opted in by sending `status_request` in its ClientHello.
    ///
    /// One that is too large for any version of TLS is [`ConfigError::StatusTooLarge`],
    /// whatever it says. A responder error or any other failure of
    /// [`OcspResponse::from_der`] or [`OcspResponse::check_extensions`] gives
    /// [`ConfigError::StapledOcsp`]. The client still checks
    /// the signature, dates and status for the leaf. TLS 1.3 has less room, which is for the
    /// `build` of the server to say.
    pub fn stapled_ocsp_response(mut self, der: Vec<u8>) -> Result<Self, ConfigError> {
        // Size first: it bounds what is parsed.
        super::codec::extension::check_status(&der)?;
        let response = OcspResponse::from_der(der).map_err(ConfigError::StapledOcsp)?;
        response
            .check_extensions()
            .map_err(ConfigError::StapledOcsp)?;
        self.ocsp_response = Some(response.into_der().into());
        Ok(self)
    }

    // Exercise the message length limits independently of the OCSP encoding.
    #[cfg(test)]
    pub(super) fn with_ocsp_size(mut self, size: usize) -> Self {
        let der = alloc::vec![0; size];
        super::codec::extension::check_status(&der).unwrap();
        self.ocsp_response = Some(der.into());
        self
    }

    /// DER bytes of a CRL to staple to the leaf certificate in TLS 1.3, for
    /// clients that [ask for one](super::ClientConfigBuilder::request_stapled_crl). A server
    /// for TLS 1.2 alone does not send it.
    ///
    /// This refuses a CRL that does not fit the message, that [`CrlStore::add_der`](super::CrlStore::add_der) refuses
    /// or that has no `nextUpdate`. Whether it fits together with an OCSP response is for the
    /// `build` of the server to say. Whether clients can use it (its
    /// issuer, its dates, its signature) is not checked. A client that
    /// cannot, and has no other usable CRL of that issuer, refuses the
    /// certificates the issuer signed.
    pub fn stapled_crl(mut self, der: Vec<u8>) -> Result<Self, ConfigError> {
        // Size first: it bounds what is parsed.
        super::codec::extension::check_staples(None, Some(&der))?;
        StapledCrl::check_for_server(&der)?;
        self.crl = Some(der.into());
        Ok(self)
    }

    /// The certificate chain and its key.
    pub fn identity(&self) -> &Identity {
        &self.identity
    }

    /// Removes only the stapled OCSP response.
    #[must_use]
    pub fn without_ocsp_response(mut self) -> Self {
        self.ocsp_response = None;
        self
    }

    /// DER of the stapled OCSP response, if present.
    pub fn ocsp_response(&self) -> Option<&[u8]> {
        self.ocsp_response.as_deref()
    }

    /// Removes only the stapled CRL.
    #[must_use]
    pub fn without_crl(mut self) -> Self {
        self.crl = None;
        self
    }

    /// DER of the stapled CRL, if present.
    pub fn crl(&self) -> Option<&[u8]> {
        self.crl.as_deref()
    }

    /// Staples whatever it is given, for tests of clients.
    #[cfg(test)]
    pub(crate) fn staple_unchecked(&mut self, crl: Option<Vec<u8>>) {
        self.crl = crl.map(Arc::from);
    }
}

/// Zero-based position in the configured local identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IdentityIndex(pub usize);
impl core::fmt::Display for IdentityIndex {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.0.fmt(f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::p384_key;
    use crate::tls::{Error, LocalSigner, SignOp};
    use crate::x509::cert::build_tbs_raw;
    use crate::x509::{CertSigner, DistinguishedName, Extension, Time, Validity};
    use ProtocolVersion::{TLSv1_2, TLSv1_3};
    use alloc::vec;
    use straumr_base::entropy::EntropySource;
    use straumr_crypto::der::{algorithm_identifier, encode_bit_string, encode_sequence};
    use straumr_crypto::ec::CurveId;

    fn leaf_of(signer: &CertSigner<'_>) -> Vec<u8> {
        let validity = crate::test_dates::validity();
        let name = DistinguishedName::common_name("id.example");
        Certificate::fixture_self_hosts(
            signer,
            &name,
            &validity,
            1,
            crate::x509::DeclaredRole::EndEntity,
            &["id.example"],
        )
        .unwrap()
        .to_der()
        .to_vec()
    }

    #[test]
    fn an_external_device_cannot_enable_mldsa() {
        use crate::tls::{ServerConfig, ServerPolicy};
        use straumr_crypto::mldsa::{ParameterSet, PrivateKey};
        let key = PrivateKey::from_seed(ParameterSet::MlDsa44, &[6; 32]);
        let leaf = leaf_of(&CertSigner::MlDsa(&key));
        let device = Identity::new(
            vec![leaf],
            SigningKey::External {
                schemes: vec![
                    SignatureScheme::ECDSA_SECP384R1_SHA384,
                    SignatureScheme::RSA_PSS_RSAE_SHA256,
                    SignatureScheme::MLDSA44,
                ],
            },
        )
        .unwrap();
        assert_eq!(device.sig_kind(), None);
        for (policy, old) in [
            (ServerPolicy::public(), true),
            (ServerPolicy::private(), false),
        ] {
            let server = ServerConfig::builder(policy, device.clone());
            assert_eq!(
                server.build().err(),
                Some(ConfigError::IdentityNotPermitted(if old {
                    crate::tls::IdentityRefusal::Both {
                        tls12: IdentityExclusion::SigningMode,
                        tls13: IdentityExclusion::NoScheme,
                    }
                } else {
                    crate::tls::IdentityRefusal::Tls13(IdentityExclusion::NoScheme)
                }))
            );
        }
    }

    fn numbers(schemes: &[SignatureScheme]) -> Vec<u16> {
        schemes.iter().map(|s| s.codepoint()).collect()
    }

    /// The chain, the leaf and the key are judged together, with a reason for each.
    #[test]
    fn a_key_that_is_not_the_leafs_makes_no_identity() {
        let (right, wrong) = (p384_key(b"right"), p384_key(b"wrong"));
        let leaf = leaf_of(&CertSigner::Ecdsa(&right));
        let of = |chain: Vec<Vec<u8>>, key: &EcdsaPrivateKey| {
            Identity::new(chain, SigningKey::Ecdsa(key.clone())).err()
        };
        assert_eq!(of(vec![leaf.clone()], &right), None);
        assert_eq!(
            of(vec![leaf.clone()], &wrong),
            Some(IdentityError::KeyMismatch)
        );
        let maximum = crate::tls::limits::MAX_OWN_CERTIFICATES;
        assert_eq!(
            of(vec![leaf.clone(); maximum + 1], &right),
            Some(IdentityError::Entries {
                count: maximum + 1,
                maximum
            })
        );
        assert_eq!(of(vec![], &right), Some(IdentityError::ChainEmpty));
        for (index, chain) in [(0, vec![vec![]]), (1, vec![leaf.clone(), vec![]])] {
            assert_eq!(
                of(chain, &right),
                Some(IdentityError::Certificate {
                    index: IdentityIndex(index),
                    cause: Certificate::from_der(vec![]).err().unwrap(),
                })
            );
        }
        assert_eq!(
            of(vec![leaf.clone(), vec![0; 1 << 24]], &right),
            Some(IdentityError::ChainTooLarge {
                size: leaf.len() + (1 << 24) + 10,
                maximum: crate::tls::limits::MAX_OWN_CHAIN
            })
        );
        assert!(matches!(
            of(vec![vec![0x30, 0]], &right),
            Some(IdentityError::Certificate {
                index: crate::tls::IdentityIndex(0),
                ..
            })
        ));
        assert!(matches!(
            of(vec![leaf, vec![0x30, 0]], &right),
            Some(IdentityError::Certificate {
                index: crate::tls::IdentityIndex(1),
                ..
            })
        ));
    }

    /// A certificate under `algorithm` in both places with these parts, by nobody in
    /// particular.
    fn assembled(
        spki: &[u8],
        extensions: &[Extension],
        algorithm: &[u8],
        sign: impl Fn(&[u8]) -> Vec<u8>,
    ) -> Vec<u8> {
        let validity = Validity::new(Time::from_unix(1), Time::from_unix(2)).unwrap();
        let name = DistinguishedName::common_name("assembled").to_der();
        let tbs = build_tbs_raw(1, &name, &name, &validity, spki, algorithm, extensions).unwrap();
        let signature = encode_bit_string(&sign(&tbs));
        encode_sequence(&[tbs, algorithm.to_vec(), signature].concat())
    }

    /// An extension that no strict reader takes, if `id` is one that it reads.
    fn unreadable(id: straumr_crypto::der::Oid<'_>) -> Extension {
        Extension {
            oid: id.into(),
            critical: false,
            value: vec![5, 0],
        }
    }

    #[test]
    fn an_identity_cannot_send_a_zero_serial() {
        let key = p384_key(b"serial");
        let signer = CertSigner::Ecdsa(&key);
        let name = DistinguishedName::common_name("identity");
        let zero = Certificate::fixture_with_extensions(
            &signer,
            &name,
            &name,
            &signer.public_key(),
            &crate::test_dates::validity(),
            0,
            &[],
        )
        .to_der()
        .to_vec();
        for (index, chain) in [(0, vec![zero.clone()]), (1, vec![leaf_of(&signer), zero])] {
            assert_eq!(
                Identity::new(chain, SigningKey::Ecdsa(key.clone())).err(),
                Some(IdentityError::Certificate {
                    index: IdentityIndex(index),
                    cause: crate::x509::Error::Malformed(Fault::SerialZero),
                })
            );
        }
    }

    #[test]
    fn each_certificate_of_an_identity_is_read_strictly_once() {
        use crate::x509::cert::STRICT_READS;
        let key = p384_key(b"counted");
        let leaf = leaf_of(&CertSigner::Ecdsa(&key));
        let others = [b"one", b"two"].map(|seed| leaf_of(&CertSigner::Ecdsa(&p384_key(seed))));
        let device: Arc<dyn HandshakeSigner> =
            Arc::new(LocalSigner::new(SigningKey::Ecdsa(key.clone())).unwrap());
        for above in [&[][..], &others] {
            let chain = [core::slice::from_ref(&leaf), above].concat();
            let before = STRICT_READS.get();
            Identity::new(chain.clone(), SigningKey::Ecdsa(key.clone())).unwrap();
            assert_eq!(STRICT_READS.get() - before, chain.len());
            let before = STRICT_READS.get();
            let identity = Identity::with_signer(chain.clone(), Arc::clone(&device)).unwrap();
            let server =
                crate::tls::ServerConfig::builder(crate::tls::ServerPolicy::public(), identity)
                    .build()
                    .unwrap();
            let _connection = crate::tls::Connection::server(&server);
            assert_eq!(STRICT_READS.get() - before, chain.len());
        }
    }

    /// The certificates are judged in their order by what is asked of each, and only then the
    /// leaf by all that it says. What only a strict reader minds is no fault above the leaf.
    #[test]
    fn a_leaf_that_cannot_be_read_is_told_after_the_rest() {
        use crate::x509::{KeyUsageBits as Ku, extension, oid};
        use straumr_crypto::algorithm_oid;
        use straumr_crypto::hash::Sha1;
        use straumr_crypto::mldsa::ParameterSet;
        let key = p384_key(b"order");
        let good = leaf_of(&CertSigner::Ecdsa(&key));
        let of = |chain: &[&Vec<u8>]| {
            let chain = chain.iter().map(|&der| der.clone()).collect();
            Identity::new(chain, SigningKey::Ecdsa(key.clone()))
        };
        let fault = |index, cause| {
            Some(IdentityError::Certificate {
                index: IdentityIndex(index),
                cause,
            })
        };
        let ecdsa = algorithm_identifier(
            algorithm_oid::ECDSA_WITH_SHA384,
            straumr_crypto::der::Parameters::Absent,
        );
        let nothing = |_: &[u8]| vec![1];

        let spki = AnyPublicKey::Ecdsa(key.public_key()).to_spki_der();
        let odd = assembled(&spki, &[unreadable(oid::EXT_KEY_USAGE)], &ecdsa, nothing);
        let cause = Certificate::from_der(odd.clone()).unwrap_err();
        assert_eq!(of(&[&good, &odd]).err(), None);
        assert_eq!(of(&[&odd]).err(), fault(0, cause));
        assert_eq!(of(&[&odd, &good]).err(), fault(0, cause));
        let junk = vec![0x30, 0];
        let later = of(&[&odd, &junk]).err();
        assert!(matches!(
            later,
            Some(IdentityError::Certificate {
                index: crate::tls::IdentityIndex(1),
                ..
            })
        ));

        // The usage of an ML-DSA key counts, whatever else is wrong, if there is such a key.
        let set = ParameterSet::MlDsa44;
        let mldsa = |length: usize, usage| {
            let algorithm =
                algorithm_identifier(set.oid(), straumr_crypto::der::Parameters::Absent);
            let spki = [algorithm, encode_bit_string(&vec![7; length])].concat();
            let extensions = [
                extension::key_usage(usage).unwrap(),
                unreadable(oid::EXT_KEY_USAGE),
            ];
            assembled(&encode_sequence(&spki), &extensions, &ecdsa, nothing)
        };
        let whole = set.public_key_len();
        for (length, usage, expected) in [
            (whole, Ku::DIGITAL_SIGNATURE, None),
            (
                whole,
                Ku::KEY_AGREEMENT,
                fault(1, crate::x509::Error::Malformed(Fault::MlDsaKeyUsage)),
            ),
            (whole - 1, Ku::KEY_AGREEMENT, None),
        ] {
            let identity = of(&[&good, &mldsa(length, usage)]);
            assert_eq!(identity.as_ref().err(), expected.as_ref());
            if let Ok(identity) = identity {
                let policy = SignaturePolicy::modern();
                assert_eq!(identity.schemes(TLSv1_2, &policy), []);
            }
        }

        // Only one that can be read is known to have signed itself.
        let rsa = crate::test_util::rsa_test_key_a();
        let spki = AnyPublicKey::Rsa(rsa.public_key().clone()).to_spki_der();
        let sha1 = algorithm_identifier(
            algorithm_oid::SHA1_WITH_RSA,
            straumr_crypto::der::Parameters::Null,
        );
        let weak = Some(IdentityError::WeakSignature {
            index: crate::tls::IdentityIndex(1),
        });
        for (extensions, expected) in [(vec![], None), (vec![unreadable(oid::EXT_KEY_USAGE)], weak)]
        {
            let sign = |tbs: &[u8]| rsa.sign_pkcs1v15::<Sha1>(tbs).unwrap();
            let root = assembled(&spki, &extensions, &sha1, sign);
            assert_eq!(of(&[&good, &root]).err(), expected);
        }
    }

    /// Peers can know a form of name that this crate does not, also in a critical extension.
    #[test]
    fn a_leaf_can_name_its_owner_in_a_form_that_is_not_read_here() {
        use crate::x509::oid;
        use straumr_crypto::der::{encode_context, encode_oid, encode_string, tag};
        let key = p384_key(b"logon");
        let other_name = [
            encode_oid(straumr_crypto::oid!(1, 3, 6, 1, 4, 1, 311, 20, 2, 3)),
            encode_context::<0>(&encode_string(tag::UTF8_STRING, "user@corp")),
        ];
        let names = Extension {
            oid: oid::SUBJECT_ALT_NAME.into(),
            critical: true,
            value: encode_sequence(&encode_context::<0>(&other_name.concat())),
        };
        let leaf = Certificate::fixture(
            &CertSigner::Ecdsa(&p384_key(b"authority")),
            &DistinguishedName::common_name("ca"),
            Ok(crate::x509::Profile::from_extensions(
                &DistinguishedName::new(),
                &AnyPublicKey::Ecdsa(key.public_key()),
                &Validity::new(Time::from_unix(1), Time::from_unix(2)).unwrap(),
                1,
                &[names],
            )),
        );
        let chain = vec![leaf.unwrap().to_der().to_vec()];
        assert_eq!(Identity::new(chain, SigningKey::Ecdsa(key)).err(), None);
    }

    /// The size of an RSA key is for a policy to judge, on the leaf and above it.
    #[test]
    fn an_identity_can_have_a_small_key() {
        let small = include_str!("../../testdata/rsa512_selfsigned_cert.pem");
        let small = Certificate::from_pem(small).unwrap();
        let spki = small.spki_der().as_bytes().to_vec();
        let small = small.to_der().to_vec();
        let device = |spki| Arc::new(Device(Some(spki)));
        Identity::with_signer(vec![small.clone()], device(spki.clone())).unwrap();
        let key = p384_key(b"above");
        let leaf = leaf_of(&CertSigner::Ecdsa(&key));
        let chain = vec![leaf.clone(), small];
        Identity::new(chain, SigningKey::Ecdsa(key)).unwrap();
        let other = Identity::with_signer(vec![leaf], device(spki)).err();
        assert_eq!(other, Some(IdentityError::KeyMismatch));
    }

    /// A device that cannot read its public key back.
    struct Device(Option<Vec<u8>>);
    impl HandshakeSigner for Device {
        fn schemes(&self) -> Vec<SignatureScheme> {
            vec![SignatureScheme::ECDSA_SECP384R1_SHA384]
        }
        fn start_sign(
            &self,
            _: SignatureScheme,
            _: &[u8],
            _: &dyn EntropySource,
        ) -> Result<alloc::boxed::Box<dyn SignOp>, crate::tls::SignerFailure> {
            Err(crate::tls::SignerFailure::new(Error::InappropriateState))
        }
        fn public_key_spki(&self) -> Option<Vec<u8>> {
            self.0.clone()
        }
    }

    #[test]
    fn a_signer_is_held_to_the_key_that_it_declares() {
        let (right, wrong) = (p384_key(b"right"), p384_key(b"wrong"));
        let leaf = leaf_of(&CertSigner::Ecdsa(&right));
        let of =
            |signer: Arc<dyn HandshakeSigner>| Identity::with_signer(vec![leaf.clone()], signer);
        let local = |key: &EcdsaPrivateKey| {
            Arc::new(LocalSigner::new(SigningKey::Ecdsa(key.clone())).unwrap())
        };
        let manual = Identity::new(
            vec![leaf.clone()],
            SigningKey::External {
                schemes: vec![SignatureScheme::ECDSA_SECP384R1_SHA384],
            },
        );
        for (signer, external) in [
            (of(local(&right)), false),
            (of(Arc::new(Device(None))), true),
            (manual, true),
        ] {
            let identity = signer.unwrap();
            assert!(matches!(
                identity.key().as_ref(),
                SigningKey::External { .. } | SigningKey::Device { .. }
            ));
            assert_eq!(identity.is_external(), external);
            let policy = SignaturePolicy::modern();
            assert_eq!(identity.schemes(TLSv1_2, &policy), []);
            assert_eq!(numbers(&identity.schemes(TLSv1_3, &policy)), [0x0503]);
        }
        assert_eq!(of(local(&wrong)).err(), Some(IdentityError::KeyMismatch));
        assert!(matches!(
            of(Arc::new(Device(Some(vec![0x30, 0])))).err(),
            Some(IdentityError::SignerKey(_))
        ));
    }

    /// The real key with each scheme, by the policies that there are.
    #[test]
    fn an_identity_signs_only_with_what_the_policy_permits_a_peer() {
        let mut rng = crate::test_util::drbg(b"curves", b"n");
        let mut on = |curve| EcdsaPrivateKey::try_generate(curve, &mut rng).unwrap();
        let ecdsa = |key: EcdsaPrivateKey| {
            let leaf = leaf_of(&CertSigner::Ecdsa(&key));
            Identity::new(vec![leaf], SigningKey::Ecdsa(key)).unwrap()
        };
        let (p256, p384, p521) = (on(CurveId::P256), on(CurveId::P384), on(CurveId::P521));
        let rsa = crate::test_util::rsa_test_key_a().to_pkcs1_der();
        let rsa = RsaPrivateKey::from_pkcs1_der(&rsa).unwrap();
        let of_rsa = |leaf| Identity::new(vec![leaf], SigningKey::Rsa(rsa.clone())).unwrap();
        let sha384 = CertSigner::RsaPss(&rsa, straumr_crypto::hash::HashId::Sha384);

        const PSS: [u16; 3] = [0x0804, 0x0805, 0x0806];
        // PKCS#1 with SHA-512 is none that PUBLIC permits.
        let pkcs1 = [&PSS[..], &[0x0401, 0x0501]].concat();
        for (identity, old, new, private) in [
            // In TLS 1.2 the scheme names no curve, and the hash of the curve comes first.
            (ecdsa(p256), &[0x0403, 0x0503][..], &[0x0403][..], &[][..]),
            (ecdsa(p384), &[0x0503, 0x0403], &[0x0503], &[0x0503]),
            (ecdsa(p521), &[], &[], &[]),
            (of_rsa(leaf_of(&CertSigner::Rsa(&rsa))), &pkcs1, &PSS, &[]),
            (of_rsa(leaf_of(&sha384)), &[0x080a], &[0x080a], &[]),
        ] {
            let schemes =
                |version, policy: SignaturePolicy| numbers(&identity.schemes(version, &policy));
            assert_eq!(schemes(TLSv1_2, SignaturePolicy::modern()), old);
            assert_eq!(schemes(TLSv1_3, SignaturePolicy::modern()), new);
            assert_eq!(schemes(TLSv1_3, SignaturePolicy::private()), private);
            let floor = SignaturePolicy::modern().with_min_rsa_bits(3072);
            let rsa = identity.sig_kind() == Some(SigKind::Rsa);
            assert_eq!(schemes(TLSv1_3, floor).is_empty(), rsa || new.is_empty());
        }
        // A device that lists what its key cannot do is not believed.
        let leaf = leaf_of(&CertSigner::Ecdsa(&p384_key(b"device")));
        let schemes = [0x0403, 0x0804, 0x0503]
            .map(SignatureScheme::numbered)
            .to_vec();
        let device = Identity::new(vec![leaf], SigningKey::External { schemes }).unwrap();
        let policy = SignaturePolicy::modern();
        assert_eq!(numbers(&device.schemes(TLSv1_3, &policy)), [0x0503]);
    }
}
