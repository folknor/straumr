//! Who this end is: a certificate chain and what signs for its leaf.

use super::codec::SignatureScheme;
use super::config::ConfigError;
use super::crypto::SigKind;
use super::shown::ShownChain;
use super::signer::HandshakeSigner;
use super::{CertChain, CrlStore, ProtocolVersion};
use crate::signature_registry::{SignaturePolicy, Use, find_by_tls_scheme};
use crate::x509::{Certificate, KeyUsageBit, OcspResponse};
use alloc::sync::Arc;
use alloc::vec::Vec;
use straumr_crypto::ec::BoxedEcdsaPrivateKey;
use straumr_crypto::keys::AnyPublicKey;
use straumr_crypto::rsa::BoxedRsaPrivateKey;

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
    Rsa(BoxedRsaPrivateKey),
    /// ECDSA key; the scheme is chosen from the curve at sign time.
    Ecdsa(BoxedEcdsaPrivateKey),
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
    /// permits and the peer offered; the handshake fails if there is none. TLS 1.2
    /// cannot wait for such a signature, so it is off with this key.
    External {
        /// IANA `SignatureScheme` code points the key can produce, preferred
        /// first.
        schemes: Vec<SignatureScheme>,
    },
}

impl SigningKey {
    /// The public half of this key as an algorithm-agnostic [`AnyPublicKey`], or
    /// `None` for [`SigningKey::External`], which holds no key material in-process.
    pub fn public_key(&self) -> Option<AnyPublicKey> {
        Some(match self {
            SigningKey::Rsa(k) => AnyPublicKey::Rsa(k.public_key().clone()),
            SigningKey::Ecdsa(k) => AnyPublicKey::Ecdsa(k.public_key()),
            SigningKey::MlDsa(k) => AnyPublicKey::MlDsa(k.public_key().clone()),
            SigningKey::External { .. } => return None,
        })
    }
}

/// A certificate chain and the key of its leaf, which go together.
///
/// Whether a policy lets it sign is for the `build` of a configuration to say. It is
/// held to what the policy permits the *peer* in a handshake: neither end can
/// authenticate with less than it asks for.
#[derive(Clone)]
pub struct Identity {
    chain: CertChain,
    key: SigningKey,
    signer: Option<Arc<dyn HandshakeSigner>>,
    /// The key of the leaf, with the restrictions that it has there.
    leaf: AnyPublicKey,
    shown: Arc<ShownChain>,
    /// The entire transmitted list must be eligible, even beyond a pin.
    chain_in_tls12: bool,
    /// Signs under this whatever anybody permits or asks for.
    #[cfg(test)]
    insists: Option<SignatureScheme>,
}

/// What a `Certificate` message can hold: a 24-bit length, less some room for what may
/// be stapled.
const MAX_CHAIN: usize = (1 << 24) - (1 << 17);

// Check the algorithm identifiers even for links that ShownChain cannot
// verify. An omitted issuer does not hide the algorithm of its signature.
fn chain_member_in_tls12(cert: &Certificate) -> Result<bool, crate::x509::Error> {
    use straumr_crypto::mldsa::ParameterSet;
    let signature = cert.signature_algorithm_oid()?;
    let spki = straumr_crypto::keys::SubjectPublicKeyInfo::from_der(cert.spki_der()?)?;
    let subject = spki.algorithm.oid();
    Ok(ParameterSet::from_oid(signature).is_none() && ParameterSet::from_oid(subject).is_none())
}

impl Identity {
    /// DER certificates, leaf first, and the key of the leaf.
    ///
    /// It checks that
    ///
    /// * there is a leaf ([`ConfigError::IdentityChainEmpty`]) and all
    ///   certificates fit a message
    ///   ([`ConfigError::IdentityChainTooLarge`]);
    /// * no entry is empty, the leaf and every signature identifier can be
    ///   read, and ML-DSA subject keys carry no usage forbidden by RFC 9881
    ///   ([`ConfigError::IdentityCertificate`]);
    /// * the leaf lets its key sign, if it says what the key is for
    ///   ([`ConfigError::IdentityKeyUsage`]);
    /// * none is signed with SHA-1, MD5 or older
    ///   ([`ConfigError::IdentityWeakSignature`]). One that signed itself is exempt, as a root
    ///   at the end can be. A root that an older one signed is not, and can be left out;
    /// * `key` is that of the leaf ([`ConfigError::IdentityKeyMismatch`]). Differences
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
    /// A peer can take less than fits a message. This crate reads 64 certificates and
    /// 128 KiB at most.
    pub fn new(chain: Vec<Vec<u8>>, key: SigningKey) -> Result<Self, ConfigError> {
        let public = key.public_key();
        Self::checked(chain, key, None, public.as_ref())
    }

    /// The same with a [`HandshakeSigner`], such as a device, that signs for the leaf.
    /// [`Connection::drive`](super::Connection::drive) asks it when it is time, so nobody
    /// has to handle the signature by hand. TLS 1.2 cannot wait for it and is off.
    ///
    /// If the signer tells its public key, with
    /// [`HandshakeSigner::public_key_spki`], that has to be the leaf's. An RSA key can always
    /// be told as `rsaEncryption`. One told as `id-RSASSA-PSS`, for such a leaf, has to have
    /// the same restrictions. One that cannot be read is [`ConfigError::SignerKey`].
    pub fn with_signer(
        chain: Vec<Vec<u8>>,
        signer: Arc<dyn HandshakeSigner>,
    ) -> Result<Self, ConfigError> {
        // Our own key: it is only compared, so its size does not matter here.
        let declared = signer.public_key_spki().map(|spki| {
            AnyPublicKey::from_spki_der_with_rsa_policy(
                &spki,
                &straumr_crypto::rsa::RsaPolicy::LEGACY,
            )
        });
        let declared = declared
            .transpose()
            .map_err(|error| ConfigError::SignerKey(error.into()))?;
        let key = SigningKey::External {
            schemes: signer.schemes(),
        };
        Self::checked(chain, key, Some(signer), declared.as_ref())
    }

    fn checked(
        chain: Vec<Vec<u8>>,
        key: SigningKey,
        signer: Option<Arc<dyn HandshakeSigner>>,
        public: Option<&AnyPublicKey>,
    ) -> Result<Self, ConfigError> {
        // Reject empty entries before allocating or checking issuer links.
        if let Some(index) = chain.iter().position(Vec::is_empty) {
            return Err(ConfigError::IdentityCertificate {
                index,
                cause: straumr_crypto::der::Error::Truncated.into(),
            });
        }
        // Each has three bytes of length, and two for its extensions in TLS 1.3.
        let size = chain.iter().map(|der| der.len().saturating_add(5));
        if size.fold(0, usize::saturating_add) > MAX_CHAIN {
            return Err(ConfigError::IdentityChainTooLarge);
        }
        let chain = CertChain::new(chain).ok_or(ConfigError::IdentityChainEmpty)?;
        let unreadable = |index| move |cause| ConfigError::IdentityCertificate { index, cause };
        let mut chain_in_tls12 = true;
        let shown = ShownChain::of(chain.as_slice());
        for (index, der) in chain.as_slice().iter().enumerate() {
            let certificate = Certificate::from_der(der.clone()).map_err(unreadable(index))?;
            match certificate.subject_public_key() {
                Ok(key @ AnyPublicKey::MlDsa(_)) => {
                    let usage = certificate.key_usage().map_err(unreadable(index))?;
                    if usage.forbidden_for(&key).is_some() {
                        return Err(ConfigError::IdentityCertificate {
                            index,
                            cause: crate::x509::Error::Malformed,
                        });
                    }
                }
                // Nothing is forbidden to these by their kind, and what the peer makes of an
                // issuer that cannot be read here is its own business.
                Ok(
                    AnyPublicKey::Rsa(_)
                    | AnyPublicKey::RsaPss(..)
                    | AnyPublicKey::Ecdsa(_)
                    | AnyPublicKey::X25519(_),
                )
                | Err(_) => {}
            }
            chain_in_tls12 &= chain_member_in_tls12(&certificate).unwrap_or(false);
            let broken = certificate.signed_with_broken_hash();
            if broken.map_err(unreadable(index))? && !shown.is_self_signed(index) {
                return Err(ConfigError::IdentityWeakSignature { index });
            }
        }
        let certificate = Certificate::parse_der(chain.leaf()).map_err(unreadable(0))?;
        let usage = certificate.key_usage().map_err(unreadable(0))?;
        if !usage.permits(KeyUsageBit::DigitalSignature) {
            return Err(ConfigError::IdentityKeyUsage);
        }
        let leaf = certificate
            .subject_public_key_with_rsa_policy(&straumr_crypto::rsa::RsaPolicy::LEGACY)
            .map_err(unreadable(0))?;
        if let Some(public) = public
            && !certificate
                .subject_public_key_matches(public)
                .map_err(unreadable(0))?
        {
            return Err(ConfigError::IdentityKeyMismatch);
        }
        Ok(Self {
            chain,
            key,
            signer,
            leaf,
            shown: Arc::new(shown),
            chain_in_tls12,
            #[cfg(test)]
            insists: None,
        })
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
        match &self.signer {
            Some(signer) => !signer.is_local(),
            None => matches!(self.key, SigningKey::External { .. }),
        }
    }

    /// Fails if a caller has to sign by hand.
    pub(super) fn check_automatic(&self) -> Result<(), ConfigError> {
        if self.signer.is_none() && self.is_external() {
            return Err(ConfigError::ManualSigner);
        }
        Ok(())
    }

    pub(crate) fn key(&self) -> &SigningKey {
        &self.key
    }

    pub(crate) fn signer(&self) -> Option<&Arc<dyn HandshakeSigner>> {
        self.signer.as_ref()
    }

    pub(crate) fn shown(&self) -> &ShownChain {
        &self.shown
    }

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
    pub(crate) fn forbidden_issuer(&self, policy: &SignaturePolicy) -> Option<usize> {
        #[cfg(test)]
        if self.insists.is_some() {
            return None;
        }
        self.shown.forbidden_by(policy)
    }

    /// The suites of TLS 1.2 that the leaf goes with.
    pub(crate) fn sig_kind(&self) -> Option<SigKind> {
        match self.leaf {
            AnyPublicKey::Ecdsa(_) => Some(SigKind::Ecdsa),
            AnyPublicKey::Rsa(_) | AnyPublicKey::RsaPss(..) => Some(SigKind::Rsa),
            AnyPublicKey::MlDsa(_) | AnyPublicKey::X25519(_) => None,
        }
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
        if version == ProtocolVersion::TLSv1_2 && !self.chain_in_tls12 {
            return Vec::new();
        }
        let form = self.key.leaf_form(self.chain.as_slice());
        let mut schemes = self.key.schemes(version, Some(form));
        schemes.retain(|&scheme| {
            find_by_tls_scheme(version, Use::Handshake, scheme)
                .is_some_and(|algo| policy.permits(Use::Handshake, algo, &self.leaf))
        });
        schemes
    }

    /// An identity whose leaf is somebody else's or no certificate at all, to see what
    /// the peer makes of it.
    #[cfg(test)]
    pub(crate) fn unchecked(chain: Vec<Vec<u8>>, key: SigningKey) -> Self {
        Self {
            shown: Arc::new(ShownChain::of(&chain)),
            chain_in_tls12: true,
            chain: CertChain::new(chain).unwrap(),
            leaf: key.public_key().unwrap(),
            key,
            signer: None,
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
            shown: Arc::new(ShownChain::of(&chain)),
            chain_in_tls12: true,
            chain: CertChain::new(chain).unwrap(),
            key: SigningKey::External {
                schemes: alloc::vec![scheme],
            },
            signer: Some(signer),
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
/// An [`Identity`] is one that staples nothing. To renew a staple start from
/// [`identity`](Self::identity) again.
///
/// ```no_run
/// use straumr_tls::tls::{ConfigError, ServerConfig, ServerIdentity};
/// fn renew(server: &ServerConfig, response: Vec<u8>) -> Result<ServerConfig, ConfigError> {
///     let own = ServerIdentity::new(server.identity().identity().clone());
///     let own = own.stapled_ocsp_response(response)?;
///     server.to_builder().identity(own).build()
/// }
/// ```
#[derive(Clone)]
pub struct ServerIdentity {
    identity: Identity,
    ocsp_response: Option<Vec<u8>>,
    crl: Option<Vec<u8>>,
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
    /// One that is too large for any version of TLS is [`ConfigError::StaplesTooLarge`],
    /// whatever it says. A responder error or any other failure of
    /// [`OcspResponse::from_der`] gives [`ConfigError::StapledOcsp`]. The client still checks
    /// the signature, dates and status for the leaf. TLS 1.3 has less room, which is for the
    /// `build` of the server to say.
    pub fn stapled_ocsp_response(mut self, der: Vec<u8>) -> Result<Self, ConfigError> {
        // Size first: it bounds what is parsed.
        if !super::codec::extension::status_fits(Some(&der)) {
            return Err(ConfigError::StaplesTooLarge);
        }
        let response = OcspResponse::from_der(der).map_err(ConfigError::StapledOcsp)?;
        self.ocsp_response = Some(response.into_der());
        Ok(self)
    }

    // Exercise the message length limits independently of the OCSP encoding.
    #[cfg(test)]
    pub(super) fn with_ocsp_size(mut self, size: usize) -> Self {
        let der = alloc::vec![0; size];
        assert!(super::codec::extension::status_fits(Some(&der)));
        self.ocsp_response = Some(der);
        self
    }

    /// DER bytes of a CRL to staple to the leaf certificate in TLS 1.3, for
    /// clients that [ask for one](super::ClientConfigBuilder::request_stapled_crl). A server
    /// for TLS 1.2 alone does not send it.
    ///
    /// This refuses a CRL that does not fit the message, that [`CrlStore::add_der`] refuses
    /// or that has no `nextUpdate`. Whether it fits together with an OCSP response is for the
    /// `build` of the server to say. Whether clients can use it (its
    /// issuer, its dates, its signature) is not checked. A client that
    /// cannot, and has no other usable CRL of that issuer, refuses the
    /// certificates the issuer signed.
    pub fn stapled_crl(mut self, der: Vec<u8>) -> Result<Self, ConfigError> {
        // Size first: it bounds what is parsed.
        if !super::codec::extension::staples_fit(None, Some(&der)) {
            return Err(ConfigError::StaplesTooLarge);
        }
        let staple = CrlStore::from_staple(&der).map_err(ConfigError::StapledCrl)?;
        if !staple.is_dated() {
            return Err(ConfigError::StapledCrlUndated);
        }
        self.crl = Some(der);
        Ok(self)
    }

    /// The certificate chain and its key.
    pub fn identity(&self) -> &Identity {
        &self.identity
    }

    pub(crate) fn ocsp_response(&self) -> Option<&[u8]> {
        self.ocsp_response.as_deref()
    }

    pub(crate) fn crl(&self) -> Option<&[u8]> {
        self.crl.as_deref()
    }

    /// Staples whatever it is given, for tests of clients.
    #[cfg(test)]
    pub(crate) fn staple_unchecked(&mut self, crl: Option<Vec<u8>>) {
        self.crl = crl;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::p384_key;
    use crate::tls::{Error, LocalSigner, SignOp};
    use crate::x509::{CertSigner, DistinguishedName, Time, Validity};
    use ProtocolVersion::{TLSv1_2, TLSv1_3};
    use alloc::vec;
    use straumr_crypto::ec::CurveId;
    use straumr_crypto::rng::EntropySource;

    fn leaf_of(signer: &CertSigner<'_>) -> Vec<u8> {
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let name = DistinguishedName::common_name("id.example");
        Certificate::self_signed_general(signer, &name, &validity, 1, false, &["id.example"])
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
        for policy in [ServerPolicy::public(), ServerPolicy::private()] {
            let server = ServerConfig::builder(policy, device.clone());
            assert_eq!(
                server.build().err(),
                Some(ConfigError::IdentityNotPermitted)
            );
        }
    }

    fn numbers(schemes: &[SignatureScheme]) -> Vec<u16> {
        schemes.iter().map(|s| s.0).collect()
    }

    /// The chain, the leaf and the key are judged together, with a reason for each.
    #[test]
    fn a_key_that_is_not_the_leafs_makes_no_identity() {
        let (right, wrong) = (p384_key(b"right"), p384_key(b"wrong"));
        let leaf = leaf_of(&CertSigner::Ecdsa(&right));
        let of = |chain: Vec<Vec<u8>>, key: &BoxedEcdsaPrivateKey| {
            Identity::new(chain, SigningKey::Ecdsa(key.clone())).err()
        };
        assert_eq!(of(vec![leaf.clone()], &right), None);
        assert_eq!(
            of(vec![leaf.clone()], &wrong),
            Some(ConfigError::IdentityKeyMismatch)
        );
        assert_eq!(of(vec![], &right), Some(ConfigError::IdentityChainEmpty));
        for (index, chain) in [(0, vec![vec![]]), (1, vec![leaf.clone(), vec![]])] {
            assert_eq!(
                of(chain, &right),
                Some(ConfigError::IdentityCertificate {
                    index,
                    cause: Certificate::from_der(vec![]).err().unwrap(),
                })
            );
        }
        assert_eq!(
            of(vec![leaf.clone(), vec![0; 1 << 24]], &right),
            Some(ConfigError::IdentityChainTooLarge)
        );
        assert!(matches!(
            of(vec![vec![0x30, 0]], &right),
            Some(ConfigError::IdentityCertificate { index: 0, .. })
        ));
        assert!(matches!(
            of(vec![leaf, vec![0x30, 0]], &right),
            Some(ConfigError::IdentityCertificate { index: 1, .. })
        ));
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
        ) -> Result<alloc::boxed::Box<dyn SignOp>, Error> {
            Err(Error::InappropriateState)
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
        let local =
            |key: &BoxedEcdsaPrivateKey| Arc::new(LocalSigner::new(SigningKey::Ecdsa(key.clone())));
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
            assert!(matches!(identity.key(), SigningKey::External { .. }));
            assert_eq!(identity.is_external(), external);
            let policy = SignaturePolicy::modern();
            assert_eq!(identity.schemes(TLSv1_2, &policy), []);
            assert_eq!(numbers(&identity.schemes(TLSv1_3, &policy)), [0x0503]);
        }
        assert_eq!(
            of(local(&wrong)).err(),
            Some(ConfigError::IdentityKeyMismatch)
        );
        assert!(matches!(
            of(Arc::new(Device(Some(vec![0x30, 0])))).err(),
            Some(ConfigError::SignerKey(_))
        ));
    }

    /// The real key with each scheme, by the policies that there are.
    #[test]
    fn an_identity_signs_only_with_what_the_policy_permits_a_peer() {
        let mut rng = crate::test_util::drbg(b"curves", b"n");
        let mut on = |curve| BoxedEcdsaPrivateKey::try_generate(curve, &mut rng).unwrap();
        let ecdsa = |key: BoxedEcdsaPrivateKey| {
            let leaf = leaf_of(&CertSigner::Ecdsa(&key));
            Identity::new(vec![leaf], SigningKey::Ecdsa(key)).unwrap()
        };
        let (p256, p384, p521) = (on(CurveId::P256), on(CurveId::P384), on(CurveId::P521));
        let rsa = crate::test_util::rsa_test_key_a().to_pkcs1_der();
        let rsa = BoxedRsaPrivateKey::from_pkcs1_der(&rsa).unwrap();
        let of_rsa = |leaf| Identity::new(vec![leaf], SigningKey::Rsa(rsa.clone())).unwrap();
        let sha384 = CertSigner::RsaPss(&rsa, straumr_crypto::hash::HashId::Sha384);

        const PSS: [u16; 3] = [0x0804, 0x0805, 0x0806];
        // PKCS#1 with SHA-512 is none that PUBLIC permits.
        let pkcs1 = [&PSS[..], &[0x0401, 0x0501]].concat();
        for (identity, old, new, private) in [
            (ecdsa(p256), &[0x0403][..], &[0x0403][..], &[][..]),
            (ecdsa(p384), &[0x0503], &[0x0503], &[0x0503]),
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
        let schemes = [0x0403, 0x0804, 0x0503].map(SignatureScheme).to_vec();
        let device = Identity::new(vec![leaf], SigningKey::External { schemes }).unwrap();
        let policy = SignaturePolicy::modern();
        assert_eq!(numbers(&device.schemes(TLSv1_3, &policy)), [0x0503]);
    }
}
