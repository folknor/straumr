//! The boundary shared by streaming callers and checks of an already received chain.
use super::{CertChain, Collection, Judgement, Presentation, Trust, VerifiedPath};
use crate::{
    CertificateError, ChainIndex, NameCheck, ReferenceName, signature_registry::SignaturePolicy,
    x509::Time,
};
use straumr_crypto::keys::AnyPublicKey;

/// Account for each entry before copying its bytes or decoding its metadata.
#[derive(Default)]
#[doc(hidden)]
pub struct ChainBudget(Collection);
impl ChainBudget {
    pub fn room(&self) -> Result<(), CertificateError> {
        self.0.room(1).map_err(Into::into)
    }
    pub fn charge(&mut self, len: usize) -> Result<(), CertificateError> {
        let index = ChainIndex(self.0.count);
        self.0.charge(len, || Some(index)).map_err(Into::into)
    }
}

/// The purpose of a [`Checked`] path that [`Trust::server`] accepted. The name was compared
/// unless the caller chose [`NameCheck::Exempt`]. There are no values of it.
#[derive(Debug)]
pub enum ServerPurpose {}
/// The purpose of a [`Checked`] path that [`Trust::client`] accepted. There are no values of it.
#[derive(Debug)]
pub enum ClientPurpose {}

/// Only successful path validation produces this pairing of a key with its evidence.
///
/// ```compile_fail,E0423
/// use straumr_pki::{Checked, ServerPurpose, VerifiedPath};
/// fn substitute(
///     key: straumr_crypto::keys::AnyPublicKey,
///     path: VerifiedPath,
/// ) -> Checked<ServerPurpose> {
///     Checked(key, path, core::marker::PhantomData)
/// }
/// ```
///
/// ```compile_fail,E0308
/// use straumr_pki::{Checked, ClientPurpose, ServerPurpose};
/// fn wrong_purpose(key: Checked<ClientPurpose>) -> Checked<ServerPurpose> {
///     key
/// }
/// ```
///
/// ```compile_fail,E0277
/// use straumr_pki::{Checked, ClientPurpose, ServerPurpose};
/// fn converted(key: Checked<ClientPurpose>) -> Checked<ServerPurpose> {
///     key.into()
/// }
/// ```
#[derive(Debug)]
pub struct Checked<P>(AnyPublicKey, VerifiedPath, core::marker::PhantomData<P>);
impl<P> Checked<P> {
    /// The peer still has to prove possession of the corresponding private key.
    pub fn key(&self) -> &AnyPublicKey {
        &self.0
    }
    /// What is known of the path that was accepted.
    pub fn path(&self) -> VerifiedPath {
        self.1
    }
}
impl Trust<'_> {
    /// Authenticate a server presentation with its stapled responses and
    /// optional CRL. The caller supplies the reference name and the check time.
    pub fn server(
        &self,
        chain: &CertChain,
        crl: Option<&[u8]>,
        name: &ReferenceName,
        check: NameCheck,
        time: &Time,
        judgement: Judgement,
    ) -> Result<Checked<ServerPurpose>, CertificateError> {
        judgement.certificate(
            Presentation::peer(chain)
                .and_then(|sent| {
                    super::verify_server(
                        self,
                        &sent,
                        crl,
                        super::ServerIdentityCheck::Named(name, check),
                        time,
                        judgement,
                    )
                })
                .map(|(key, path)| Checked(key, path, core::marker::PhantomData)),
        )
    }
    /// Authenticate a client at the supplied time. Authorization remains
    /// the responsibility of the application.
    pub fn client(
        &self,
        chain: &CertChain,
        time: &Time,
        judgement: Judgement,
    ) -> Result<Checked<ClientPurpose>, CertificateError> {
        judgement.certificate(
            super::verify_client(self, chain.as_slice(), time, judgement)
                .map(|(key, path)| Checked(key, path, core::marker::PhantomData)),
        )
    }
}

/// A parsed key with no trust decision.
///
/// ```compile_fail,E0277
/// use straumr_pki::{Checked, ServerPurpose, UncheckedKey};
/// fn converted(key: UncheckedKey) -> Checked<ServerPurpose> {
///     key.into()
/// }
/// ```
#[doc(hidden)]
pub struct UncheckedKey(AnyPublicKey);
impl UncheckedKey {
    pub fn key(&self) -> &AnyPublicKey {
        &self.0
    }
}

/// The key of a leaf that passed the checks here and that its delegate then accepted. Only
/// [`DelegateLeaf::accepted_if`] makes one.
///
/// ```compile_fail,E0423
/// use straumr_pki::{DelegateKey, DelegateLeaf};
/// fn without_a_verdict(leaf: &DelegateLeaf<'_>) -> DelegateKey {
///     DelegateKey(leaf.key().clone())
/// }
/// ```
#[doc(hidden)]
pub struct DelegateKey(AnyPublicKey);
impl DelegateKey {
    pub fn key(&self) -> &AnyPublicKey {
        &self.0
    }
}

/// A leaf checked for delegation. The delegate still has to authenticate its path.
#[doc(hidden)]
pub struct DelegateLeaf<'a>(super::JudgedLeaf<'a>);
impl DelegateLeaf<'_> {
    pub fn key(&self) -> &AnyPublicKey {
        self.0.key()
    }
    /// Asks the delegate, and releases the key only if it has no objection.
    pub fn accepted_if<E>(
        self,
        verdict: impl FnOnce(&Self) -> Result<(), E>,
    ) -> Result<DelegateKey, E> {
        verdict(&self)?;
        Ok(DelegateKey(self.0.into_key()))
    }
    /// An untrusted chain or leaf with no more specific explanation can
    /// sometimes be diagnosed as a self-signed leaf.
    pub fn explains_unknown_issuer(
        &self,
        refusal: &CertificateError,
        policy: &SignaturePolicy,
    ) -> bool {
        self.0.explains_unknown_issuer(refusal, policy)
    }
}
impl super::JudgedLeaf<'_> {
    pub(crate) fn explains_unknown_issuer(
        &self,
        refusal: &CertificateError,
        policy: &SignaturePolicy,
    ) -> bool {
        use crate::CertificateReason;
        matches!(
            (refusal.reason(), refusal.position()),
            (CertificateReason::UnknownIssuer, None | Some(ChainIndex(0)))
                | (CertificateReason::Verifier { code: None }, None)
        ) && self.self_signed(policy)
    }
}
impl CertChain {
    #[doc(hidden)]
    pub fn for_delegate(
        &self,
        name: &ReferenceName,
        check: NameCheck,
        policy: &SignaturePolicy,
    ) -> Result<DelegateLeaf<'_>, CertificateError> {
        super::platform_leaf(self.leaf(), name, check, super::LeafSource::Peer, policy)
            .map(DelegateLeaf)
    }
    /// Parse only. This does not authenticate the peer.
    #[doc(hidden)]
    pub fn unchecked_key(
        &self,
        policy: &SignaturePolicy,
    ) -> Result<UncheckedKey, CertificateError> {
        super::decode_peer(self.leaf(), crate::x509::cert::PeerRole::Unchecked(policy))
            .map(|leaf| UncheckedKey(leaf.key))
            .map_err(|reason| super::Fault::at(reason, ChainIndex(0)).into())
    }
}
