//! The verifier of the machine: what it is asked, and what its answer rests on.
//!
//! Whatever Windows and macOS have in common before a system call is here, so that neither
//! can leave out a check or do it in another order.
use super::{Extra, PlatformError};
use straumr_base::time::UnixSecond;

use crate::pki::{Judgement, Presentation, TrustAnchor};
use crate::system::VerifierError;
use crate::x509::Time;
use crate::{CertChain, CertificateError, ExpectedName};
use alloc::{boxed::Box, vec::Vec};

/// A server that the machine can be asked about, with everything that takes. Whoever has one
/// need not check that the time can be asked about, nor how much the server sent.
pub(crate) struct Server<'a> {
    pub(super) sent: Presentation<'a>,
    chain: &'a CertChain,
    #[cfg(any(test, windows, target_os = "macos"))]
    name: ExpectedName<'a>,
    time: CheckedTime<'a>,

    judgement: Judgement,
}

impl<'a> Server<'a> {
    /// `time` was checked before anything of the server was looked at.
    pub(crate) fn of(
        peer: &ServerInput<'a>,
        time: CheckedTime<'a>,
    ) -> Result<Self, CertificateError> {
        let sent = Presentation::peer(peer.chain)?;
        Ok(Self {
            sent,
            chain: peer.chain,
            #[cfg(any(test, windows, target_os = "macos"))]
            name: peer.name,
            time,

            judgement: peer.judgement,
        })
    }

    /// Within the limits on a chain, as the server sent it.
    pub(crate) fn chain(&self) -> &'a CertChain {
        self.chain
    }

    #[cfg(any(test, windows, target_os = "macos"))]
    pub(crate) fn name(&self) -> &'a crate::ReferenceName {
        self.name.name()
    }

    #[cfg(any(windows, target_os = "macos"))]
    pub(crate) fn name_exempt(&self) -> bool {
        self.name.exempt()
    }

    pub(crate) fn time(&self) -> CheckedTime<'a> {
        self.time
    }

    /// One detail at most per entry of the already bounded presentation.
    #[cfg(any(test, windows, target_os = "macos"))]
    pub(super) fn import<T>(
        &self,
        index: crate::ChainIndex,
        route: crate::model::ResponseRoute,
        importer: impl FnOnce(&[u8]) -> Result<Option<T>, VerifierError>,
    ) -> Result<Option<T>, VerifierError> {
        let result = importer(&self.chain.as_slice()[index.0])?;
        if result.is_none() {
            self.judgement
                .detail(crate::model::PkiSystemDetail::IntermediateOmitted {
                    index,
                    response: self.ocsp_response(crate::OcspIndex(index.0)).map(|_| route),
                });
        }
        Ok(result)
    }

    #[cfg(any(test, windows, target_os = "macos"))]
    pub(crate) fn ocsp_response(&self, index: crate::OcspIndex) -> Option<&'a [u8]> {
        self.chain.ocsp_response(index)
    }

    pub(crate) fn judgement(&self) -> Judgement {
        self.judgement
    }
}

/// A time that every system can be asked at: from 1970 to the end of 9999, where the times in
/// certificates end too.
#[derive(Clone, Copy)]
pub(crate) struct CheckedTime<'a> {
    instant: &'a Time,
    #[cfg(any(test, windows, target_os = "macos"))]
    unix: UnixSecond,
}

impl<'a> CheckedTime<'a> {
    pub(super) fn new(instant: &'a Time) -> Result<Self, VerifierError> {
        let unix = instant.unix_second();
        if !(UnixSecond::EPOCH..=Time::LAST_UTC_SECOND).contains(&unix) {
            return Err(PlatformError::Input(crate::PlatformInput::VerificationTime).into());
        }
        Ok(Self {
            instant,
            #[cfg(any(test, windows, target_os = "macos"))]
            unix,
        })
    }

    pub(crate) fn instant(self) -> &'a Time {
        self.instant
    }

    /// As macOS counts them but for the epoch. An `f64` holds each exactly.
    #[cfg(any(test, windows, target_os = "macos"))]
    pub(super) fn unix_second(self) -> UnixSecond {
        self.unix
    }
}

/// The path on which a platform accepted a server, and by whose trust. It goes from the
/// server's certificate up to a trust anchor, each followed by its issuer.
#[cfg_attr(
    not(any(test, feature = "test-support", windows, target_os = "macos")),
    expect(
        dead_code,
        reason = "only native bindings and fixtures construct paths"
    )
)]
pub(crate) enum PlatformPath<'a> {
    /// The machine trusts the anchor, by its own rules and with whatever these make of the
    /// limits in it. More chains follow the first if the anchor is trusted because of
    /// another one, see `CERT_CHAIN_CONTEXT` of Windows.
    Machine(Vec<Vec<Vec<u8>>>),
    /// The platform took the caller's word for the anchor. So that is not the machine's
    /// trust, and the path has to hold by the rules of this crate too.
    Supplied {
        /// With the certificate of `anchor` as the last one.
        path: Vec<Vec<u8>>,
        anchor: &'a TrustAnchor,
    },
}

/// The calls to a system. It tells what an acceptance rests on.
pub(crate) trait PathVerifier: Send + Sync {
    /// The path of a server that is accepted. The caller supplied `extras` as roots. Which of
    /// them the acceptance rests on is for the system to say: it can trust one by itself.
    fn accepted_path<'a>(
        &self,
        server: &Server<'_>,
        extras: &'a [Extra],
    ) -> Result<PlatformPath<'a>, VerifierError>;
}

/// Slot in the deduplicated collection of extra roots.
#[derive(Clone, Copy)]
struct RetainedRoot(usize);

/// The verifier of this machine with the roots that the caller added.
pub struct Machine {
    verifier: Box<dyn PathVerifier>,
    extras: Vec<Extra>,
    by_digest: alloc::collections::BTreeMap<crate::CertSha256, RetainedRoot>,
}

impl Machine {
    #[cfg(all(test, any(windows, target_os = "macos")))]
    pub(super) fn accepted_path(
        &self,
        server: &Server<'_>,
    ) -> Result<PlatformPath<'_>, VerifierError> {
        self.verifier.accepted_path(server, &self.extras)
    }

    #[cfg(any(test, feature = "test-support", windows, target_os = "macos"))]
    pub(crate) fn new(verifier: impl PathVerifier + 'static, extras: Vec<Extra>) -> Self {
        Self {
            by_digest: extras
                .iter()
                .enumerate()
                .map(|(i, e)| (e.anchor.cert_sha256, RetainedRoot(i)))
                .collect(),
            verifier: Box::new(verifier),
            extras,
        }
    }

    pub fn blocks(&self) -> bool {
        true
    }

    /// A time that no system can be asked at is a fault of the clock and none of the server, so
    /// it comes first.
    pub fn prepare<'a>(
        &'a self,
        peer: ServerInput<'a>,
        rules: &'a crate::ChainRules,
    ) -> Result<Prepared<'a>, VerifierError> {
        let time = CheckedTime::new(peer.time)?;
        let der = peer.chain.leaf();
        let leaf =
            crate::pki::platform_leaf(der, peer.name, self.leaf_source(der), rules.signatures())?;
        Ok(Prepared {
            machine: self,
            peer,
            time,
            rules,
            leaf,
        })
    }

    /// Whether the caller supplied this very certificate as a root. Only then may a
    /// server show one that says CA: it is trusted as itself.
    pub(crate) fn leaf_source(&self, cert: &[u8]) -> crate::pki::LeafSource {
        if self.extras.is_empty() {
            return crate::pki::LeafSource::Peer;
        }
        self.by_digest
            .get(&crate::CertSha256::of_der(cert))
            .map(|&i| &self.extras[i.0])
            .filter(|extra| extra.der == cert)
            .map(|extra| &extra.anchor)
            .into()
    }

    /// One for a test in which nobody is to ask it.
    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn unasked() -> Self {
        struct Unasked;
        impl PathVerifier for Unasked {
            fn accepted_path<'a>(
                &self,
                _: &Server<'_>,
                _: &'a [Extra],
            ) -> Result<PlatformPath<'a>, VerifierError> {
                panic!("nobody asks here")
            }
        }
        Self::new(Unasked, Vec::new())
    }
}

pub struct ServerInput<'a> {
    pub chain: &'a CertChain,
    pub name: ExpectedName<'a>,
    pub time: &'a Time,
    pub judgement: Judgement,
}
pub struct Prepared<'a> {
    machine: &'a Machine,
    peer: ServerInput<'a>,
    time: CheckedTime<'a>,
    rules: &'a crate::ChainRules,
    leaf: crate::pki::JudgedLeaf<'a>,
}
/// The machine accepted the path and the local checks passed on that path.
#[derive(Debug)]
pub struct SystemKey(straumr_crypto::keys::AnyPublicKey);
impl SystemKey {
    pub fn key(&self) -> &straumr_crypto::keys::AnyPublicKey {
        &self.0
    }
}

impl Prepared<'_> {
    pub fn key(&self) -> &straumr_crypto::keys::AnyPublicKey {
        self.leaf.key()
    }
    pub fn verify(self) -> Result<SystemKey, VerifierError> {
        let server = Server::of(&self.peer, self.time)?;
        let path = self
            .machine
            .verifier
            .accepted_path(&server, &self.machine.extras)
            .map_err(|error| match error {
                VerifierError::Refused(refusal)
                    if refusal.classification() == crate::Classification::Untrusted
                        && self
                            .leaf
                            .explains_unknown_issuer(&refusal, self.rules.signatures()) =>
                {
                    VerifierError::Refused(
                        refusal
                            .with_reason(crate::CertificateReason::SelfSigned)
                            .at(crate::ChainIndex(0)),
                    )
                }
                other => other,
            })?;
        let key = self.leaf.key().clone();
        super::judge(&server, &path, self.leaf, self.rules)?;
        Ok(SystemKey(key))
    }
}
