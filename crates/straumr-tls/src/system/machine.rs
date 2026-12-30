//! The verifier of the machine: what it is asked, and what its answer rests on.
//!
//! Whatever Windows and macOS have in common before a system call is here, so that neither
//! can leave out a check or do it in another order.
use super::{Extra, PlatformError};

use crate::tls::pki::{Judgement, Presentation, TrustAnchor};
use crate::tls::{
    CertChain, CertificateError, Error, InternalFault, PeerCertificates, ReferenceName,
    VerifierError,
};
use crate::x509::Time;
use alloc::{boxed::Box, vec::Vec};

/// A server that the machine can be asked about, with everything that takes. Whoever has one
/// need not check that the peer is a server, that there is a name and a time, nor how much it sent.
pub(crate) struct Server<'a> {
    pub(super) sent: Presentation<'a>,
    chain: &'a CertChain,
    name: &'a ReferenceName,
    #[cfg(any(windows, target_os = "macos"))]
    check: crate::tls::trust::NameCheck,
    time: CheckedTime<'a>,

    judgement: Judgement,
}

impl<'a> Server<'a> {
    /// The faults of the configuration and the clock come first, and are none of the server.
    pub(crate) fn of(peer: &PeerCertificates<'a>) -> Result<Self, VerifierError> {
        let server = peer
            .server()
            .ok_or_else(|| Error::from(InternalFault::VerifierRole))?;
        let name = server.name.ok_or(Error::MissingServerName)?;
        let time = CheckedTime::new(server.time.ok_or(Error::NoVerificationTime)?)?;
        let sent = Presentation::peer(peer.chain).map_err(CertificateError::from)?;
        Ok(Self {
            sent,
            chain: peer.chain,
            name,
            #[cfg(any(windows, target_os = "macos"))]
            check: server.check,
            time,

            judgement: peer.judgement,
        })
    }

    /// Within the limits on a chain, as the server sent it.
    pub(crate) fn chain(&self) -> &'a CertChain {
        self.chain
    }

    pub(crate) fn name(&self) -> &'a ReferenceName {
        self.name
    }

    #[cfg(any(windows, target_os = "macos"))]
    pub(crate) fn name_exempt(&self) -> bool {
        self.check == crate::tls::trust::NameCheck::Exempt
    }

    pub(crate) fn time(&self) -> CheckedTime<'a> {
        self.time
    }

    /// One detail at most per entry of the already bounded presentation.
    pub(super) fn import<T>(
        &self,
        index: crate::tls::ChainIndex,
        route: straumr_diagnostics::ResponseRoute,
        importer: impl FnOnce(&[u8]) -> Result<Option<T>, VerifierError>,
    ) -> Result<Option<T>, VerifierError> {
        let result = importer(&self.chain.as_slice()[index.0])?;
        if result.is_none() {
            self.judgement
                .detail(straumr_diagnostics::TlsSystemDetail::IntermediateOmitted {
                    index,
                    response: self
                        .ocsp_response(crate::tls::OcspIndex(index.0))
                        .map(|_| route),
                });
        }
        Ok(result)
    }

    pub(crate) fn ocsp_response(&self, index: crate::tls::OcspIndex) -> Option<&'a [u8]> {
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
    unix: u64,
}

impl<'a> CheckedTime<'a> {
    pub(super) fn new(instant: &'a Time) -> Result<Self, VerifierError> {
        let unix = instant
            .to_unix_checked()
            .filter(|seconds| *seconds <= Time::LAST_UTC_SECOND)
            .ok_or_else(|| {
                VerifierError::from(PlatformError::Input(crate::PlatformInput::VerificationTime))
            })?;
        Ok(Self { instant, unix })
    }

    pub(crate) fn instant(self) -> &'a Time {
        self.instant
    }

    /// Seconds since 1970, as macOS counts them but for the epoch. An `f64` holds each exactly.
    pub(super) fn unix(self) -> u64 {
        self.unix
    }
}

/// The path on which a platform accepted a server, and by whose trust. It goes from the
/// server's certificate up to a trust anchor, each followed by its issuer.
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
pub(crate) struct Machine {
    verifier: Box<dyn PathVerifier>,
    extras: Vec<Extra>,
    by_digest: alloc::collections::BTreeMap<crate::CertSha256, RetainedRoot>,
}

impl Machine {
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

    pub(crate) fn blocks(&self) -> bool {
        true
    }

    pub(crate) fn verify(
        &self,
        peer: &PeerCertificates<'_>,
        rules: &crate::tls::pki::ChainRules,
        leaf: crate::tls::pki::JudgedLeaf<'_>,
        explain: impl FnOnce(&crate::tls::pki::JudgedLeaf<'_>, VerifierError) -> VerifierError,
    ) -> Result<(), VerifierError> {
        let server = Server::of(peer)?;
        // Only the native refusal may need a self-signed explanation.
        let path = self
            .verifier
            .accepted_path(&server, &self.extras)
            .map_err(|error| explain(&leaf, error))?;
        super::judge(&server, &path, leaf, rules)
    }

    /// Whether the caller supplied this very certificate as a root. Only then may a
    /// server show one that says CA: it is trusted as itself.
    pub(crate) fn leaf_source(&self, cert: &[u8]) -> crate::tls::pki::LeafSource {
        if self.extras.is_empty() {
            return crate::tls::pki::LeafSource::Peer;
        }
        self.by_digest
            .get(&crate::CertSha256::of_der(cert))
            .map(|&i| &self.extras[i.0])
            .filter(|extra| extra.der == cert)
            .map(|extra| &extra.anchor)
            .into()
    }

    /// One for a test in which nobody is to ask it.
    #[cfg(test)]
    pub(crate) fn unasked() -> Self {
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
