//! What a verifier of the caller's is told about a peer, and what it answers with.

use crate::x509::Time;
use straumr_pki::ExpectedName;

/// A peer check either lacks a required input or refuses the certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PeerCheckError {
    MissingServerName,
    NoVerificationTime,
    Certificate(crate::tls::CertificateError),
}

impl core::fmt::Display for PeerCheckError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::MissingServerName => {
                core::fmt::Display::fmt(&crate::tls::Error::MissingServerName, f)
            }
            Self::NoVerificationTime => {
                core::fmt::Display::fmt(&crate::tls::Error::NoVerificationTime, f)
            }
            Self::Certificate(error) => core::fmt::Display::fmt(error, f),
        }
    }
}

impl core::error::Error for PeerCheckError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            // It shows the text of the refusal, so that is no link of its own.
            Self::Certificate(error) => error.source(),
            Self::MissingServerName | Self::NoVerificationTime => None,
        }
    }
}
impl straumr_base::QuotesNobody for PeerCheckError {}
impl From<PeerCheckError> for crate::tls::Error {
    fn from(error: PeerCheckError) -> Self {
        match error {
            PeerCheckError::MissingServerName => Self::MissingServerName,
            PeerCheckError::NoVerificationTime => Self::NoVerificationTime,
            PeerCheckError::Certificate(error) => Self::Certificate(error),
        }
    }
}
impl From<PeerCheckError> for crate::tls::VerifierError {
    fn from(error: PeerCheckError) -> Self {
        crate::tls::Error::from(error).into()
    }
}

/// A caller-supplied peer-certificate check, installed via
/// `certificate_verifier` of [`RootTrust`](crate::tls::RootTrust) and
/// [`ClientAuth`](crate::tls::ClientAuth), or in place of the built-in checks with
/// [`Trust::platform_verifier`](crate::tls::Trust::platform_verifier) or [`SoleVerifier`](crate::tls::SoleVerifier). A client asks it about every server, after the
/// built-in verification or in place of it where that is off. A server asks it about the
/// clients that [`ServerConfigBuilder::client_auth`](crate::tls::ServerConfigBuilder::client_auth) accepted. It is not asked if there is no
/// certificate.
///
/// Either answer but `Ok` ends the handshake, and the peer receives a fatal
/// alert once the caller flushes the output. [`VerifierError::Refused`] becomes
/// [`Error::Certificate`](crate::tls::Error::Certificate) with the reason and the
/// alert the verifier gave. [`VerifierError::Unavailable`] becomes
/// [`Error::VerifierUnavailable`](crate::tls::Error::VerifierUnavailable) and
/// `internal_error`, and so does a refusal that chose `internal_error` itself.
/// A closure code (0 or 90) cannot signal a refusal, and is sent as
/// `internal_error` too, but it stays a refusal.
///
/// The verifier can only reject: a chain the built-in verification refused
/// fails before it is called (with that failure's own alert), so it cannot
/// override a rejection. Use [`Trust::platform_verifier`](crate::tls::Trust::platform_verifier) to delegate server trust.
///
/// [`VerifierError::Refused`]: crate::tls::VerifierError::Refused
/// [`VerifierError::Unavailable`]: crate::tls::VerifierError::Unavailable
pub trait CertificateVerifier: Send + Sync {
    /// Checks `peer`. An [`AlertDescription`](crate::tls::AlertDescription) or a
    /// [`CertificateReason`](straumr_pki::CertificateReason) converts into a refusal,
    /// and `?` passes on what
    /// [`verify_with`](PeerCertificates::verify_with) found.
    ///
    /// A panic is no answer. It goes on in whoever runs the handshake, also if this
    /// [blocks](Self::blocks) and ran on another thread. The panic hook is not called again
    /// for that. If the handshake was given up before, the panic ends on that thread.
    fn verify(&self, peer: &PeerCertificates<'_>) -> Result<(), crate::tls::VerifierError>;

    /// Whether `verify` can wait on disk or network. A connection using such
    /// a verifier reports it through
    /// [`Connection::verifier_blocks`](crate::tls::Connection::verifier_blocks),
    /// and `TlsStream::new_async` and `new_futures` then feed handshake bytes on another
    /// thread. The default is `false`.
    ///
    /// Give one that can wait a timeout of its own. Nothing else ends its call, which keeps the
    /// thread and the TLS session also after the handshake was given up, and there is a
    /// limit for the whole process on how many may do so. `TlsStream::new_async` says which. That
    /// thread is used again, for the peers of other connections and other verifiers: put back
    /// whatever `verify` changes for its thread, and leave nothing of one peer there for the next.
    fn blocks(&self) -> bool {
        false
    }
}

/// What TLS itself established about a peer's certificate before it called a
/// [`CertificateVerifier`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum CertificateVerification {
    /// Nothing: verification is off or delegated to a platform verifier.
    Unchecked,
    /// The built-in verification accepted the chain (trust anchor, validity,
    /// revocation), and no name was compared: the chain is a client's, or
    /// the configuration
    /// [accepts any name](crate::tls::Trust::dangerously_accept_invalid_hostnames).
    Chain,
    /// The built-in verification accepted the chain, and the certificate is
    /// for the server name.
    ChainAndName,
}

/// What a [`CertificateVerifier`] is shown: what the peer presented, and the
/// moment the handshake judges it at.
///
/// Read-only, and made by a handshake alone. To check the peer against roots,
/// CRLs or signature rules of your own, use
/// [`verify_with`](Self::verify_with). It judges the evidence
/// the built-in verification judges, at the same time, and read no clock.
///
/// ```compile_fail,E0616
/// # use straumr_tls::tls::PeerCertificates;
/// fn unstapled(mut peer: PeerCertificates<'_>) {
///     peer.role = peer.role;
/// }
/// ```
#[derive(Clone, Copy, Debug)]
pub struct PeerCertificates<'a> {
    pub(crate) chain: &'a crate::tls::CertChain,
    pub(crate) role: PeerRole<'a>,
    pub(crate) judgement: straumr_pki::Judgement,
}

/// The role whose certificate usage is checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerKind {
    /// A client presenting a certificate for mutual TLS.
    Client,
    /// The server of this connection.
    Server,
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum PeerRole<'a> {
    Client(&'a Time),
    Server {
        evidence: ServerEvidence<'a>,
        crl: Option<&'a [u8]>,
    },
}
/// What a verifier of the caller's can be told about a server, by what it was asked for.
#[derive(Clone, Copy, Debug)]
pub(crate) enum ServerEvidence<'a> {
    /// After the built-in checks, which have had a name and a time.
    Builtin {
        name: ExpectedName<'a>,
        time: &'a Time,
    },
    /// In place of the path check. What to do without a time is for the verifier to say.
    Opaque {
        name: ExpectedName<'a>,
        time: Option<&'a Time>,
    },
    /// The only check there is, so there is no exemption for it to pass over.
    Sole {
        name: Option<&'a crate::tls::ReferenceName>,
        time: Option<&'a Time>,
    },
}
impl<'a> ServerEvidence<'a> {
    /// The server to judge for.
    fn expected(self) -> Option<ExpectedName<'a>> {
        match self {
            Self::Builtin { name, .. } | Self::Opaque { name, .. } => Some(name),
            Self::Sole { name, .. } => name.map(ExpectedName::Required),
        }
    }
    fn time(self) -> Option<&'a Time> {
        match self {
            Self::Builtin { time, .. } => Some(time),
            Self::Opaque { time, .. } | Self::Sole { time, .. } => time,
        }
    }
}

impl<'a> PeerCertificates<'a> {
    /// The peer's chain as received, DER, leaf first.
    pub fn chain(&self) -> &'a crate::tls::CertChain {
        self.chain
    }

    /// The client's normalized reference identity. Absent on the server
    /// and on clients with verification disabled and no name configured.
    pub fn server_name(&self) -> Option<&'a crate::tls::ReferenceName> {
        match self.role {
            PeerRole::Client(_) => None,
            PeerRole::Server { evidence, .. } => evidence.expected().map(ExpectedName::name),
        }
    }

    /// What the built-in verification established before this call.
    pub fn verification(&self) -> CertificateVerification {
        match self.role {
            PeerRole::Client(_) => CertificateVerification::Chain,
            PeerRole::Server { evidence, .. } => match evidence {
                ServerEvidence::Builtin { name, .. } if name.exempt() => {
                    CertificateVerification::Chain
                }
                ServerEvidence::Builtin { .. } => CertificateVerification::ChainAndName,
                ServerEvidence::Opaque { .. } | ServerEvidence::Sole { .. } => {
                    CertificateVerification::Unchecked
                }
            },
        }
    }

    /// The configuration
    /// [accepts a certificate for another name](crate::tls::Trust::dangerously_accept_invalid_hostnames).
    /// A verifier that compares the name itself should then not refuse for
    /// that, and only for that. A request, not a finding: it says nothing
    /// about whether the name matches. Always `false` for client
    /// certificates and with verification disabled.
    pub fn name_exempt(&self) -> bool {
        match self.role {
            PeerRole::Client(_) => false,
            PeerRole::Server { evidence, .. } => {
                evidence.expected().is_some_and(ExpectedName::exempt)
            }
        }
    }

    /// The purpose of the certificate presented by the peer.
    pub fn kind(&self) -> PeerKind {
        match self.role {
            PeerRole::Client(_) => PeerKind::Client,
            PeerRole::Server { .. } => PeerKind::Server,
        }
    }

    /// The DER `OCSPResponse` the server stapled (RFC 6066 §8) on the
    /// certificate at `index` of [`chain`](Self::chain()). Index 0 is the leaf.
    /// Only a TLS 1.3 server can staple on the others too. `None` when there is
    /// none and on the server role.
    ///
    /// Unchecked when [`verification`](Self::verification()) is `Unchecked`.
    /// The built-in verification accepts a response only if it vouches for its
    /// certificate, but does not judge one on a certificate that the path to a
    /// trust anchor did not need.
    pub fn ocsp_response(&self, index: crate::tls::OcspIndex) -> Option<&'a [u8]> {
        match self.role {
            PeerRole::Client(_) => None,
            PeerRole::Server { .. } => self.chain.ocsp_response(index),
        }
    }

    /// The DER CRL the server stapled at this client's
    /// [request](crate::tls::RootTrust::request_stapled_crl), as it came. It says
    /// that one was sent and no more: not that it is signed, current or about
    /// any certificate of the chain, whatever
    /// [`verification`](Self::verification()) says. `None` when the server
    /// stapled none and on the server role.
    pub fn stapled_crl(&self) -> Option<&'a [u8]> {
        match self.role {
            PeerRole::Client(_) => None,
            PeerRole::Server { crl, .. } => crl,
        }
    }

    /// The time the chain is to be valid at:
    /// the one that the trust [fixes](crate::tls::RootTrust::verification_time), else a reading of
    /// [`ClientConfigBuilder::clock`](crate::tls::ClientConfigBuilder::clock). It is the reading the built-in verification
    /// used, and a verifier checks validity at this time, not at a clock of
    /// its own.
    ///
    /// `None` when neither gives a time, which the built-in verification
    /// refuses with
    /// [`Error::NoVerificationTime`](crate::tls::Error::NoVerificationTime).
    /// A peer check returns [PeerCheckError::NoVerificationTime]. A verifier should refuse too:
    /// another time in its place would be a second judgement.
    pub fn verification_time(&self) -> Option<&'a Time> {
        match self.role {
            PeerRole::Client(time) => Some(time),
            PeerRole::Server { evidence, .. } => evidence.time(),
        }
    }

    /// Checks the peer for its role against `policy`, as if the
    /// handshake had been configured with it: path, validity and usage, the
    /// service name, and what the server stapled (the OCSP responses on the
    /// certificates of the path and the CRL), all at [`verification_time`](Self::verification_time()).
    ///
    /// A stapled CRL counts beside those of `policy`. One that cannot be read
    /// fails a check that nothing else fails, with
    /// [`CertificateReason::StapledCrl`](straumr_pki::CertificateReason::StapledCrl). Nothing
    /// here requires the server to staple one: an issuer that neither it nor
    /// `policy` has a CRL of is not checked for revocation.
    ///
    /// The name is left out only where the handshake's own configuration
    /// [exempts it](Self::name_exempt()). Disabling verification does not, so
    /// under [`Trust::dangerously_accept_invalid_certificates`](crate::tls::Trust::dangerously_accept_invalid_certificates) this
    /// compares it.
    ///
    /// For a server the name and verification time must both be available.
    /// A refusal retains the judgement of this handshake.
    ///
    /// ```
    /// use straumr_tls::straumr_pki::CertificatePolicy;
    /// use straumr_tls::tls::{CertificateVerifier, PeerCertificates, VerifierError};
    ///
    /// struct OwnRoots(CertificatePolicy);
    ///
    /// impl CertificateVerifier for OwnRoots {
    ///     fn verify(&self, peer: &PeerCertificates<'_>) -> Result<(), VerifierError> {
    ///         peer.verify_with(&self.0)?;
    ///         Ok(())
    ///     }
    /// }
    /// ```
    pub fn verify_with(
        &self,
        policy: &crate::tls::CertificatePolicy,
    ) -> Result<crate::tls::VerifiedPath, PeerCheckError> {
        let trust = policy.borrowed();
        match self.role {
            PeerRole::Client(time) => trust
                .client(self.chain, time, self.judgement)
                .map(|checked| checked.path()),
            PeerRole::Server { evidence, crl } => trust
                .server(
                    self.chain,
                    crl,
                    evidence
                        .expected()
                        .ok_or(PeerCheckError::MissingServerName)?,
                    evidence.time().ok_or(PeerCheckError::NoVerificationTime)?,
                    self.judgement,
                )
                .map(|checked| checked.path()),
        }
        .map_err(|error| PeerCheckError::Certificate(error.into()))
    }
}
