use super::*;
/// The first setting incompatible with delegated trust, in validation order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PlatformConflict {
    /// A second certificate verifier.
    AdditionalVerifier,
    /// Locally supplied revocation lists.
    Crls,
    /// A pinned verification time.
    VerificationTime,
    /// A chain signature policy different from the public profile.
    ChainSignatures,
    /// Issuer restrictions require a path the verifier cannot report.
    IssuerPathUnavailable,
    /// A request for a stapled CRL with TLS 1.3 enabled.
    Tls13StapledCrl,
}

/// A setting or a combination of them that cannot be used, or an [`Identity`] that is
/// none.
///
/// It comes from the `build` of [`ClientConfigBuilder`] and [`ServerConfigBuilder`],
/// [`ClientPolicy::offer`], [`Trust::roots`], [`ClientAuth::new`], [`Identity::new`],
/// [`Identity::with_signer`], what a [`ServerIdentity`] is given to staple,
/// [`ClientConfig::check_automatic_signing`], the ureq connector,
/// [`RecordSizeLimit::new`] and [`CertificateMessageLimit::new`]. A connection cannot fail for any of it.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum ConfigError {
    /// The [`RootCertStore`](crate::tls::RootCertStore) holds no certificate, so no peer could be
    /// trusted by it. The file with the roots may have been empty, or they were never added.
    NoTrust,
    /// The reference identity is neither a DNS name nor an IP address.
    InvalidServerName(crate::tls::ReferenceNameError),
    /// The policy leaves no usable group for the enabled versions.
    NoUsableGroups,
    /// The versions that a policy was narrowed to have none in common.
    NoUsableVersions,
    /// Something goes beyond the profile of the policy, and what.
    NotInProfile(PolicySetting),
    /// The policy permits the peer no handshake signature in any version that is
    /// left.
    NoUsableSignatureSchemes,
    /// The policy lets this [`Identity`] sign in no version that it permits. A
    /// [`SigningKey::External`](crate::tls::SigningKey::External) and a
    /// [`HandshakeSigner`](crate::tls::HandshakeSigner), a local one included, cannot sign in
    /// TLS 1.2 at all.
    IdentityNotPermitted {
        /// Exclusion in TLS 1.2, absent if not requested.
        tls12: Option<crate::tls::IdentityExclusion>,
        /// Exclusion in TLS 1.3, absent if not requested.
        tls13: Option<crate::tls::IdentityExclusion>,
    },
    /// A local signer requires an in-process private key.
    LocalKeyRequired,
    /// The policy leaves no cipher suite for the versions it permits, or for a server none
    /// of the kind that its key needs.
    NoUsableCipherSuites,
    /// `h2` is among the ALPN protocols of a client that offers TLS 1.2 without what HTTP/2
    /// demands there (RFC 9113 section 9.2.2): P-256 for the key exchange, and
    /// `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`.
    /// Choose a policy that offers both in TLS 1.2, use a TLS 1.3-only
    /// policy, or omit `h2`.
    Http2Baseline {
        missing_p256: bool,
        missing_suite: bool,
    },
    /// An ALPN protocol at zero-based `index` is empty or longer than 255 bytes.
    AlpnName { index: usize, length: usize },
    /// The client offer exceeds 49151 bytes, including one length byte per protocol.
    AlpnOffer { size: usize, maximum: usize },
    /// A record limit outside the RFC 8449 bounds.
    RecordSizeLimit,
    /// A [`CertificateMessageLimit`] outside of its range.
    CertificateMessageLimit,
    /// The platform or a verifier of the caller's decides about servers, and something else
    /// that decides trust is also configured: CRLs, a
    /// pinned verification time, a policy that permits other signatures on certificates
    /// than the public profile, a certificate verifier or, where TLS 1.3 is
    /// offered, a request for a stapled CRL. An
    /// [`IssuerPolicy`](crate::tls::IssuerPolicy) that refuses anything is
    /// one too, except beside `SystemTrust`, which applies it.
    PlatformVerifierConflict(PlatformConflict),
    /// Local CRLs cannot be enforced when server certificates go unchecked.
    CrlsWithUncheckedTrust,
    /// A server configured a certificate verifier or CRLs without asking for certificates.
    ClientAuthRequired,
    /// [`ServerIdentity::stapled_crl`] is no CRL a client of this crate would
    /// read, and why not.
    StapledCrl(crate::x509::CrlError),
    /// [`ServerIdentity::stapled_crl`] has no `nextUpdate`. It can revoke,
    /// but tells no client that the server's certificate is good.
    StapledCrlUndated,
    /// Why [`ServerIdentity::stapled_ocsp_response`] could not read a successful response.
    StapledOcsp(crate::x509::OcspError),
    /// What is stapled, a CRL, an OCSP response or both together, does not fit into the
    /// leaf's extensions in a TLS 1.3 `Certificate` message: 65535 bytes, with 4 bytes of
    /// framing for the CRL and 8 for the response. A server for TLS 1.2 alone has room for a
    /// response of 16777211 bytes. [`ServerIdentity`] refuses a CRL or a response that is too
    /// large for every version, and `build` what is too large for those of the server.
    StaplesTooLarge { size: usize, maximum: usize },
    /// Framed TLS 1.2 CertificateStatus message body exceeds its 24-bit length.
    StatusTooLarge { size: usize, maximum: usize },
    /// The certificate list of the [`Identity`] is empty.
    IdentityChainEmpty,
    /// Too many entries to parse as a local identity.
    IdentityEntries { count: usize, maximum: usize },
    /// Too many distinct candidate issuer links.
    IdentityLinks { maximum: usize },
    /// The certificates of the [`Identity`] do not fit into a message.
    IdentityChainTooLarge { size: usize, maximum: usize },
    /// A certificate of the [`Identity`], counted from the leaf at zero, cannot be read.
    /// For issuers this covers the signature identifier and the key usage
    /// of a recognized ML-DSA public key.
    IdentityCertificate {
        index: crate::tls::IdentityIndex,
        cause: crate::x509::Error,
    },
    /// This certificate of the [`Identity`] is signed with SHA-1, MD5 or something older, and
    /// not by itself. That it did is known only if this crate can check it, which of these it
    /// can for RSA with SHA-1 alone. A root can always be left out. A server may not send one to clients that do not ask for it (RFC 8446
    /// section 4.4.2.2), and nobody should accept it.
    IdentityWeakSignature { index: crate::tls::IdentityIndex },
    /// The leaf certificate of the [`Identity`] says what its key is for, and signing is not
    /// among it. Every handshake here is signed.
    IdentityKeyUsage,
    /// The policy does not permit the signature on this certificate of the [`Identity`], by
    /// the issuer that the chain shows, and the chain has no other way around it. A peer with
    /// the same policy would refuse it. Whoever trusts the leaf as itself does not need its
    /// issuers, and what is not in the chain is not judged.
    IdentityIssuerNotPermitted { index: crate::tls::IdentityIndex },
    /// The [`Identity`] has a [`SigningKey::External`](crate::tls::SigningKey::External), and what
    /// was to use the configuration drives connections by itself. A
    /// [`HandshakeSigner`](crate::tls::HandshakeSigner) does for that.
    ManualSigner,
    /// A connector for any server was given an [`Identity`]. Each of them could ask for it,
    /// wherever a redirect leads.
    ConnectorIdentity,
    /// A connector for HTTP/1.1 was given another ALPN protocol.
    ConnectorAlpn,
    /// The public key that a [`HandshakeSigner`](crate::tls::HandshakeSigner)
    /// declares cannot be read.
    SignerKey(crate::x509::Error),
    /// The key of an [`Identity`], or the one that a
    /// [`HandshakeSigner`](crate::tls::HandshakeSigner) declares, is not the key that the leaf
    /// certificate certifies. Unchecked, only the *peer* would find out, as a signature
    /// that does not verify.
    IdentityKeyMismatch,
}

impl core::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let text = match self {
            ConfigError::NoTrust => "there is no root certificate to trust a peer by",
            ConfigError::StapledCrl(_) => "stapled_crl cannot be used",
            ConfigError::StapledCrlUndated => "stapled_crl does not say when it expires",
            ConfigError::StapledOcsp(_) => "stapled_ocsp_response cannot be used",
            ConfigError::IdentityEntries { count, maximum } => {
                return write!(f, "identity has {count} certificates, maximum {maximum}");
            }
            ConfigError::IdentityLinks { maximum } => {
                return write!(f, "identity requires more than {maximum} issuer checks");
            }
            ConfigError::IdentityChainEmpty => "the identity has no certificate",
            ConfigError::IdentityChainTooLarge { size, maximum } => {
                return write!(
                    f,
                    "framed certificate list has {size} bytes, maximum {maximum}"
                );
            }
            ConfigError::IdentityCertificate { index, .. } => {
                return write!(f, "certificate {index} of the identity cannot be read");
            }
            ConfigError::IdentityWeakSignature { index } => {
                return write!(
                    f,
                    "certificate {index} of the identity is signed with a broken hash"
                );
            }
            ConfigError::IdentityKeyUsage => {
                "the leaf certificate of the identity does not permit its key to sign"
            }
            ConfigError::IdentityIssuerNotPermitted { index } => {
                return write!(
                    f,
                    "the policy does not permit the issuer of certificate {index} of the identity"
                );
            }
            ConfigError::ManualSigner => {
                "the identity needs a caller that signs, and there is none"
            }
            ConfigError::ConnectorIdentity => {
                "a connector for any server cannot have a client identity"
            }
            ConfigError::ConnectorAlpn => "the connector speaks http/1.1 alone",
            ConfigError::SignerKey(_) => "the public key of the handshake signer cannot be read",
            ConfigError::IdentityKeyMismatch => {
                "the signing key does not match the public key of the leaf certificate"
            }
            ConfigError::StaplesTooLarge { size, maximum } => {
                return write!(
                    f,
                    "TLS 1.3 leaf extensions have {size} bytes, maximum {maximum}"
                );
            }
            ConfigError::StatusTooLarge { size, maximum } => {
                return write!(
                    f,
                    "TLS 1.2 CertificateStatus has {size} bytes, maximum {maximum}"
                );
            }
            ConfigError::InvalidServerName(reason) => return reason.fmt(f),
            ConfigError::NoUsableGroups => "no usable key-exchange group",
            ConfigError::NoUsableVersions => "no TLS version is left",
            ConfigError::NotInProfile(setting) => {
                let why = setting.why_not();
                match setting {
                    PolicySetting::Versions(version) => return write!(f, "{why} ({version:?})"),
                    PolicySetting::KeyExchangeGroups(group) | PolicySetting::FirstShares(group) => {
                        return write!(f, "{why} ({group:?})");
                    }
                    PolicySetting::CipherSuites(suite) => return write!(f, "{why} ({suite:?})"),
                    _ => why,
                }
            }
            ConfigError::NoUsableSignatureSchemes => {
                "the policy permits no handshake signature in a usable TLS version"
            }
            ConfigError::LocalKeyRequired => "a local signer requires an in-process private key",
            ConfigError::IdentityNotPermitted { tls12, tls13 } => {
                f.write_str("the identity cannot sign in any requested version")?;
                for (version, reason) in [("1.2", tls12), ("1.3", tls13)] {
                    if let Some(reason) = reason {
                        write!(f, ", TLS {version} {reason:?}")?;
                    }
                }
                return Ok(());
            }
            ConfigError::NoUsableCipherSuites => "the policy leaves no usable cipher suite",
            ConfigError::Http2Baseline {
                missing_p256,
                missing_suite,
            } => {
                return write!(
                    f,
                    "offering h2 with TLS 1.2 requires P-256 (missing {missing_p256}) and TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 (missing {missing_suite})"
                );
            }
            ConfigError::AlpnName { index, length } => {
                return write!(
                    f,
                    "ALPN name at index {index} has {length} bytes, expected 1 through 255"
                );
            }
            ConfigError::AlpnOffer { size, maximum } => {
                return write!(f, "ALPN offer has {size} bytes, maximum {maximum}");
            }
            ConfigError::RecordSizeLimit => {
                return write!(
                    f,
                    "record_size_limit must be {} to {} bytes",
                    crate::tls::limits::MIN_RECORD_SIZE_LIMIT,
                    crate::tls::limits::MAX_RECORD_SIZE_LIMIT
                );
            }
            ConfigError::CertificateMessageLimit => {
                return write!(
                    f,
                    "max_certificate_message must be {} to {} bytes",
                    crate::tls::limits::MIN_CERTIFICATE_MESSAGE,
                    crate::tls::limits::MAX_CERTIFICATE_MESSAGE
                );
            }
            ConfigError::CrlsWithUncheckedTrust => {
                "local CRLs require verification of the server certificate chain"
            }
            ConfigError::ClientAuthRequired => {
                "a server certificate verifier or CRLs require client authentication"
            }
            ConfigError::PlatformVerifierConflict(reason) => {
                use PlatformConflict::*;
                let setting = match reason {
                    AdditionalVerifier => "an additional certificate verifier",
                    Crls => "local CRLs",
                    VerificationTime => "a pinned verification time",
                    ChainSignatures => "a custom chain signature policy",
                    IssuerPathUnavailable => "issuer restrictions without a reported path",
                    Tls13StapledCrl => "a stapled CRL request with TLS 1.3 enabled",
                };
                return write!(f, "a platform verifier cannot be combined with {setting}");
            }
        };
        f.write_str(text)
    }
}

impl core::error::Error for ConfigError
where
    Self: Send + Sync + 'static,
{
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::InvalidServerName(reason) => Some(reason),
            Self::StapledCrl(cause) => Some(cause),
            Self::StapledOcsp(cause) => Some(cause),
            Self::IdentityCertificate { cause, .. } | Self::SignerKey(cause) => Some(cause),
            _ => None,
        }
    }
}
