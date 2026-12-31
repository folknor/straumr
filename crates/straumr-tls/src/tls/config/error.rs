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

/// A setting or a combination of them that cannot be used.
///
/// It comes from the `build` of [`ClientConfigBuilder`] and [`ServerConfigBuilder`],
/// [`ClientPolicy::offer`], staple validation and the ureq connector.
#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum ConfigError {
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
    IdentityNotPermitted(crate::tls::IdentityRefusal),
    /// The policy leaves no cipher suite for the versions it permits, or for a server none
    /// of the kind that its key needs.
    NoUsableCipherSuites,
    /// `h2` is among the ALPN protocols of a client that offers TLS 1.2 without
    /// `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256`, or with neither P-256 nor P-384.
    /// RFC 9113 section 9.2.2 demands P-256, and we depart from it by accepting P-384 instead.
    /// Choose a policy that offers both in TLS 1.2, use a TLS 1.3-only
    /// policy, or omit `h2`.
    Http2Baseline(Http2Baseline),
    /// Requesting or sending a stapled CRL needs TLS 1.3.
    CrlWithoutTls13,
    /// A first key share policy needs TLS 1.3.
    FirstSharesWithoutTls13,
    /// A client that verifies its server was to be bound without a name to verify.
    NameRequired,
    /// Allowing legacy master secrets needs TLS 1.2.
    LegacyEmsWithoutTls12,
    /// An ALPN protocol at zero-based `index` is empty or longer than 255 bytes.
    AlpnName { index: usize, length: usize },
    /// The client offer exceeds 49151 bytes, including one length byte per protocol.
    AlpnOffer { size: usize, maximum: usize },
    /// The platform or a verifier of the caller's decides about servers, and something else
    /// that decides trust is also configured: CRLs, a
    /// pinned verification time, a policy that permits other signatures on certificates
    /// than the public profile, a certificate verifier or, where TLS 1.3 is
    /// offered, a request for a stapled CRL. An
    /// [`IssuerPolicy`](straumr_pki::IssuerPolicy) that refuses anything is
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
    /// The policy does not permit the signature on this certificate of the [`Identity`], by
    /// the issuer that the chain shows, and the chain has no other way around it. A peer with
    /// the same policy would refuse it. Whoever trusts the leaf as itself does not need its
    /// issuers, and what is not in the chain is not judged.
    IdentityIssuerNotPermitted { index: crate::tls::IdentityIndex },
    /// A connector for any server was given an [`Identity`]. Each of them could ask for it,
    /// wherever a redirect leads.
    ConnectorIdentity,
    /// A connector for HTTP/1.1 was given another ALPN protocol.
    ConnectorAlpn,
}

impl core::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let text = match self {
            ConfigError::StapledCrl(_) => "stapled_crl cannot be used",
            ConfigError::StapledCrlUndated => "stapled_crl does not say when it expires",
            ConfigError::StapledOcsp(_) => "stapled_ocsp_response cannot be used",
            ConfigError::IdentityIssuerNotPermitted { index } => {
                return write!(
                    f,
                    "the policy does not permit the issuer of certificate {index} of the identity"
                );
            }
            ConfigError::ConnectorIdentity => {
                "a connector for any server cannot have a client identity"
            }
            ConfigError::ConnectorAlpn => "the connector speaks http/1.1 alone",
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
            ConfigError::InvalidServerName(_) => "the server name cannot be used",
            ConfigError::NoUsableGroups => "no usable key-exchange group",
            ConfigError::NoUsableVersions => "no TLS version is left",
            ConfigError::NotInProfile(setting) => {
                let why = setting.why_not();
                match setting {
                    PolicySetting::Versions(version) => return write!(f, "{why} ({version:?})"),
                    PolicySetting::KeyExchangeGroups(group) | PolicySetting::FirstShares(group) => {
                        return write!(f, "{why} ({group})");
                    }
                    PolicySetting::CipherSuites(suite) => return write!(f, "{why} ({suite:?})"),
                    _ => why,
                }
            }
            ConfigError::NoUsableSignatureSchemes => {
                "the policy permits no handshake signature in a usable TLS version"
            }

            ConfigError::IdentityNotPermitted(why) => {
                return write!(
                    f,
                    "the identity cannot sign in any requested version, {why}"
                );
            }
            ConfigError::NoUsableCipherSuites => "the policy leaves no usable cipher suite",
            ConfigError::Http2Baseline(missing) => match missing {
                Http2Baseline::Both => {
                    "offering h2 with TLS 1.2 requires P-256 or P-384 and TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
                }
                Http2Baseline::Curve => {
                    "the h2 baseline for TLS 1.2 requires P-256 or P-384 and TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, missing both curves"
                }
                Http2Baseline::Suite => {
                    "the h2 baseline for TLS 1.2 requires P-256 or P-384 and TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, missing the cipher suite"
                }
            },
            ConfigError::NameRequired => "verification requires a reference name",
            ConfigError::FirstSharesWithoutTls13 => "first key shares require TLS 1.3",
            ConfigError::CrlWithoutTls13 => "a stapled CRL requires TLS 1.3",
            ConfigError::LegacyEmsWithoutTls12 => {
                "allowing a legacy master secret requires TLS 1.2"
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
            _ => None,
        }
    }
}

/// Which parts of the HTTP/2 baseline are missing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Http2Baseline {
    Curve,
    Suite,
    Both,
}

impl From<straumr_pki::ConfigError> for ConfigError {
    fn from(error: straumr_pki::ConfigError) -> Self {
        use straumr_pki::ConfigError as E;
        match error {
            E::IssuerConflict => Self::NotInProfile(crate::tls::PolicySetting::Issuers),
            E::StapledCrl(e) => Self::StapledCrl(e),
            E::StapledCrlUndated => Self::StapledCrlUndated,
        }
    }
}
