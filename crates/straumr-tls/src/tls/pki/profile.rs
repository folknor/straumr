//! Which certificate statements can authorize which roles.
use crate::x509::{CaStatus, ExtendedKeyUsage, KeyPurpose, KeyUsage, UnsupportedExtension, cert};

/// The TLS authentication purpose applies to every issuer on the path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ChainPurpose {
    Server,
    Client,
}

impl ChainPurpose {
    pub(crate) fn required_eku(self) -> KeyPurpose {
        match self {
            Self::Server => KeyPurpose::SERVER_AUTH,
            Self::Client => KeyPurpose::CLIENT_AUTH,
        }
    }
}

/// The certificate's position determines critical extension processing,
/// issuing authority and permitted key usages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CaRole {
    Anchor,
    Intermediate,
    Leaf,
    OcspResponder,
}

impl CaRole {
    pub(crate) fn permits_eku(self, eku: &ExtendedKeyUsage, purpose: &KeyPurpose) -> bool {
        match self {
            Self::Anchor | Self::Intermediate => {
                matches!(eku, ExtendedKeyUsage::Absent)
                    || eku.contains(&KeyPurpose::ANY)
                    || eku.contains(purpose)
            }
            Self::Leaf => matches!(eku, ExtendedKeyUsage::Absent) || eku.contains(purpose),
            Self::OcspResponder => purpose == &KeyPurpose::OCSP_SIGNING && eku.contains(purpose),
        }
    }

    pub(crate) fn permits_usage(self, usage: KeyUsage) -> bool {
        use crate::x509::KeyUsageBit::*;
        match self {
            Self::Anchor | Self::Intermediate => usage.permits(KeyCertSign),
            Self::Leaf => usage.permits(DigitalSignature),
            Self::OcspResponder => usage.permits(DigitalSignature) || usage.permits(NonRepudiation),
        }
    }
}

impl CaStatus {
    pub(crate) fn permits(self, usage: KeyUsage, role: CaRole) -> bool {
        use crate::x509::KeyUsageBit::KeyCertSign;

        let declared_ca = matches!(self, Self::Ca { .. });
        match role {
            CaRole::Anchor | CaRole::Intermediate => {
                (declared_ca || matches!((self, role), (Self::LegacyUnstated, CaRole::Anchor)))
                    && role.permits_usage(usage)
            }
            CaRole::Leaf => declared_ca || !usage.is_set(KeyCertSign),
            CaRole::OcspResponder => !declared_ca && !usage.is_set(KeyCertSign),
        }
    }
}
impl CaRole {
    /// Refuses a critical extension that cannot be processed: one that nobody here knows, or
    /// not in this role, or one with something in it that nobody here knows, such as a policy
    /// qualifier or an `otherName`. RFC 5280 §4.2 asks this of whoever relies on the
    /// certificate. It says nothing against the certificate, so a strict reader lets it pass,
    /// and whoever goes on to trust one has to come here.
    pub(crate) fn check_critical_extensions(
        self,
        cert: &cert::CertFields<'_>,
    ) -> Result<(), UnsupportedExtension> {
        for extension in &cert.critical {
            let understood = extension.processing == cert::Processing::Understood;
            if !understood || !extension.kind.permits(self) {
                return Err(extension.kind.oid().into());
            }
        }
        Ok(())
    }
}
