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

impl CaRole {
    pub(crate) fn permits(self, status: CaStatus, usage: KeyUsage) -> bool {
        let role = self;
        use crate::x509::KeyUsageBit::KeyCertSign;

        let declared_ca = matches!(status, CaStatus::Ca { .. });
        match role {
            CaRole::Anchor | CaRole::Intermediate => {
                (declared_ca
                    || matches!((status, role), (CaStatus::LegacyUnstated, CaRole::Anchor)))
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
        self.check_critical(cert.critical.iter().map(|e| (e.kind, e.processing)))
    }

    pub(crate) fn permits_extension(self, kind: cert::Kind<'_>) -> bool {
        use cert::Kind::*;
        match kind {
            Basic | Usage | Extended | San => true,
            Names | Constraints | InhibitAny => self != Self::OcspResponder,
            Policies | Mappings => matches!(self, Self::Intermediate | Self::Leaf),
            NoCheck => self == Self::OcspResponder,
            SubjectKey | AuthorityKey | DistributionPoints | Sct | Poison | Unknown(_) => false,
        }
    }

    pub(crate) fn check_critical<'a>(
        self,
        extensions: impl Iterator<Item = (cert::Kind<'a>, cert::Processing)>,
    ) -> Result<(), UnsupportedExtension> {
        for (kind, processing) in extensions {
            if processing != cert::Processing::Understood || !self.permits_extension(kind) {
                return Err(kind.oid().into());
            }
        }
        Ok(())
    }
}
