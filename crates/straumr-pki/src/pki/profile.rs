//! Which certificate statements can authorize which roles.
use crate::x509::{
    CaStatus, ExtendedKeyUsage, KeyPurpose, KeyUsage, UnsupportedExtension, cert, extension,
};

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
pub(crate) enum CertRole {
    Anchor,
    Intermediate,
    Leaf,
    OcspResponder,
}

impl CertRole {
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

impl CertRole {
    pub(crate) fn permits(self, status: CaStatus, usage: KeyUsage) -> bool {
        let role = self;
        use crate::x509::KeyUsageBit::KeyCertSign;

        let declared_ca = matches!(status, CaStatus::Ca { .. });
        match role {
            CertRole::Anchor | CertRole::Intermediate => {
                (declared_ca
                    || matches!((status, role), (CaStatus::LegacyUnstated, CertRole::Anchor)))
                    && role.permits_usage(usage)
            }
            CertRole::Leaf => declared_ca || !usage.is_set(KeyCertSign),
            CertRole::OcspResponder => !declared_ca && !usage.is_set(KeyCertSign),
        }
    }
}
impl CertRole {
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

    pub(crate) fn permits_extension(self, kind: extension::Kind<'_>) -> bool {
        use extension::Kind::*;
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
        extensions: impl Iterator<Item = (extension::Kind<'a>, extension::Processing)>,
    ) -> Result<(), UnsupportedExtension> {
        for (kind, processing) in extensions {
            if processing != extension::Processing::Understood || !self.permits_extension(kind) {
                return Err(kind.oid().into());
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::CertRole::*;
    use crate::x509::{
        CaStatus, ExtendedKeyUsage, KeyPurpose, KeyUsage, KeyUsageBits, extension::Kind, oid,
    };
    use alloc::vec;

    #[test]
    fn critical_certificate_extensions_by_role() {
        let profiles = [Anchor, Intermediate, Leaf, OcspResponder];
        for (id, expected) in [
            (oid::BASIC_CONSTRAINTS, [true; 4]),
            (oid::KEY_USAGE, [true; 4]),
            (oid::EXT_KEY_USAGE, [true; 4]),
            (oid::SUBJECT_ALT_NAME, [true; 4]),
            (oid::NAME_CONSTRAINTS, [true, true, true, false]),
            (oid::CERTIFICATE_POLICIES, [false, true, true, false]),
            (oid::POLICY_MAPPINGS, [false, true, true, false]),
            (oid::POLICY_CONSTRAINTS, [true, true, true, false]),
            (oid::INHIBIT_ANY_POLICY, [true, true, true, false]),
            (oid::ID_PKIX_OCSP_NOCHECK, [false, false, false, true]),
            (oid::ID_PKIX_OCSP_NONCE, [false; 4]),
            (oid::SUBJECT_KEY_IDENTIFIER, [false; 4]),
            (oid::AUTHORITY_KEY_IDENTIFIER, [false; 4]),
            (oid::CRL_DISTRIBUTION_POINTS, [false; 4]),
            (oid::SCT_LIST, [false; 4]),
            (oid::CT_POISON, [false; 4]),
        ] {
            assert_eq!(
                profiles.map(|profile| profile.permits_extension(Kind::of(id))),
                expected,
                "{id:?}"
            );
        }
    }

    #[test]
    fn ca_status_role_permissions() {
        use CaStatus::*;

        let missing = KeyUsage::Absent;
        let signing = KeyUsage::Present(KeyUsageBits::KEY_CERT_SIGN);
        let digital = KeyUsage::Present(KeyUsageBits::DIGITAL_SIGNATURE);

        assert!(Anchor.permits(LegacyUnstated, missing));
        assert!(!Intermediate.permits(LegacyUnstated, missing));
        assert!(!Anchor.permits(LegacyUnstated, digital));
        assert!(!Anchor.permits(EndEntity, signing));
        assert!(!Leaf.permits(EndEntity, signing));
        assert!(!OcspResponder.permits(EndEntity, signing));
        assert!(OcspResponder.permits(EndEntity, missing));
        let ca = Ca {
            path_len: Some(crate::x509::CertificateCount(0)),
        };
        assert!(Intermediate.permits(ca, missing));
        assert!(!Intermediate.permits(ca, digital));
        assert!(!OcspResponder.permits(ca, digital));
    }

    #[test]
    fn extended_key_usage_policy_by_role() {
        let wildcard = ExtendedKeyUsage::Present(vec![KeyPurpose::ANY]);
        let server = ExtendedKeyUsage::Present(vec![KeyPurpose::SERVER_AUTH]);
        let responder = ExtendedKeyUsage::Present(vec![KeyPurpose::OCSP_SIGNING]);
        for (role, purpose, absent, any, server_ok) in [
            (Anchor, KeyPurpose::SERVER_AUTH, true, true, true),
            (Intermediate, KeyPurpose::SERVER_AUTH, true, true, true),
            (Leaf, KeyPurpose::SERVER_AUTH, true, false, true),
            (Leaf, KeyPurpose::CLIENT_AUTH, true, false, false),
            (OcspResponder, KeyPurpose::OCSP_SIGNING, false, false, false),
        ] {
            let permits = |eku| role.permits_eku(eku, &purpose);
            assert_eq!(permits(&ExtendedKeyUsage::Absent), absent);
            assert_eq!(permits(&wildcard), any);
            assert_eq!(permits(&server), server_ok);
            assert_eq!(permits(&responder), role == OcspResponder);
        }
    }
}
