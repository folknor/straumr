//! Which extensions of a certificate this crate knows, and what they say.
//!
//! [`Kind`] is the one table of them. Whoever adds one has to say there how it is written and
//! read, and the compiler then asks every layer above what it makes of it.
use super::basic::parse_basic_constraints;
use super::constraints::parse_name_constraints;
use super::identifiers::parse_subject_key_identifier;
use super::policies::{
    parse_certificate_policies, parse_inhibit_any_policy, parse_policy_constraints,
    parse_policy_mappings,
};
use super::purposes::parse_extended_key_usages;
use super::usage::parse_key_usage;
use super::{
    DeclaredRole, ExtendedKeyUsage, ExtensionRef, KeyIdentifier, KeyUsage, NameConstraints,
    Policies, PolicyConstraints, SubjectAltNames,
};
use crate::x509::sct::sct_list_from_extension;
use crate::x509::{Error, SctList, oid};
use alloc::vec::Vec;
use straumr_crypto::der::Oid;

/// Whether this crate can do what an extension asks of whoever relies on the certificate.
/// It is no fault of the certificate if not, and matters only where the extension is critical.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Processing {
    Understood,
    /// Nobody here knows the extension, or something in it.
    Unsupported,
}

/// An extension that is marked critical. `CertRole::check_critical_extensions` judges it.
#[derive(Clone, Copy, Debug)]
pub(crate) struct CriticalExtension<'a> {
    pub kind: Kind<'a>,
    pub processing: Processing,
}

/// What an extension says that has no part in trust, or what is wrong with it. Only whoever
/// asks for it is told of the fault.
pub(in crate::x509) type Informative<T> = Result<T, Error>;

/// A critical extension has to be understood, so there the fault is one of the certificate.
fn informative<T>(read: Result<T, Error>, critical: bool) -> Result<Informative<T>, Error> {
    match read {
        Err(error) if critical => Err(error),
        read => Ok(read),
    }
}

/// The contents of the extensions this crate knows.
#[derive(Default)]
pub(in crate::x509) struct Contents<'a> {
    /// `None` without basicConstraints. What that means depends on the version.
    pub(in crate::x509) role: Option<DeclaredRole>,
    pub(in crate::x509) usage: KeyUsage,
    pub(in crate::x509) eku: ExtendedKeyUsage,
    pub(in crate::x509) names: Option<NameConstraints>,
    pub(in crate::x509) policies: Policies,
    pub(in crate::x509) san: SubjectAltNames<'a>,
    pub(in crate::x509) critical: Vec<CriticalExtension<'a>>,
    pub(in crate::x509) ocsp_nocheck: bool,
    pub(in crate::x509) ca_only: bool,
    pub(in crate::x509) ski: Option<Informative<KeyIdentifier>>,
    pub(in crate::x509) scts: Option<Informative<SctList>>,
    pub(in crate::x509) counters: Option<PolicyConstraints>,
}

#[derive(Clone, Copy)]
pub(in crate::x509) enum Criticality {
    Critical,
    Ordinary,
    Never,
}

/// One decision for decoding, writing and processing a certificate extension.
/// A decoder can further refuse processing for an unknown qualifier or name.
macro_rules! registry {
    ($out:ident, $value:ident, $marked:ident; $($kind:ident $id:ident $critical:ident $ca:literal $decode:block)+) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub(crate) enum Kind<'a> { $($kind,)+ Unknown(Oid<'a>) }
        impl<'a> Kind<'a> {
            #[deny(unreachable_patterns)]
            pub(crate) fn of(id: Oid<'a>) -> Self {
                match id { $(oid::$id =>  Self::$kind,)+ id => Self::Unknown(id) }
            }
            pub(crate) const fn oid(self) -> Oid<'a> {
                match self { $(Self::$kind => oid::$id,)+ Self::Unknown(id) => id }
            }
            pub(in crate::x509) fn criticality(self) -> Criticality {
                match self { $(Self::$kind => Criticality::$critical,)+ Self::Unknown(_) => Criticality::Ordinary }
            }
            pub(crate) fn write_critical(self) -> bool { matches!(self.criticality(), Criticality::Critical) }
            fn decode(
                self,
                $out: &mut Contents<'a>,
                $value: &'a [u8],
                $marked: bool,
            ) -> Result<Processing, Error> {
                match self {
                    $(Self::$kind => { $out.ca_only |= $ca; $decode },)+
                    Self::Unknown(_) => Ok(Processing::Unsupported),
                }
            }
        }
        #[cfg(test)]
        const KNOWN: &[Kind<'static>] = &[$(Kind::$kind),+];
    }
}

use Processing::Understood;
registry! { out, value, critical;
    Basic BASIC_CONSTRAINTS Critical false {
        out.role = Some(parse_basic_constraints(value)?);
        Ok(Understood)
    }
    Usage KEY_USAGE Critical false {
        out.usage = parse_key_usage(value)?;
        Ok(Understood)
    }
    Extended EXT_KEY_USAGE Ordinary false {
        out.eku = parse_extended_key_usages(value)?;
        Ok(Understood)
    }
    San SUBJECT_ALT_NAME Ordinary false {
        out.san.decode(value)
    }
    Names NAME_CONSTRAINTS Critical true {
        out.names = Some(parse_name_constraints(value)?);
        Ok(Understood)
    }
    Policies CERTIFICATE_POLICIES Ordinary false {
        let (oids, processing) = parse_certificate_policies(value)?;
        out.policies.oids = oids;
        Ok(processing)
    }
    Mappings POLICY_MAPPINGS Critical true {
        out.policies.mappings = parse_policy_mappings(value)?;
        Ok(Understood)
    }
    Constraints POLICY_CONSTRAINTS Critical false {
        let constraints = parse_policy_constraints(value)?;
        let counters = constraints.counters();
        out.policies.limits.explicit = counters.require_explicit;
        out.policies.limits.mapping = counters.inhibit_mapping;
        out.counters = Some(constraints);
        Ok(Understood)
    }
    InhibitAny INHIBIT_ANY_POLICY Critical true {
        out.policies.limits.any = Some(parse_inhibit_any_policy(value)?);
        Ok(Understood)
    }
    NoCheck ID_PKIX_OCSP_NOCHECK Ordinary false {
        out.ocsp_nocheck = value == [5, 0];
        Ok(if out.ocsp_nocheck {
            Understood
        } else {
            Processing::Unsupported
        })
    }
    SubjectKey SUBJECT_KEY_IDENTIFIER Never false {
        out.ski = Some(informative(parse_subject_key_identifier(value), critical)?);
        Ok(Understood)
    }
    AuthorityKey AUTHORITY_KEY_IDENTIFIER Never false { Ok(Understood) }
    DistributionPoints CRL_DISTRIBUTION_POINTS Ordinary false { Ok(Understood) }
    Sct SCT_LIST Ordinary false {
        let list = sct_list_from_extension(value);
        out.scts = Some(informative(list, critical)?);
        Ok(Understood)
    }
    Poison CT_POISON Critical false { Ok(Understood) }
}

impl<'a> Contents<'a> {
    pub(in crate::x509) fn extension(&mut self, extension: ExtensionRef<'a>) -> Result<(), Error> {
        let kind = Kind::of(extension.id);
        let processing = kind.decode(self, extension.value, extension.critical)?;
        if extension.critical {
            self.critical.push(CriticalExtension { kind, processing });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn certificate_identifiers_round_trip() {
        for &kind in KNOWN {
            assert_eq!(Kind::of(kind.oid()), kind);
        }
        let unknown = oid::CRL_NUMBER;
        assert_eq!(Kind::of(unknown), Kind::Unknown(unknown));
        assert_eq!(Kind::of(unknown).oid(), unknown);
    }
}
