//! What is granted to a subject, and the rules that decide whether this issuer may grant it.
use super::{IssueError, Issuer};
use crate::pki::name_constraints::permits_grant;
use crate::pki::profile::CaRole;
use crate::x509::cert::{Issuance, SigningWindow, check_tbs_for_signing};
use crate::x509::extension::{self, check_extensions, parse_basic_constraints, parse_key_usage};
use crate::x509::fault::{ExtensionsField, NameField};
use crate::x509::{
    AuthorizedRequest, Certificate, DeclaredRole, Error, ExtendedKeyUsage, Extension, GeneralName,
    KeyIdentifier, KeyPurpose, KeyUsageBit, KeyUsageBits, ParseLimit, Prepared, SerialNumber,
    SignatureAlgorithm, ToName, Validity, oid,
};
use alloc::vec::Vec;
use straumr_crypto::der::encode_sequence;
use straumr_crypto::keys::AnyPublicKey;

/// The subject and the grant. There is no field for the issuer's name.
pub struct Profile<'a> {
    pub(super) subject: &'a dyn ToName,
    pub(super) key: &'a AnyPublicKey,
    pub(super) validity: &'a Validity,
    pub(super) serial: SerialNumber,
    pub(super) extensions: Vec<Extension>,
}
impl<'a> Profile<'a> {
    pub fn new(
        subject: &'a dyn ToName,
        key: &'a AnyPublicKey,
        validity: &'a Validity,
        serial: impl Into<SerialNumber>,
        role: DeclaredRole,
    ) -> Self {
        Self::from_extensions(
            subject,
            key,
            validity,
            serial,
            &[extension::basic_constraints(role)],
        )
    }
    /// Read the grant from extensions. An omitted basicConstraints means
    /// end entity. The same issuance checks apply to caller-encoded DER.
    pub fn from_extensions(
        subject: &'a dyn ToName,
        key: &'a AnyPublicKey,
        validity: &'a Validity,
        serial: impl Into<SerialNumber>,
        extensions: &[Extension],
    ) -> Self {
        Self {
            subject,
            key,
            validity,
            serial: serial.into(),
            extensions: extensions.to_vec(),
        }
    }
    pub fn with_names(mut self, names: &[GeneralName]) -> Result<Self, Error> {
        ParseLimit::Hosts.check(names.len())?;
        if !names.is_empty() {
            let mut san = extension::subject_alt_name(names)?;
            san.critical = self.subject.to_name()?.is_empty();
            self.extensions.push(san);
        }
        Ok(self)
    }
    pub fn from_request(
        request: AuthorizedRequest<'a>,
        validity: &'a Validity,
        serial: impl Into<SerialNumber>,
    ) -> Result<Self, Error> {
        let grant = request.grant();
        Self::new(
            grant.subject(),
            grant.public_key(),
            validity,
            serial,
            grant.role(),
        )
        .with_names(grant.alt_names())
    }
}

impl Profile<'_> {
    pub(super) fn prepare(
        mut self,
        authority: Option<&Issuer<'_>>,
        algorithm: SignatureAlgorithm,
    ) -> Result<Prepared<Certificate, IssueError>, IssueError> {
        let subject = self.subject.to_field(NameField::Subject)?;
        let issuer = authority.map_or_else(|| subject.clone(), |a| a.certificate().subject());
        issuer.check_for_signing(NameField::Issuer)?;
        subject.check_for_signing(NameField::Subject)?;
        check_extensions(ExtensionsField::Certificate, &self.extensions)?;
        let ca = self.complete(authority)?;
        let algid = algorithm.algorithm_identifier();
        let tbs = Issuance {
            issuer: &issuer,
            subject: &subject,
            key: self.key,
            validity: SigningWindow::new(self.validity)?,
            serial: self.serial.for_issuance()?,
            extensions: &self.extensions,
        }
        .encode(&algid);
        check_tbs_for_signing(&tbs, &algid, |san, ca_only, eku, names| {
            if (!ca && (ca_only || names.is_some())) || names.is_some_and(|nc| !nc.valid_bases()) {
                return Err(IssueError::Constraints);
            }
            if let Some(a) = authority {
                let parent = a.certificate().extended_key_usages();
                if let ExtendedKeyUsage::Present(purposes) = eku
                    && !matches!(parent, ExtendedKeyUsage::Absent)
                    && !parent.contains(&KeyPurpose::ANY)
                    && purposes.iter().any(|purpose| {
                        // Delegating the CA's own statuses takes nothing from its purposes
                        // (RFC 6960 §4.2.2.2), and a CA that had this one would be a
                        // responder of the CA above it.
                        let delegates = !ca && *purpose == KeyPurpose::OCSP_SIGNING;
                        !delegates && !parent.contains(purpose)
                    })
                {
                    return Err(IssueError::Usage);
                }
                let server = !ca && CaRole::Leaf.permits_eku(eku, &KeyPurpose::SERVER_AUTH);
                if let Some(nc) = a.certificate().name_constraints()
                    && !permits_grant(&subject, san, server, &nc)
                {
                    return Err(IssueError::Constraints);
                }
            }
            Ok(())
        })?;
        let key = authority.map_or(self.key, |a| a.certificate().decoded_key());
        Ok(Prepared::new(tbs, algorithm, key, |fields| {
            Ok(Certificate::from_der(encode_sequence(&fields))?)
        })?)
    }

    fn complete(&mut self, authority: Option<&Issuer<'_>>) -> Result<bool, IssueError> {
        let limit = if let Some(a) = authority {
            let limit = a.ca(KeyUsageBit::KeyCertSign)?;
            a.at(self.validity.not_before())?;
            a.at(self.validity.not_after())?;
            limit
        } else {
            None
        };
        let mut ca = false;
        let mut usage = None;
        for ext in &mut self.extensions {
            if ext.oid == oid::BASIC_CONSTRAINTS {
                if let DeclaredRole::Ca { path_len } = parse_basic_constraints(&ext.value)? {
                    ca = true;
                    if !ext.critical {
                        return Err(IssueError::Constraints);
                    }
                    if let Some(n) = limit {
                        let max = n.checked_sub(1).ok_or(IssueError::PathLength)?;
                        if path_len.is_some_and(|p| p > max) {
                            return Err(IssueError::PathLength);
                        }
                        if path_len.is_none() {
                            *ext = extension::basic_constraints(DeclaredRole::Ca {
                                path_len: Some(max),
                            });
                        }
                    }
                }
            } else if ext.oid == oid::KEY_USAGE {
                usage = Some(parse_key_usage(&ext.value)?);
            } else if ext.oid == oid::NAME_CONSTRAINTS && !ext.critical {
                return Err(IssueError::Constraints);
            }
        }
        if ca && matches!(self.key, AnyPublicKey::X25519(_)) {
            return Err(IssueError::Usage);
        }
        if let Some(u) = usage {
            use KeyUsageBit::*;
            let encryption = u.is_set(KeyEncipherment) || u.is_set(DataEncipherment);
            let agreement = u.is_set(KeyAgreement);
            let incompatible = match self.key {
                AnyPublicKey::X25519(_) => {
                    !agreement
                        || encryption
                        || u.is_set(DigitalSignature)
                        || u.is_set(NonRepudiation)
                        || u.is_set(CrlSign)
                }
                AnyPublicKey::Ecdsa(_) => encryption,
                AnyPublicKey::Rsa(_) => agreement,
                AnyPublicKey::RsaPss(..) | AnyPublicKey::MlDsa(_) => encryption || agreement,
            };
            if incompatible
                || u.is_set(KeyCertSign) != ca
                || ((u.is_set(EncipherOnly) || u.is_set(DecipherOnly)) && !u.is_set(KeyAgreement))
            {
                return Err(IssueError::Usage);
            }
        } else if ca {
            self.extensions.push(extension::key_usage(
                KeyUsageBits::KEY_CERT_SIGN
                    | KeyUsageBits::CRL_SIGN
                    | KeyUsageBits::DIGITAL_SIGNATURE,
            )?);
        }
        let ski = KeyIdentifier::of(self.key)?;
        for required in [
            extension::subject_key_identifier(&ski),
            extension::authority_key_identifier(authority.map_or(&ski, Issuer::identifier)),
        ] {
            match self.extensions.iter().find(|e| e.oid == required.oid) {
                None => self.extensions.push(required),
                Some(e) if e.critical || e.value != required.value => {
                    return Err(IssueError::Identifier);
                }
                _ => {}
            }
        }
        check_extensions(ExtensionsField::Certificate, &self.extensions)?;
        Ok(ca)
    }
}
