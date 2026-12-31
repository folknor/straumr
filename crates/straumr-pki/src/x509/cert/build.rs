//! Certificate issuance and assembly.

use alloc::vec::Vec;

use super::parse::check_tbs_for_signing;
use super::{Certificate, SubjectAltNames};
#[cfg(any(test, feature = "test-support"))]
#[cfg(test)]
use crate::x509::Fault;
use crate::x509::extension;
use crate::x509::fault::{ExtensionsField, NameField};
#[cfg(test)]
use crate::x509::oid;
#[cfg(any(test, feature = "test-support"))]
use crate::x509::{CertSigner, GeneralName, SerialNumber, ToName};
use crate::x509::{DeclaredRole, Error, Extension, Name, SignatureAlgorithm, Validity};
#[cfg(any(test, feature = "test-support"))]
use straumr_crypto::der::encode_bit_string;
use straumr_crypto::der::{encode_context, encode_integer, encode_sequence};
#[cfg(any(test, feature = "test-support"))]
use straumr_crypto::keys::AnyPrivateKey;
use straumr_crypto::keys::AnyPublicKey;

#[test]
fn normalized_certificate_names() {
    let hosts = [
        "BÜCHER.example.",
        "xn--bcher-kva.example",
        "::1",
        "*.EXAMPLE.org.",
    ];
    assert_eq!(
        GeneralName::hosts(hosts).unwrap(),
        [
            GeneralName::Dns("xn--bcher-kva.example".into()),
            GeneralName::Ip(core::net::Ipv6Addr::LOCALHOST.into()),
            GeneralName::Dns("*.example.org".into()),
        ]
    );
    let repeated = core::iter::repeat_n("host.example", 4096);
    assert_eq!(
        crate::ident::ReferenceName::parse_hosts(repeated.clone())
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        crate::ident::ReferenceName::parse_hosts(repeated.chain(["host.example"])),
        Err(Error::LimitExceeded(crate::x509::ParseLimit::Hosts))
    );
    assert_eq!(
        crate::ident::ReferenceName::parse_hosts(hosts).err(),
        Some(Error::Malformed(Fault::HostName))
    );
    assert_eq!(
        GeneralName::hosts(["*.127.0.0.1"]).err(),
        Some(Error::Malformed(Fault::WildcardAddress))
    );
}

#[test]
fn wildcard_counts_towards_the_normalized_dns_length() {
    let label = "a".repeat(62);
    let suffix = alloc::format!("{label}.{label}.{label}.{label}");
    let pattern = alloc::format!("*.{suffix}");
    assert_eq!(pattern.len(), 253);
    let rooted = alloc::format!("{pattern}.");
    assert_eq!(
        GeneralName::hosts([&rooted]).unwrap(),
        [GeneralName::Dns(pattern.into())]
    );
    // One more byte still fits the last label and the suffix alone.
    let longer = alloc::format!("{suffix}b");
    assert!(GeneralName::hosts([&longer]).is_ok());
    assert_eq!(
        GeneralName::hosts([&alloc::format!("*.{longer}")]),
        Err(Error::Malformed(Fault::HostName))
    );
}

/// A critical basicConstraints and, if there are `names`, a non-critical
/// subjectAltName.
#[cfg(any(test, feature = "test-support"))]
fn basic_extensions(role: DeclaredRole, names: &[GeneralName]) -> Result<Vec<Extension>, Error> {
    let mut extensions = alloc::vec![extension::basic_constraints(role)];
    if !names.is_empty() {
        extensions.push(extension::subject_alt_name(names)?);
    }
    Ok(extensions)
}

/// Basic extensions for names given as strings.
#[cfg(any(test, feature = "test-support"))]
pub fn legacy_extensions(is_ca: bool, sans: &[&str]) -> Vec<Extension> {
    let role = if is_ca {
        DeclaredRole::Ca { path_len: None }
    } else {
        DeclaredRole::EndEntity
    };
    basic_extensions(role, &GeneralName::hosts(sans).unwrap()).unwrap()
}

struct SigningWindow(Vec<u8>);
impl SigningWindow {
    fn new(validity: &Validity) -> Result<Self, Error> {
        let bytes = validity.to_der()?;
        Ok(Self(bytes))
    }
}

struct Issuance<'a> {
    issuer: &'a Name,
    subject: &'a Name,
    key: &'a AnyPublicKey,
    validity: SigningWindow,
    serial: crate::x509::serial::IssuableSerial,
    extensions: &'a [Extension],
}

#[derive(Clone, Copy)]
struct TbsInput<'a> {
    serial: &'a [u8],
    issuer: crate::x509::NameRef<'a>,
    subject: crate::x509::NameRef<'a>,
    validity: &'a SigningWindow,
    spki: &'a [u8],
    algorithm: &'a [u8],
    extensions: &'a [Extension],
}

impl Issuance<'_> {
    fn encode(&self, algorithm: &[u8]) -> Vec<u8> {
        encode_tbs(TbsInput {
            serial: self.serial.magnitude(),
            issuer: self.issuer.encoded(),
            subject: self.subject.encoded(),
            validity: &self.validity,
            spki: &self.key.to_spki_der(),
            algorithm,
            extensions: self.extensions,
        })
    }
}

/// Builds the DER `TBSCertificate` from pre-encoded issuer and subject names,
/// `SubjectPublicKeyInfo`, inner `signature` AlgorithmIdentifier, and an
/// arbitrary slice of v3 extensions.
#[cfg(any(test, feature = "test-support"))]
pub fn build_tbs_raw(
    serial: impl Into<SerialNumber>,
    issuer_der: &[u8],
    subject_der: &[u8],
    validity: &Validity,
    spki_der: &[u8],
    sig_algid: &[u8],
    extensions: &[Extension],
) -> Result<Vec<u8>, Error> {
    Ok(encode_tbs(TbsInput {
        serial: serial.into().magnitude(),
        issuer: crate::x509::EncodedName(issuer_der),
        subject: crate::x509::EncodedName(subject_der),
        validity: &SigningWindow(validity.to_der()?),
        spki: spki_der,
        algorithm: sig_algid,
        extensions,
    }))
}

fn encode_tbs(input: TbsInput<'_>) -> Vec<u8> {
    let TbsInput {
        serial,
        issuer,
        subject,
        validity,
        spki,
        algorithm,
        extensions,
    } = input;
    let mut body = Vec::new();
    body.extend_from_slice(&encode_context::<0>(&encode_integer(&[
        super::Version::V3 as u8
    ]))); // version v3
    body.extend_from_slice(&encode_integer(serial));
    body.extend_from_slice(algorithm);
    body.extend_from_slice(issuer.as_bytes());
    body.extend_from_slice(&validity.0);
    body.extend_from_slice(subject.as_bytes());
    body.extend_from_slice(spki);
    // RFC 5280 §4.1.2.9: `Extensions ::= SEQUENCE SIZE (1..MAX)` - a
    // present-but-empty extensions block is malformed (and the parser
    // rejects it), so omit the OPTIONAL `[3]` field entirely when the
    // caller supplies no extensions.
    if !extensions.is_empty() {
        body.extend_from_slice(&extension::encode_extensions_field(extensions));
    }
    encode_sequence(&body)
}

/// Refuses to sign, in a certificate or a request, an extension that comes twice
/// (RFC 5280 §4.2), more of them than are read here, and a `subjectAltName` with an
/// entry that is malformed or names nobody (§4.2.1.6).
pub(in crate::x509) fn check_extensions(
    field: ExtensionsField,
    extensions: &[Extension],
) -> Result<(), Error> {
    for (i, entry) in extensions.iter().enumerate() {
        let seen = extensions[..i].iter().map(|other| other.oid.as_oid());
        extension::admit_extension(field, seen, entry.oid.as_oid())?;
    }
    match extensions
        .iter()
        .find(|e| e.oid == extension::Kind::San.oid())
    {
        Some(names) => SubjectAltNames::check_for_signing(&names.value),
        None => Ok(()),
    }
}

#[cfg(any(test, feature = "test-support"))]
mod fixtures;
#[cfg(test)]
mod tests;

use crate::pki::profile::CaRole;
use crate::x509::{
    CaStatus, ExtendedKeyUsage, IssueError, Issuer, KeyIdentifier, KeyPurpose, KeyUsageBit,
    KeyUsageBits, Prepared, Profile, oid as ids,
};

impl Profile<'_> {
    pub(in crate::x509) fn prepare(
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
                    && !crate::pki::name_constraints::permits_grant(&subject, san, server, &nc)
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
            if ext.oid == ids::BASIC_CONSTRAINTS {
                if let CaStatus::Ca { path_len } = extension::parse_ca_status(&ext.value)? {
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
            } else if ext.oid == ids::KEY_USAGE {
                usage = Some(extension::parse_key_usage(&ext.value)?);
            } else if ext.oid == ids::NAME_CONSTRAINTS && !ext.critical {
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
