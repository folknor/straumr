use super::{Unsigned, signed};
use crate::issue::Profile;
use crate::x509::cert::{Issuance, SigningWindow, TbsInput, check_tbs_for_signing, encode_tbs};
use crate::x509::extension::{self, check_extensions, uri_dns_host};
use crate::x509::fault::{ExtensionsField, NameField};
use crate::x509::signer::check_issuance;
use crate::x509::{
    CertSigner, Certificate, CertificateInspection, DeclaredRole, DistinguishedName, DnsBase,
    EmailBase, EncodedName, Error, Extension, GeneralName, IpSubtree, SerialNumber,
    SignatureAlgorithm, Subtree, ToName, UriBase, Validity,
};
use alloc::vec::Vec;
use straumr_base::entropy::OsRng;
use straumr_crypto::der::encode_sequence;
use straumr_crypto::keys::{AnyPrivateKey, AnyPublicKey};
use straumr_crypto::rsa::RsaPrivateKey;

/// A critical basicConstraints and, if there are `names`, a non-critical
/// subjectAltName.
fn basic_extensions(role: DeclaredRole, names: &[GeneralName]) -> Result<Vec<Extension>, Error> {
    let mut extensions = alloc::vec![extension::basic_constraints(role)];
    if !names.is_empty() {
        extensions.push(extension::subject_alt_name(names)?);
    }
    Ok(extensions)
}

/// Basic extensions for names given as strings.
pub fn legacy_extensions(is_ca: bool, sans: &[&str]) -> Vec<Extension> {
    let role = if is_ca {
        DeclaredRole::Ca { path_len: None }
    } else {
        DeclaredRole::EndEntity
    };
    basic_extensions(role, &GeneralName::hosts(sans).unwrap()).unwrap()
}

/// Builds the DER `TBSCertificate` from pre-encoded issuer and subject names,
/// `SubjectPublicKeyInfo`, inner `signature` AlgorithmIdentifier, and an
/// arbitrary slice of v3 extensions.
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
        issuer: EncodedName(issuer_der),
        subject: EncodedName(subject_der),
        validity: &SigningWindow::new(validity)?,
        spki: spki_der,
        algorithm: sig_algid,
        extensions,
    }))
}

impl Profile<'_> {
    pub fn fixture_names(self, names: &[&str]) -> Result<Self, Error> {
        self.with_names(&GeneralName::hosts(names)?)
    }
}

impl Subtree {
    // Reader fixtures also encode constraint bases that are not names.
    pub fn fixture_bases(names: &[GeneralName]) -> Vec<Self> {
        names
            .iter()
            .map(|name| match name {
                GeneralName::Dns(text) => Self::Dns(DnsBase::from(text.as_str())),
                GeneralName::Email(text) => Self::Email(EmailBase::from(text.as_str())),
                GeneralName::Uri(text) => Self::UriHost(UriBase::from(
                    uri_dns_host(text.as_str()).unwrap_or(text.as_str()),
                )),
                GeneralName::DirectoryName(name) => Self::Directory(name.clone()),
                GeneralName::Ip(ip) => Self::Ip(
                    IpSubtree::new(*ip, if ip.is_ipv4() { 32 } else { 128 })
                        .expect("address width"),
                ),
            })
            .collect()
    }
}

impl Certificate {
    /// SAN-bearing server fixture. The CN alone is never a TLS identity.
    pub fn rsa_server_cert(
        key: &RsaPrivateKey,
        name: &DistinguishedName,
        validity: &Validity,
        host: &str,
    ) -> Certificate {
        let signer = CertSigner::Rsa(key);
        Certificate::fixture(
            &signer,
            name,
            Profile::new(
                name,
                &signer.public_key(),
                validity,
                1,
                DeclaredRole::EndEntity,
            )
            .fixture_names(&[host]),
        )
        .unwrap()
    }

    /// From bytes, and looked at only as far as an inspection does.
    pub fn fixture_with_extensions(
        signer: &CertSigner,
        issuer: &dyn ToName,
        subject: &dyn ToName,
        key: &AnyPublicKey,
        validity: &Validity,
        serial: u64,
        extensions: &[Extension],
    ) -> CertificateInspection {
        let algorithm = signer.algorithm_identifier();
        let tbs = build_tbs_raw(
            serial,
            issuer.to_name().unwrap().to_der(),
            subject.to_name().unwrap().to_der(),
            validity,
            &key.to_spki_der(),
            &algorithm,
            extensions,
        )
        .unwrap();
        let signature = signer.sign(&tbs).unwrap();
        CertificateInspection::from_der(signed(tbs, &algorithm, &signature)).unwrap()
    }

    /// Any grant under any issuer's name that a reader takes. An error of the grant is returned.
    pub fn fixture_tbs(
        algorithm: SignatureAlgorithm,
        issuer: &dyn ToName,
        grant: Result<Profile<'_>, Error>,
    ) -> Result<Unsigned<Certificate>, Error> {
        check_issuance(algorithm)?;
        let grant = grant?;
        let issuer = issuer.to_field(NameField::Issuer)?;
        let subject = grant.subject.to_field(NameField::Subject)?;
        let algid = algorithm.algorithm_identifier();
        let serial = grant.serial.for_issuance()?;
        issuer.check_for_signing(NameField::Issuer)?;
        subject.check_for_signing(NameField::Subject)?;
        check_extensions(ExtensionsField::Certificate, &grant.extensions)?;
        let tbs = Issuance {
            serial,
            issuer: &issuer,
            subject: &subject,
            key: grant.key,
            validity: SigningWindow::new(grant.validity)?,
            extensions: &grant.extensions,
        }
        .encode(&algid);
        check_tbs_for_signing(&tbs, &algid, |_, _, _, _| Ok::<_, Error>(()))?;
        Ok(Unsigned::new(tbs, algorithm, |fields| {
            Certificate::from_der(encode_sequence(&fields))
        }))
    }
    pub fn fixture(
        signer: &CertSigner,
        issuer: &dyn ToName,
        grant: Result<Profile<'_>, Error>,
    ) -> Result<Certificate, Error> {
        // system source: a fixture that is signed later accepts another RNG
        Self::fixture_tbs(signer.algorithm(), issuer, grant)?.sign_with_rng(signer, &mut OsRng)
    }
    pub fn fixture_self(
        signer: &CertSigner,
        subject: &dyn ToName,
        validity: &Validity,
        serial: impl Into<SerialNumber>,
        extensions: &[Extension],
    ) -> Result<Certificate, Error> {
        let name = subject.to_field(NameField::Subject)?;
        Self::fixture(
            signer,
            &name,
            Ok(Profile::from_extensions(
                &name,
                &signer.public_key(),
                validity,
                serial,
                extensions,
            )),
        )
    }
    pub fn fixture_self_hosts(
        signer: &CertSigner,
        subject: &dyn ToName,
        validity: &Validity,
        serial: impl Into<SerialNumber>,
        role: DeclaredRole,
        hosts: &[&str],
    ) -> Result<Certificate, Error> {
        let name = subject.to_field(NameField::Subject)?;
        Self::fixture(
            signer,
            &name,
            Profile::new(&name, &signer.public_key(), validity, serial, role).fixture_names(hosts),
        )
    }
    pub fn fixture_private(
        key: &AnyPrivateKey,
        subject: &dyn ToName,
        validity: &Validity,
        serial: impl Into<SerialNumber>,
        role: DeclaredRole,
        hosts: &[&str],
    ) -> Result<Certificate, Error> {
        Self::fixture_self_hosts(
            &CertSigner::try_from(key)?,
            subject,
            validity,
            serial,
            role,
            hosts,
        )
    }
}
