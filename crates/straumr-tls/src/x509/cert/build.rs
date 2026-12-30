//! Certificate issuance and assembly.

use alloc::vec::Vec;

use super::parse::check_tbs_for_signing;
use super::{Certificate, SubjectAltNames};
use crate::x509::extension;
use crate::x509::fault::{ExtensionsField, NameField};
#[cfg(test)]
use crate::x509::oid;
use crate::x509::{
    AuthorizedRequest, CertSigner, DeclaredRole, Error, Extension, Fault, GeneralName, Name,
    SerialNumber, SignatureAlgorithm, ToName, Validity,
};
#[cfg(test)]
use straumr_crypto::der::encode_bit_string;
use straumr_crypto::der::{encode_context, encode_integer, encode_sequence};
use straumr_crypto::keys::{AnyPrivateKey, AnyPublicKey};
use straumr_crypto::rsa::{RsaPrivateKey, RsaPublicKey};

#[derive(Clone, Copy)]
pub(crate) enum HostInput {
    Concrete,
    Patterns,
}

/// Fields for issuing a certificate with the default extension plan.
pub struct Issue<'a, S> {
    pub issuer: &'a dyn ToName,
    pub subject: &'a dyn ToName,
    pub subject_key: &'a AnyPublicKey,
    pub validity: &'a Validity,
    pub serial: S,
    pub role: DeclaredRole,
    pub dns_names: &'a [&'a str],
}

/// The names of a certificate or request from strings: addresses, and DNS names
/// as [`ReferenceName`](crate::ident::ReferenceName) maps them. What is neither
/// is [`Fault::HostName`]. Loopback identities accept only concrete hosts.
/// Issuers and requests can additionally certify an entire leftmost wildcard
/// label.
pub(in crate::x509) fn names_from_strings(
    names: impl IntoIterator<Item = impl AsRef<str>>,
    mode: HostInput,
) -> Result<Vec<GeneralName>, Error> {
    use crate::ident::ReferenceName;

    let mut result = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for (index, host) in names.into_iter().enumerate() {
        crate::x509::ParseLimit::Hosts.check(index + 1)?;
        let host = host.as_ref();
        let pattern = match mode {
            HostInput::Patterns => crate::ident::PresentedDns::split_pattern(host),
            _ => None,
        };
        let wildcard = pattern.is_some();
        let value = pattern.unwrap_or(host);
        let name = ReferenceName::parse(value).map_err(|_| Error::Malformed(Fault::HostName))?;
        if !seen.insert((wildcard, name.clone())) {
            continue;
        }
        let san = match name {
            ReferenceName::Dns(dns) if wildcard => {
                // Even a one-byte label needs room for itself and the dot.
                let pattern = alloc::format!("*.{}", dns.as_str());
                if !idna::uts46::verify_dns_length(&pattern, false) {
                    return Err(Error::Malformed(Fault::HostName));
                }
                GeneralName::Dns(pattern)
            }
            ReferenceName::Dns(dns) => GeneralName::Dns(dns.into()),
            ReferenceName::Ip(_) if wildcard => {
                return Err(Error::Malformed(Fault::WildcardAddress));
            }
            ReferenceName::Ip(ip) => GeneralName::Ip(ip),
        };
        result.push(san);
    }
    Ok(result)
}

#[test]
fn normalized_certificate_names() {
    let hosts = [
        "BÜCHER.example.",
        "xn--bcher-kva.example",
        "::1",
        "*.EXAMPLE.org.",
    ];
    assert_eq!(
        names_from_strings(hosts, crate::x509::HostInput::Patterns).unwrap(),
        [
            GeneralName::Dns("xn--bcher-kva.example".into()),
            GeneralName::Ip(core::net::Ipv6Addr::LOCALHOST.into()),
            GeneralName::Dns("*.example.org".into()),
        ]
    );
    let repeated = core::iter::repeat_n("host.example", 4096);
    assert_eq!(
        names_from_strings(repeated.clone(), crate::x509::HostInput::Concrete)
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        names_from_strings(
            repeated.chain(["host.example"]),
            crate::x509::HostInput::Concrete
        ),
        Err(Error::LimitExceeded(crate::x509::ParseLimit::Hosts))
    );
    let refused = |names: &[&str], wildcards| {
        names_from_strings(
            names,
            if wildcards {
                crate::x509::HostInput::Patterns
            } else {
                crate::x509::HostInput::Concrete
            },
        )
        .err()
    };
    assert_eq!(
        refused(&hosts, false),
        Some(Error::Malformed(Fault::HostName))
    );
    assert_eq!(
        refused(&["*.127.0.0.1"], true),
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
        names_from_strings([&rooted], crate::x509::HostInput::Patterns).unwrap(),
        [GeneralName::Dns(pattern)]
    );
    // One more byte still fits the last label and the suffix alone.
    let longer = alloc::format!("{suffix}b");
    assert!(names_from_strings([&longer], crate::x509::HostInput::Patterns).is_ok());
    assert_eq!(
        names_from_strings(
            [&alloc::format!("*.{longer}")],
            crate::x509::HostInput::Patterns
        ),
        Err(Error::Malformed(Fault::HostName))
    );
}

/// A critical basicConstraints and, if there are `names`, a non-critical
/// subjectAltName.
fn basic_extensions(role: DeclaredRole, names: &[GeneralName]) -> Result<Vec<Extension>, Error> {
    let mut extensions = alloc::vec![extension::basic_constraints(role)];
    if !names.is_empty() {
        extensions.push(extension::subject_alt_name(names)?);
    }
    Ok(extensions)
}

/// [`basic_extensions`] for names given as strings.
#[cfg(test)]
pub(crate) fn legacy_extensions(is_ca: bool, sans: &[&str]) -> Vec<Extension> {
    let role = if is_ca {
        DeclaredRole::Ca { path_len: None }
    } else {
        DeclaredRole::EndEntity
    };
    basic_extensions(
        role,
        &names_from_strings(sans, crate::x509::HostInput::Patterns).unwrap(),
    )
    .unwrap()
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
#[cfg(test)]
pub(crate) fn build_tbs_raw(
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

/// [`basic_extensions`] for this subject: `subjectAltName` is critical if
/// nothing else names it (RFC 5280 §4.2.1.6).
fn default_extensions(
    subject: &Name,
    role: DeclaredRole,
    names: &[GeneralName],
) -> Result<Vec<Extension>, Error> {
    let mut extensions = basic_extensions(role, names)?;
    if subject.is_empty() {
        for extension in &mut extensions {
            extension.critical |= extension.oid == extension::Kind::San.oid();
        }
    }
    Ok(extensions)
}

/// A `TBSCertificate` awaiting an externally produced signature.
///
/// Returned by [`Certificate::prepare`]. Sign [`tbs`](Self::tbs) with the CA's
/// out-of-process key, then call [`finish`](Self::finish) with the resulting
/// signature to obtain the complete [`Certificate`].
pub struct PreparedCertificate {
    tbs: Vec<u8>,
    algorithm: SignatureAlgorithm,
}

impl PreparedCertificate {
    /// Signs with the supplied source after checking the prepared algorithm.
    /// The caller must select the correct key among keys of that algorithm.
    pub fn sign_with_rng(
        self,
        signer: &crate::x509::CertSigner<'_>,
        rng: &mut impl straumr_crypto::rng::CryptoRng,
    ) -> Result<Certificate, Error> {
        let signature = signer.sign_as(self.algorithm, self.tbs(), rng)?;
        self.finish(&signature)
    }

    /// Every certificate that is issued is made here. The assembled
    /// `TBSCertificate` goes through the structural and extension checks
    /// of the reader ([`check_tbs_for_signing`]), but for an alternative name that only this
    /// crate cannot read. A reader lets
    /// some things pass that are not signed all the same: a zero or overlong serial
    /// (RFC 5280 §4.1.2.2), a name that is blank or has a character that it cannot
    /// hold, and what [`check_extensions`] finds in a `subjectAltName`.
    fn new(
        algorithm: SignatureAlgorithm,
        issuer: &Name,
        subject: &Name,
        subject_key: &AnyPublicKey,
        validity: &Validity,
        serial: SerialNumber,
        extensions: &[Extension],
    ) -> Result<Self, Error> {
        crate::x509::signer::check_issuance(algorithm)?;
        let algid = algorithm.algorithm_identifier();
        let serial = serial.for_issuance()?;
        issuer.check_for_signing(NameField::Issuer)?;
        subject.check_for_signing(NameField::Subject)?;
        check_extensions(ExtensionsField::Certificate, extensions)?;
        let request = Issuance {
            serial,
            issuer,
            subject,
            key: subject_key,
            validity: SigningWindow::new(validity)?,
            extensions,
        };
        let tbs = request.encode(&algid);
        check_tbs_for_signing(&tbs, &algid)?;
        Ok(Self { tbs, algorithm })
    }

    /// The DER `TBSCertificate` bytes the external signer must sign. The signer
    /// applies the hash/padding of the algorithm passed to
    /// [`Certificate::prepare`]; these bytes are unhashed.
    pub fn tbs(&self) -> &[u8] {
        &self.tbs
    }

    /// Assembles the final `Certificate` from the externally produced
    /// `signature` (the raw `signatureValue` bytes, encoded as documented on
    /// the [`SignatureAlgorithm`] variant).
    ///
    /// An empty one is [`Error::Malformed`]. Whether it is a signature by the CA's
    /// key is not checked: [`Certificate::verify_signature_with`] does.
    pub fn finish(self, signature: &[u8]) -> Result<Certificate, Error> {
        let der = encode_sequence(&crate::x509::signed::signed_fields(
            self.tbs,
            &self.algorithm.algorithm_identifier(),
            signature,
        ));
        Certificate::from_der(der)
    }

    /// The certificate with the signature of the signer whose algorithm this has.
    fn signed_by(self, signer: &CertSigner) -> Result<Certificate, Error> {
        // system source: prepared certificates accept another RNG
        self.sign_with_rng(signer, &mut straumr_crypto::rng::OsRng)
    }
}

impl Certificate {
    /// A signed fixture for readers of extensions that issuance refuses.
    #[cfg(test)]
    pub(crate) fn fixture_with_extensions(
        signer: &CertSigner,
        issuer: &dyn ToName,
        subject: &dyn ToName,
        key: &AnyPublicKey,
        validity: &Validity,
        serial: u64,
        extensions: &[Extension],
    ) -> crate::x509::CertificateInspection {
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
        let signature = encode_bit_string(&signer.sign(&tbs).unwrap());
        crate::x509::CertificateInspection::from_der(encode_sequence(
            &[tbs, algorithm, signature].concat(),
        ))
        .unwrap()
    }

    /// Issues a certificate for `subject_key`, signed by `issuer_key` under
    /// `issuer` (use the same key/name for a self-signed certificate). Uses
    /// SHA-256 with RSA PKCS#1 v1.5.
    ///
    /// Here and in the others `issuer` is the [`subject`](Self::subject) of the
    /// CA's certificate. Verifiers look for the CA under exactly that name.
    pub fn issue(
        issuer_key: &RsaPrivateKey,
        issuer: &dyn ToName,
        subject: &dyn ToName,
        subject_key: &RsaPublicKey,
        validity: &Validity,
        serial: impl Into<SerialNumber>,
        role: DeclaredRole,
    ) -> Result<Certificate, Error> {
        Self::issue_with_sans(
            issuer_key,
            issuer,
            subject,
            subject_key,
            validity,
            serial,
            role,
            &[],
        )
    }

    /// Like [`issue`](Self::issue) but adds a `subjectAltName` extension with
    /// DNS names and IPv4 or IPv6 addresses. DNS names are normalized
    /// to ASCII and may start with `*.`. Duplicate entries are omitted.
    #[allow(clippy::too_many_arguments)]
    pub fn issue_with_sans(
        issuer_key: &RsaPrivateKey,
        issuer: &dyn ToName,
        subject: &dyn ToName,
        subject_key: &RsaPublicKey,
        validity: &Validity,
        serial: impl Into<SerialNumber>,
        role: DeclaredRole,
        dns_names: &[&str],
    ) -> Result<Certificate, Error> {
        Self::issue_general(
            &CertSigner::Rsa(issuer_key),
            crate::x509::Issue {
                issuer,
                subject,
                subject_key: &AnyPublicKey::Rsa(subject_key.clone()),
                validity,
                serial,
                role,
                dns_names,
            },
        )
    }

    /// Issues a self-signed certificate (issuer == subject, signed by `key`).
    pub fn self_signed(
        key: &RsaPrivateKey,
        subject: &dyn ToName,
        validity: &Validity,
        serial: impl Into<SerialNumber>,
        role: DeclaredRole,
    ) -> Result<Certificate, Error> {
        let name = subject.to_field(NameField::Subject)?;
        Self::issue(key, &name, &name, key.public_key(), validity, serial, role)
    }

    /// Issues a self-signed certificate carrying a `subjectAltName` with the
    /// given dNSName entries, signed by any [`AnyPrivateKey`] capable of
    /// signing (RSA, ECDSA, ML-DSA). A key-agreement key (X25519) returns [`Error::UnsupportedAlgorithm`].
    pub fn self_signed_with_sans(
        key: &AnyPrivateKey,
        subject: &dyn ToName,
        validity: &Validity,
        serial: impl Into<SerialNumber>,
        role: DeclaredRole,
        dns_names: &[&str],
    ) -> Result<Certificate, Error> {
        let signer = CertSigner::try_from(key)?;
        let subject_key = signer.public_key();
        let name = subject.to_field(NameField::Subject)?;
        Self::issue_general(
            &signer,
            crate::x509::Issue {
                issuer: &name,
                subject: &name,
                subject_key: &subject_key,
                validity,
                serial,
                role,
                dns_names,
            },
        )
    }

    /// Issues a certificate signed by `signer` (RSA, ECDSA or ML-DSA), binding
    /// `subject` to `subject_key`. This is the general form behind the RSA-only
    /// [`issue`](Self::issue): the subject key may be any [`AnyPublicKey`] and
    /// the CA key any [`CertSigner`].
    pub fn issue_general<S: Into<SerialNumber>>(
        signer: &CertSigner,
        request: Issue<'_, S>,
    ) -> Result<Certificate, Error> {
        Self::prepare_general(signer.algorithm(), request)?.signed_by(signer)
    }

    /// Prepare the same grant for signing outside the process.
    pub fn prepare_general<S: Into<SerialNumber>>(
        sig_alg: SignatureAlgorithm,
        request: Issue<'_, S>,
    ) -> Result<PreparedCertificate, Error> {
        let Issue {
            issuer,
            subject,
            subject_key,
            validity,
            serial,
            role,
            dns_names,
        } = request;
        let subject = subject.to_field(NameField::Subject)?;
        let exts = default_extensions(
            &subject,
            role,
            &names_from_strings(dns_names, HostInput::Patterns)?,
        )?;
        Self::prepare(
            sig_alg,
            issuer,
            &subject,
            subject_key,
            validity,
            serial,
            &exts,
        )
    }

    /// Issues a certificate carrying an arbitrary slice of v3 extensions.
    ///
    /// This is the broadest entry point - every other `issue_*` helper is
    /// the same with default extensions ([`issue_general`](Self::issue_general)
    /// makes them from `role` and `dns_names`) or a thin RSA-only convenience.
    ///
    /// Here and in [`prepare`](Self::prepare), the assembled fields pass the
    /// structural and extension checks of [`parse_der`](Self::parse_der) before
    /// signing. Issuance refuses, among other things:
    ///
    /// - The validity ends before it begins.
    /// - There are more extensions than [`ParseLimit::Extensions`](crate::x509::ParseLimit::Extensions) allows,
    ///   which is [`Error::ExtensionLimit`].
    /// - The subject's key is an RSA key of a size, or with a public exponent, that
    ///   [`RsaPolicy::LEGACY`](straumr_crypto::rsa::RsaPolicy::LEGACY) does not allow.
    /// - The serial number is zero or exceeds 159 bits, the issuer is empty, or a name has a
    ///   character that it cannot hold.
    /// - The issuer, the subject or a `directoryName` has attributes and nothing
    ///   but white space in them, or a
    ///   [`DistinguishedName`](crate::x509::DistinguishedName) has one such part.
    ///   Verifiers may let that pass.
    /// - The subject is empty and no critical `subjectAltName` takes its place.
    ///   For a CA, or whoever may sign certificates or CRLs by the `keyUsage`,
    ///   nothing takes its place.
    /// - The `subjectAltName` has an entry that names nobody, such as an empty
    ///   `directoryName`, or that a reader has to refuse, such as an IP address
    ///   as a `dNSName`. Whether a mail address or a URI is well formed is not
    ///   looked at.
    /// - An extension is there twice.
    /// - A key usage forbidden for the subject's ML-DSA key.
    /// - A critical subject or authority key identifier.
    ///
    /// The caller chooses the certificate profile. In particular, a private
    /// critical extension can be issued even if this crate cannot process it, and so can a
    /// `directoryName` in the `subjectAltName` with an attribute that it does not support.
    #[allow(clippy::too_many_arguments)]
    pub fn issue_with_extensions(
        signer: &CertSigner,
        issuer: &dyn ToName,
        subject: &dyn ToName,
        subject_key: &AnyPublicKey,
        validity: &Validity,
        serial: impl Into<SerialNumber>,
        extensions: &[Extension],
    ) -> Result<Certificate, Error> {
        Self::prepare(
            signer.algorithm(),
            issuer,
            subject,
            subject_key,
            validity,
            serial,
            extensions,
        )?
        .signed_by(signer)
    }

    /// Begins two-phase issuance, for a CA key held outside the process
    /// (TPM/HSM) or for a [`CertSigner`] with a random source of your own
    /// ([`CertSigner::sign_with_rng`]): encodes the `TBSCertificate` with the `sig_alg` algorithm
    /// identifier and returns a [`PreparedCertificate`] exposing the bytes to
    /// sign. The caller signs [`PreparedCertificate::tbs`] with its external
    /// key and calls [`PreparedCertificate::finish`] with the signature to
    /// assemble the certificate.
    ///
    /// No CA key material is needed here; `subject_key` is the subject's public
    /// key (the certified key), and `sig_alg` must match the algorithm the
    /// external CA signer will use - it is written into both the inner
    /// `signature` field and the outer `signatureAlgorithm`.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare(
        sig_alg: SignatureAlgorithm,
        issuer: &dyn ToName,
        subject: &dyn ToName,
        subject_key: &AnyPublicKey,
        validity: &Validity,
        serial: impl Into<SerialNumber>,
        extensions: &[Extension],
    ) -> Result<PreparedCertificate, Error> {
        // All of them end here, so what is issued in one step is what would be prepared.
        PreparedCertificate::new(
            sig_alg,
            &issuer.to_field(NameField::Issuer)?,
            &subject.to_field(NameField::Subject)?,
            subject_key,
            validity,
            serial.into(),
            extensions,
        )
    }

    /// Issues a self-signed certificate (issuer == subject, signed by `signer`)
    /// carrying an arbitrary slice of v3 extensions.
    pub fn self_signed_with_extensions(
        signer: &CertSigner,
        subject: &dyn ToName,
        validity: &Validity,
        serial: impl Into<SerialNumber>,
        extensions: &[Extension],
    ) -> Result<Certificate, Error> {
        let (key, name) = (signer.public_key(), subject.to_field(NameField::Subject)?);
        Self::issue_with_extensions(signer, &name, &name, &key, validity, serial, extensions)
    }

    /// Issues a self-signed certificate using `signer` for both the key and the
    /// signature (RSA, ECDSA or ML-DSA).
    pub fn self_signed_general(
        signer: &CertSigner,
        subject: &dyn ToName,
        validity: &Validity,
        serial: impl Into<SerialNumber>,
        role: DeclaredRole,
        dns_names: &[&str],
    ) -> Result<Certificate, Error> {
        let (key, name) = (signer.public_key(), subject.to_field(NameField::Subject)?);
        Self::issue_general(
            signer,
            crate::x509::Issue {
                issuer: &name,
                subject: &name,
                subject_key: &key,
                validity,
                serial,
                role,
                dns_names,
            },
        )
    }

    /// Issue the exact subject, key, names and role approved by the application.
    /// No other requested extensions are copied.
    pub fn issue_from_csr(
        signer: &CertSigner,
        issuer: &dyn ToName,
        approved: AuthorizedRequest<'_>,
        validity: &Validity,
        serial: impl Into<SerialNumber>,
    ) -> Result<Certificate, Error> {
        Self::prepare_from_csr(signer.algorithm(), issuer, approved, validity, serial)?
            .signed_by(signer)
    }

    /// Prepare an approved request for external signing.
    pub fn prepare_from_csr(
        sig_alg: SignatureAlgorithm,
        issuer: &dyn ToName,
        approved: AuthorizedRequest<'_>,
        validity: &Validity,
        serial: impl Into<SerialNumber>,
    ) -> Result<PreparedCertificate, Error> {
        let grant = approved.grant();
        let extensions = default_extensions(grant.subject(), grant.role(), grant.alt_names())?;
        Self::prepare(
            sig_alg,
            issuer,
            grant.subject(),
            grant.public_key(),
            validity,
            serial,
            &extensions,
        )
    }
}

#[cfg(test)]
mod tests;
