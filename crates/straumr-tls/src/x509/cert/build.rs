//! Certificate issuance and assembly.

use alloc::collections::BTreeSet;
use alloc::vec::Vec;

use super::parse::check_tbs_for_signing;
use super::{Certificate, SubjectAltNames};
use crate::x509::fault::{ExtensionsField, ExtensionsRule, NameField};
use crate::x509::{
    CertSigner, Error, Extension, Fault, GeneralName, Name, ParseLimit, SerialNumber,
    SignatureAlgId, ToName, Validity, VerifiedRequest,
};
use crate::x509::{extension, oid};
use straumr_crypto::der::{encode_bit_string, encode_context, encode_integer, encode_sequence};
use straumr_crypto::keys::{AnyPrivateKey, AnyPublicKey};
use straumr_crypto::rsa::{BoxedRsaPrivateKey, BoxedRsaPublicKey};

/// The names of a certificate or request from strings: addresses, and DNS names
/// as [`ReferenceName`](crate::ident::ReferenceName) maps them. What is neither
/// is [`Fault::HostName`]. Loopback identities accept only concrete hosts.
/// Issuers and requests can additionally certify an entire leftmost wildcard
/// label.
pub(in crate::x509) fn names_from_strings(
    names: &[&str],
    allow_wildcards: bool,
) -> Result<Vec<GeneralName>, Error> {
    use crate::ident::ReferenceName;

    let mut result = Vec::new();
    for &host in names {
        let wildcard = allow_wildcards && host.starts_with("*.");
        let value = if wildcard { &host[2..] } else { host };
        let name = ReferenceName::parse(value).ok_or(Error::Malformed(Fault::HostName))?;
        let san = match name {
            ReferenceName::Dns(dns) if wildcard => {
                GeneralName::Dns(alloc::format!("*.{}", dns.as_str()))
            }
            ReferenceName::Dns(dns) => GeneralName::Dns(dns.into()),
            ReferenceName::Ip(_) if wildcard => {
                return Err(Error::Malformed(Fault::WildcardAddress));
            }
            ReferenceName::Ip(ip) => GeneralName::Ip(ip),
        };
        if !result.contains(&san) {
            result.push(san);
        }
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
        names_from_strings(&hosts, true).unwrap(),
        [
            GeneralName::Dns("xn--bcher-kva.example".into()),
            GeneralName::Ip(core::net::Ipv6Addr::LOCALHOST.into()),
            GeneralName::Dns("*.example.org".into()),
        ]
    );
    let refused = |names: &[&str], wildcards| names_from_strings(names, wildcards).err();
    assert_eq!(
        refused(&hosts, false),
        Some(Error::Malformed(Fault::HostName))
    );
    assert_eq!(
        refused(&["*.127.0.0.1"], true),
        Some(Error::Malformed(Fault::WildcardAddress))
    );
}

/// A critical basicConstraints and, if there are `names`, a non-critical
/// subjectAltName.
fn basic_extensions(is_ca: bool, names: &[GeneralName]) -> Result<Vec<Extension>, Error> {
    let mut extensions = alloc::vec![extension::basic_constraints(is_ca, None)?];
    if !names.is_empty() {
        extensions.push(extension::subject_alt_name(names)?);
    }
    Ok(extensions)
}

/// [`basic_extensions`] for names given as strings.
#[cfg(test)]
pub(crate) fn legacy_extensions(is_ca: bool, sans: &[&str]) -> Vec<Extension> {
    basic_extensions(is_ca, &names_from_strings(sans, true).unwrap()).unwrap()
}

/// Builds the DER `TBSCertificate` from pre-encoded issuer and subject names,
/// `SubjectPublicKeyInfo`, inner `signature` AlgorithmIdentifier, and an
/// arbitrary slice of v3 extensions.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_tbs_raw(
    serial: impl Into<SerialNumber>,
    issuer_der: &[u8],
    subject_der: &[u8],
    validity: &Validity,
    spki_der: &[u8],
    sig_algid: &[u8],
    extensions: &[Extension],
) -> Result<Vec<u8>, Error> {
    let mut body = Vec::new();
    body.extend_from_slice(&encode_context(0, &encode_integer(&[2]))); // version v3
    body.extend_from_slice(&encode_integer(serial.into().magnitude()));
    body.extend_from_slice(sig_algid);
    body.extend_from_slice(issuer_der);
    body.extend_from_slice(&validity.to_der()?);
    body.extend_from_slice(subject_der);
    body.extend_from_slice(spki_der);
    // RFC 5280 §4.1.2.9: `Extensions ::= SEQUENCE SIZE (1..MAX)` - a
    // present-but-empty extensions block is malformed (and the parser
    // rejects it), so omit the OPTIONAL `[3]` field entirely when the
    // caller supplies no extensions.
    if !extensions.is_empty() {
        body.extend_from_slice(&extension::encode_extensions_field(extensions));
    }
    Ok(encode_sequence(&body))
}

/// Refuses to sign, in a certificate or a request, an extension that comes twice
/// (RFC 5280 §4.2), more of them than are read here, and a `subjectAltName` with an
/// entry that is malformed or names nobody (§4.2.1.6).
pub(in crate::x509) fn check_extensions(
    field: ExtensionsField,
    extensions: &[Extension],
) -> Result<(), Error> {
    let mut seen = BTreeSet::new();
    if !extensions.iter().all(|e| seen.insert(e.oid.as_oid())) {
        return Err(field.breaks(ExtensionsRule::Duplicate));
    }
    if extensions.len() > extension::MAX_EXTENSIONS {
        return Err(Error::LimitExceeded(ParseLimit::Extensions));
    }
    match extensions.iter().find(|e| e.oid == oid::SUBJECT_ALT_NAME) {
        Some(names) => SubjectAltNames::check_for_signing(&names.value),
        None => Ok(()),
    }
}

/// [`basic_extensions`] for this subject: `subjectAltName` is critical if
/// nothing else names it (RFC 5280 §4.2.1.6).
fn default_extensions(
    subject: &Name,
    is_ca: bool,
    names: &[GeneralName],
) -> Result<Vec<Extension>, Error> {
    let mut extensions = basic_extensions(is_ca, names)?;
    if subject.is_empty() {
        for extension in &mut extensions {
            extension.critical |= extension.oid == oid::SUBJECT_ALT_NAME;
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
    algid: Vec<u8>,
}

impl PreparedCertificate {
    /// Every certificate that is issued is made here. Nobody gets to sign what this
    /// crate and other strict readers refuse: the assembled `TBSCertificate` goes
    /// through the rules of the reader ([`check_tbs_for_signing`]). A reader lets
    /// some things pass that are not signed all the same: a zero or overlong serial
    /// (RFC 5280 §4.1.2.2), a name that is blank or has a character that it cannot
    /// hold, and what [`check_extensions`] finds in a `subjectAltName`.
    fn new(
        algid: Vec<u8>,
        issuer: &Name,
        subject: &Name,
        subject_key: &AnyPublicKey,
        validity: &Validity,
        serial: SerialNumber,
        extensions: &[Extension],
    ) -> Result<Self, Error> {
        serial.check_for_issuing()?;
        issuer.check_for_signing(NameField::Issuer)?;
        subject.check_for_signing(NameField::Subject)?;
        check_extensions(ExtensionsField::Certificate, extensions)?;
        let tbs = build_tbs_raw(
            serial,
            issuer.to_der(),
            subject.to_der(),
            validity,
            &subject_key.to_spki_der(),
            &algid,
            extensions,
        )?;
        check_tbs_for_signing(&tbs, &algid)?;
        Ok(Self { tbs, algid })
    }

    /// The DER `TBSCertificate` bytes the external signer must sign. The signer
    /// applies the hash/padding of the algorithm passed to
    /// [`Certificate::prepare`]; these bytes are unhashed.
    pub fn tbs(&self) -> &[u8] {
        &self.tbs
    }

    /// Assembles the final `Certificate` from the externally produced
    /// `signature` (the raw `signatureValue` bytes, encoded as documented on
    /// the [`SignatureAlgId`] variant).
    ///
    /// An empty one is [`Error::Malformed`]. Whether it is a signature by the CA's
    /// key is not checked: [`Certificate::verify_signature_with`] does.
    pub fn finish(self, signature: &[u8]) -> Result<Certificate, Error> {
        let der = encode_sequence(&[self.tbs, self.algid, encode_bit_string(signature)].concat());
        Certificate::assembled(der)
    }

    /// The certificate with the signature of the signer whose algorithm this has.
    fn signed_by(self, signer: &CertSigner) -> Result<Certificate, Error> {
        let signature = signer.sign(&self.tbs)?;
        self.finish(&signature)
    }
}

impl Certificate {
    /// Issues a certificate for `subject_key`, signed by `issuer_key` under
    /// `issuer` (use the same key/name for a self-signed certificate). Uses
    /// SHA-256 with RSA PKCS#1 v1.5.
    ///
    /// Here and in the others `issuer` is the [`subject`](Self::subject) of the
    /// CA's certificate. Verifiers look for the CA under exactly that name.
    pub fn issue(
        issuer_key: &BoxedRsaPrivateKey,
        issuer: &dyn ToName,
        subject: &dyn ToName,
        subject_key: &BoxedRsaPublicKey,
        validity: &Validity,
        serial: impl Into<SerialNumber>,
        is_ca: bool,
    ) -> Result<Certificate, Error> {
        Self::issue_with_sans(
            issuer_key,
            issuer,
            subject,
            subject_key,
            validity,
            serial,
            is_ca,
            &[],
        )
    }

    /// Like [`issue`](Self::issue) but adds a `subjectAltName` extension with
    /// DNS names and IPv4 or IPv6 addresses. DNS names are normalized
    /// to ASCII and may start with `*.`. Duplicate entries are omitted.
    #[allow(clippy::too_many_arguments)]
    pub fn issue_with_sans(
        issuer_key: &BoxedRsaPrivateKey,
        issuer: &dyn ToName,
        subject: &dyn ToName,
        subject_key: &BoxedRsaPublicKey,
        validity: &Validity,
        serial: impl Into<SerialNumber>,
        is_ca: bool,
        dns_names: &[&str],
    ) -> Result<Certificate, Error> {
        Self::issue_general(
            &CertSigner::Rsa(issuer_key),
            issuer,
            subject,
            &AnyPublicKey::Rsa(subject_key.clone()),
            validity,
            serial,
            is_ca,
            dns_names,
        )
    }

    /// Issues a self-signed certificate (issuer == subject, signed by `key`).
    pub fn self_signed(
        key: &BoxedRsaPrivateKey,
        subject: &dyn ToName,
        validity: &Validity,
        serial: impl Into<SerialNumber>,
        is_ca: bool,
    ) -> Result<Certificate, Error> {
        let name = subject.to_field(NameField::Subject)?;
        Self::issue(key, &name, &name, key.public_key(), validity, serial, is_ca)
    }

    /// Issues a self-signed certificate carrying a `subjectAltName` with the
    /// given dNSName entries, signed by any [`AnyPrivateKey`] capable of
    /// signing (RSA, ECDSA, ML-DSA). A key-agreement key (X25519) returns [`Error::UnsupportedAlgorithm`].
    pub fn self_signed_with_sans(
        key: &AnyPrivateKey,
        subject: &dyn ToName,
        validity: &Validity,
        serial: impl Into<SerialNumber>,
        is_ca: bool,
        dns_names: &[&str],
    ) -> Result<Certificate, Error> {
        let signer = CertSigner::try_from(key)?;
        let subject_key = signer.public_key();
        let name = subject.to_field(NameField::Subject)?;
        Self::issue_general(
            &signer,
            &name,
            &name,
            &subject_key,
            validity,
            serial,
            is_ca,
            dns_names,
        )
    }

    /// Issues a certificate signed by `signer` (RSA, ECDSA or ML-DSA), binding
    /// `subject` to `subject_key`. This is the general form behind the RSA-only
    /// [`issue`](Self::issue): the subject key may be any [`AnyPublicKey`] and
    /// the CA key any [`CertSigner`].
    #[allow(clippy::too_many_arguments)]
    pub fn issue_general(
        signer: &CertSigner,
        issuer: &dyn ToName,
        subject: &dyn ToName,
        subject_key: &AnyPublicKey,
        validity: &Validity,
        serial: impl Into<SerialNumber>,
        is_ca: bool,
        dns_names: &[&str],
    ) -> Result<Certificate, Error> {
        Self::prepare_general(
            signer.algorithm(),
            issuer,
            subject,
            subject_key,
            validity,
            serial,
            is_ca,
            dns_names,
        )?
        .signed_by(signer)
    }

    /// [`issue_general`](Self::issue_general) in two phases, as [`prepare`](Self::prepare)
    /// is: the same certificate, for a CA key in a device or a random source of your own.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_general(
        sig_alg: SignatureAlgId,
        issuer: &dyn ToName,
        subject: &dyn ToName,
        subject_key: &AnyPublicKey,
        validity: &Validity,
        serial: impl Into<SerialNumber>,
        is_ca: bool,
        dns_names: &[&str],
    ) -> Result<PreparedCertificate, Error> {
        let subject = subject.to_field(NameField::Subject)?;
        let exts = default_extensions(&subject, is_ca, &names_from_strings(dns_names, true)?)?;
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
    /// makes them from `is_ca` and `dns_names`) or a thin RSA-only convenience.
    ///
    /// Nothing is signed, here as in the others and in [`prepare`](Self::prepare),
    /// that [`parse_der`](Self::parse_der) refuses for anything but what an
    /// extension holds. That is the error of the reader: [`Error::Malformed`] in most
    /// cases, [`Error::LimitExceeded`] for too many extensions, or one of DER or of the
    /// subject's key. Nor is a certificate that does not say who it is about as it
    /// has to. Verifiers would refuse nearly all of these:
    ///
    /// - The validity ends before it begins.
    /// - There are more than 64 extensions.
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
    ///
    /// The extensions are the caller's own affair otherwise, but beside an empty
    /// subject `basicConstraints` and `keyUsage` have to be readable, since they
    /// say whether it can be empty.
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
        sig_alg: SignatureAlgId,
        issuer: &dyn ToName,
        subject: &dyn ToName,
        subject_key: &AnyPublicKey,
        validity: &Validity,
        serial: impl Into<SerialNumber>,
        extensions: &[Extension],
    ) -> Result<PreparedCertificate, Error> {
        // All of them end here, so what is issued in one step is what would be prepared.
        PreparedCertificate::new(
            sig_alg.algorithm_identifier(),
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
        is_ca: bool,
        dns_names: &[&str],
    ) -> Result<Certificate, Error> {
        let (key, name) = (signer.public_key(), subject.to_field(NameField::Subject)?);
        Self::issue_general(
            signer, &name, &name, &key, validity, serial, is_ca, dns_names,
        )
    }

    /// Issues a certificate from a verified PKCS#10 [`CertificationRequest`](crate::x509::CertificationRequest).
    ///
    /// The proof establishes possession of the key. The new certificate takes its
    /// complete subject, public key, and every entry of the `subjectAltName` from
    /// the request. The caller must authorize all of that: every one of the
    /// [`Name::attributes`] of [`CertificationRequest::subject`](crate::x509::CertificationRequest::subject) and of the
    /// [`requested_alt_names`](crate::x509::CertificationRequest::requested_alt_names). It fails
    /// if that list cannot be given, as for an `otherName`.
    ///
    /// The other extensions are not the requester's: `basicConstraints` says what
    /// `is_ca` does, without a path length, and nothing else that is requested is
    /// taken over, a restriction of a CA included. The `subjectAltName` is critical
    /// if the subject is empty and only then. To issue with other extensions, use
    /// [`issue_with_extensions`](Self::issue_with_extensions).
    pub fn issue_from_csr(
        signer: &CertSigner,
        issuer: &dyn ToName,
        proof: &VerifiedRequest<'_>,
        validity: &Validity,
        serial: impl Into<SerialNumber>,
        is_ca: bool,
    ) -> Result<Certificate, Error> {
        Self::prepare_from_csr(signer.algorithm(), issuer, proof, validity, serial, is_ca)?
            .signed_by(signer)
    }

    /// [`issue_from_csr`](Self::issue_from_csr) in two phases, as
    /// [`prepare`](Self::prepare) is: the same certificate, for a CA key in a device or a
    /// random source of your own. The caller has the same to authorize.
    pub fn prepare_from_csr(
        sig_alg: SignatureAlgId,
        issuer: &dyn ToName,
        proof: &VerifiedRequest<'_>,
        validity: &Validity,
        serial: impl Into<SerialNumber>,
        is_ca: bool,
    ) -> Result<PreparedCertificate, Error> {
        let csr = proof.request();
        let subject = csr.subject();
        let extensions = default_extensions(subject, is_ca, &csr.requested_alt_names()?)?;
        Self::prepare(
            sig_alg,
            issuer,
            subject,
            proof.public_key(),
            validity,
            serial,
            &extensions,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::x509::fault::{NameRule, PartyNameField, PartyNameRule, TextName};
    use crate::x509::{CertificationRequest, DistinguishedName, GeneralNameForm, Time};
    use straumr_crypto::der::Oid;

    #[test]
    fn issuance_counts_the_sign_pad_and_keeps_wide_serials() {
        let key = crate::test_util::p384_key(b"serial");
        let signer = CertSigner::Ecdsa(&key);
        let name = DistinguishedName::common_name("issuer");
        let dates = Validity::new(Time::from_unix(0), Time::from_unix(1000));
        let issue =
            |serial| Certificate::self_signed_general(&signer, &name, &dates, serial, false, &[]);
        for bytes in [&[0x80; 16][..], &[0xff; 19], &[0x7f; 20]] {
            let number = SerialNumber::from_magnitude(bytes);
            let cert = issue(number.clone()).unwrap();
            assert_eq!(cert.serial_number(), Ok(number));
            cert.verify_signature_with(&signer.public_key()).unwrap();
        }
        for (bytes, fault) in [
            (&[0][..], Fault::SerialZero),
            (&[0x80; 20], Fault::SerialTooWide),
            (&[1; 21], Fault::SerialTooWide),
        ] {
            let number = SerialNumber::from_magnitude(bytes);
            assert_eq!(issue(number.clone()), Err(Error::Malformed(fault)));
            assert!(matches!(
                Certificate::prepare(
                    SignatureAlgId::Ecdsa(straumr_crypto::hash::HashId::Sha384),
                    &name,
                    &name,
                    &signer.public_key(),
                    &dates,
                    number,
                    &[]
                ),
                Err(Error::Malformed(refused)) if refused == fault
            ));
        }
    }

    /// Whoever signs certificates or CRLs is found by its subject, so a
    /// `subjectAltName` does not stand in for it.
    #[test]
    fn an_authority_has_a_subject() {
        use crate::x509::KeyUsageBits as Ku;
        let key = crate::test_util::p384_key(b"authority");
        let signer = CertSigner::Ecdsa(&key);
        let public = signer.public_key();
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let cn = DistinguishedName::common_name;
        let (ca, empty) = (cn("ca"), DistinguishedName::new());
        let mut san =
            extension::subject_alt_name(&[GeneralName::Dns("host.example".into())]).unwrap();
        san.critical = true;
        let read = |subject: &DistinguishedName, extensions: &[Extension]| {
            let algorithm = signer.algorithm_identifier();
            let spki = public.to_spki_der();
            let (issuer, subject) = (ca.to_der(), subject.to_der());
            let tbs = build_tbs_raw(
                1, &issuer, &subject, &validity, &spki, &algorithm, extensions,
            )
            .unwrap();
            let der = [tbs, algorithm, encode_bit_string(&[1])].concat();
            let cert = Certificate::from_der(encode_sequence(&der)).unwrap();
            // It leaves out what extensions say.
            assert_eq!(cert.check_well_formed(), Ok(()));
            Certificate::parse_der(cert.to_der()).map(|_| ())
        };
        let issue = |subject: &DistinguishedName, extensions: &[Extension]| {
            Certificate::issue_with_extensions(
                &signer, &ca, subject, &public, &validity, 1, extensions,
            )
            .map(|_| ())
        };
        let usage = |bits| extension::key_usage(bits).unwrap();
        let basic = |ca, limit| extension::basic_constraints(ca, limit).unwrap();
        for (extra, signs) in [
            (alloc::vec![], false),
            (alloc::vec![basic(false, None)], false),
            (alloc::vec![usage(Ku::DIGITAL_SIGNATURE)], false),
            (alloc::vec![basic(true, None)], true),
            (
                alloc::vec![basic(true, Some(0)), usage(Ku::DIGITAL_SIGNATURE)],
                true,
            ),
            (
                alloc::vec![
                    basic(false, None),
                    usage(Ku::DIGITAL_SIGNATURE | Ku::CRL_SIGN)
                ],
                true,
            ),
            (alloc::vec![usage(Ku::KEY_CERT_SIGN)], true),
        ] {
            let extensions = [&extra[..], core::slice::from_ref(&san)].concat();
            let expected = if signs {
                Err(Error::Malformed(Fault::NamelessAuthority))
            } else {
                Ok(())
            };
            assert_eq!(issue(&empty, &extensions), expected, "{extra:?}");
            assert_eq!(read(&empty, &extensions), expected, "{extra:?}");
            assert_eq!(issue(&cn("named"), &extensions), Ok(()));
            assert_eq!(read(&cn("named"), &extensions), Ok(()));
        }
        // Nobody can tell what this one may do. It is the caller's affair as long
        // as the answer does not matter.
        for oid in [oid::BASIC_CONSTRAINTS, oid::KEY_USAGE] {
            let unreadable = Extension {
                oid: oid.into(),
                critical: true,
                value: straumr_crypto::der::encode_null(),
            };
            let extensions = [unreadable, san.clone()];
            assert!(issue(&empty, &extensions).is_err());
            assert_eq!(issue(&cn("named"), &extensions), Ok(()));
        }

        let hosts = ["host.example"];
        let request = CertificationRequest::create(&signer, &empty, &hosts).unwrap();
        for is_ca in [false, true] {
            for issued in [
                Certificate::issue_general(
                    &signer, &ca, &empty, &public, &validity, 1, is_ca, &hosts,
                ),
                Certificate::issue_from_csr(
                    &signer,
                    &ca,
                    &request.verify_self_signed().unwrap(),
                    &validity,
                    1,
                    is_ca,
                ),
            ] {
                assert_eq!(
                    issued.err(),
                    is_ca.then_some(Error::Malformed(Fault::NamelessAuthority))
                );
            }
        }
    }

    /// What names nobody, or no reader takes, is not signed beside a subject
    /// either. Beyond that the names are the caller's.
    #[test]
    fn a_san_names_somebody() {
        use GeneralName::{Dns, Email, Ip, Uri};
        use alloc::string::String;
        use straumr_crypto::der::{encode_oid, encode_string, encode_tlv, tag};
        let key = crate::test_util::p384_key(b"san");
        let signer = CertSigner::Ecdsa(&key);
        let public = signer.public_key();
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let cn = DistinguishedName::common_name;
        let issue = |extensions: &[Extension]| {
            Certificate::issue_with_extensions(
                &signer,
                &cn("ca"),
                &cn("leaf"),
                &public,
                &validity,
                1,
                extensions,
            )
        };
        let raw = |critical, entries: &[Vec<u8>]| Extension {
            oid: oid::SUBJECT_ALT_NAME.into(),
            critical,
            value: encode_sequence(&entries.concat()),
        };
        // The reader looks at the structure and verifies no signature.
        let read = |san: &Extension| {
            let algorithm = signer.algorithm_identifier();
            let spki = public.to_spki_der();
            let (issuer, subject) = (cn("ca").to_der(), cn("leaf").to_der());
            let extensions = core::slice::from_ref(san);
            let tbs = build_tbs_raw(
                1, &issuer, &subject, &validity, &spki, &algorithm, extensions,
            )
            .unwrap();
            let der = [tbs, algorithm, encode_bit_string(&[1])].concat();
            Certificate::parse_der(&encode_sequence(&der)).map(|_| ())
        };

        let host = || Dns("host.example".into());
        let empty = DistinguishedName::new().to_name().unwrap();
        let mapped = core::net::Ipv4Addr::LOCALHOST.to_ipv6_mapped().octets();
        let blank = Fault::AltNameBlank;
        for (bad, fault) in [
            (Dns(String::new()), blank(TextName::Dns)),
            (Dns(" ".into()), blank(TextName::Dns)),
            (Dns("::1".into()), Fault::DnsNameIsAddress),
            (Dns("10.0.0.1".into()), Fault::DnsNameIsAddress),
            (Dns("a..example".into()), Fault::DnsNameLabel),
            (Dns("a\nb".into()), Fault::AltNameText(TextName::Dns)),
            (Email(String::new()), blank(TextName::Email)),
            (Email("  ".into()), blank(TextName::Email)),
            (Uri(String::new()), blank(TextName::Uri)),
            (Uri(" ".into()), blank(TextName::Uri)),
            (Ip(mapped.into()), Fault::MappedAltAddress),
            (
                GeneralName::DirectoryName(empty),
                Fault::Name(NameField::AltName, NameRule::Empty),
            ),
        ] {
            assert_eq!(
                extension::subject_alt_name(&[host(), bad.clone()]),
                Err(Error::Malformed(fault))
            );
            for critical in [false, true] {
                let san = raw(critical, &[host().to_der(), bad.to_der()]);
                let refused = issue(core::slice::from_ref(&san)).err();
                assert_eq!(refused, Some(Error::Malformed(fault)), "{bad:?}");
                assert_eq!(read(&san), Err(Error::Malformed(fault)), "{bad:?}");
            }
        }
        assert!(issue(&[raw(false, &[])]).is_err());

        // A form or an attribute that only this crate cannot read.
        let rdn = |id: Oid<'_>, value: Vec<u8>| {
            encode_tlv(
                tag::SET,
                &encode_sequence(&[encode_oid(id), value].concat()),
            )
        };
        let line = encode_string(tag::UTF8_STRING, "1 Street");
        let postal_address = rdn(straumr_crypto::oid!(2, 5, 4, 16), encode_sequence(&line));
        let directory = |rdns: &[u8]| encode_tlv(0xa4, &encode_sequence(rdns));
        let id = [&[0x69, 0x83][..], &[0xff; 17], &[0x7f]].concat();
        // Forms by their type, with a value beside an `otherName`'s OID.
        let type_id = [6, 3, 0x2a, 3, 4];
        let other = |value: &[u8]| encode_tlv(0xa0, &[&type_id[..], value].concat());
        let party = |value: &[u8]| encode_tlv(0xa5, value);
        // The type "a" with the value "b", and the common name "x".
        let domain_defined = [0x30, 8, 0x30, 6, 0x13, 1, b'a', 0x13, 1, b'b'];
        let extended = [0x31, 10, 0x30, 8, 0x80, 1, 1, 0xa1, 3, 0x13, 1, b'x'];
        let unread = [
            encode_tlv(0x88, &[0x2b, 6, 1]),
            encode_tlv(0x88, &id),
            other(&[0xa0, 3, tag::UTF8_STRING, 1, b'x']),
            // Its type can have a tag number that nothing here uses.
            other(&[0xa0, 3, 0x9f, 0x1f, 0]),
            encode_tlv(
                0xa0,
                &[&encode_tlv(tag::OID, &id)[..], &[0xa0, 2, 5, 0]].concat(),
            ),
            encode_tlv(0xa3, &[0x30, 0]),
            encode_tlv(0xa3, &[&[0x30, 0][..], &domain_defined, &extended].concat()),
            party(&[0xa1, 3, tag::UTF8_STRING, 1, b'x']),
            party(&[0xa0, 3, 0x13, 1, b'x', 0xa1, 4, 0x1e, 2, 0, b'x']),
        ]
        .map(|entry| (entry, Ok(())));
        let unread_value = (directory(&postal_address), Err(Error::UnsupportedName));
        // Whether the extension is critical is for whoever relies on the certificate.
        for (entry, expected) in unread.into_iter().chain([unread_value]) {
            for is_critical in [false, true] {
                let san = raw(is_critical, core::slice::from_ref(&entry));
                assert!(issue(core::slice::from_ref(&san)).is_ok(), "{entry:02x?}");
                assert_eq!(read(&san), expected, "{entry:02x?}");
                // It hides nothing that is wrong on either side of it.
                let bad = Dns(String::new()).to_der();
                for entries in [[entry.clone(), bad.clone()], [bad, entry.clone()]] {
                    let hiding = raw(is_critical, &entries);
                    assert_eq!(
                        read(&hiding),
                        Err(Error::Malformed(Fault::AltNameBlank(TextName::Dns)))
                    );
                    assert_eq!(
                        issue(&[hiding]).err(),
                        Some(Error::Malformed(Fault::AltNameBlank(TextName::Dns)))
                    );
                }
                let mut trailing = san;
                trailing.value.extend([5, 0]);
                let expected = Error::Der(straumr_crypto::der::Error::TrailingData);
                assert_eq!(read(&trailing), Err(expected));
                assert_eq!(issue(&[trailing]).err(), Some(expected));
            }
        }
        let empty_rdn = encode_tlv(tag::SET, &[]);
        for bad in [
            directory(&[&postal_address[..], &empty_rdn].concat()),
            directory(&[&empty_rdn[..], &postal_address].concat()),
            encode_tlv(0x88, &[0x2b, 0x80, 1]),
            encode_tlv(0xa0, &[0xff]),
            encode_tlv(0xa0, &[6, 2, 0x2b, 0x80, 0xa0, 2, 5, 0]),
            encode_tlv(0xa0, &[0x30, 9, 6, 3, 0x2a, 3, 4, 0xa0, 2, 5, 0]),
            other(&[]),
            other(&[0xa0, 0]),
            other(&[0xa0, 4, 5, 0, 5, 0]),
            other(&[0xa0, 2, 5, 0, 5, 0]),
            other(&[0xa1, 2, 5, 0]),
            encode_tlv(0xa3, &[5, 0]),
            encode_tlv(0xa3, &[0x30, 0, 0x30, 0]),
            encode_tlv(0xa3, &[0x30, 0, 0x31, 0]),
            // An extended attribute is a SEQUENCE.
            encode_tlv(0xa3, &[0x30, 0, 0x31, 3, 2, 1, 1]),
            encode_tlv(0xa3, &[0x30, 0, 0x31, 3, 0x9f, 0x1f, 0]),
            encode_tlv(0xa3, &[0x30, 0, 5, 0]),
            party(&[0x30, 0]),
            party(&[0xa1, 3, tag::PRINTABLE_STRING, 1, 0]),
            // U+1F600 is beyond the plane that a BMPString has.
            party(&[0xa1, 6, 0x1e, 4, 0xd8, 0x3d, 0xde, 0]),
            party(&[0xa0, 3, tag::UTF8_STRING, 1, b'x']),
            party(&[0xa1, 2, 5, 0]),
            party(&[0xa1, 2, tag::UTF8_STRING, 0]),
            party(&[0xa1, 3, tag::UTF8_STRING, 1, 0xff]),
            party(&[0xa1, 3, tag::IA5_STRING, 1, b'x']),
            party(&[0xa1, 3, tag::UTF8_STRING, 1, b'x', 5, 0]),
        ] {
            for is_critical in [false, true] {
                let san = raw(is_critical, core::slice::from_ref(&bad));
                let refused = read(&san).unwrap_err();
                assert_ne!(refused, Error::UnsupportedName, "{bad:02x?}");
                assert_eq!(issue(&[san]).err(), Some(refused), "{bad:02x?}");
            }
        }
        // An identifier that is none is the same defect as anywhere else.
        for bad in [
            encode_tlv(0x88, &[0x2b, 0x80, 1]),
            encode_tlv(0xa0, &[6, 2, 0x2b, 0x80, 0xa0, 2, 5, 0]),
        ] {
            let san = raw(false, &[bad]);
            let expected = Error::Der(straumr_crypto::der::Error::Malformed);
            assert_eq!(read(&san), Err(expected));
        }
        // A rule that is broken is told, in each way to read the list and beside a name that
        // is only unsupported.
        let name = |rule| Fault::Name(NameField::AltName, rule);
        let part = |field, rule| Fault::PartyName(field, rule);
        let party_name = |rule| part(PartyNameField::PartyName, rule);
        for (bad, fault) in [
            (directory(&empty_rdn), name(NameRule::EmptyRdn)),
            (
                directory(&rdn(
                    oid::COMMON_NAME,
                    encode_string(tag::UTF8_STRING, "\n"),
                )),
                name(NameRule::Control),
            ),
            (encode_tlv(0xa3, &[0x30, 0, 0x30, 0]), Fault::X400Attributes),
            (encode_tlv(0xa3, &[0x30, 0, 0x31, 0]), Fault::X400Extensions),
            (
                party(&[0xa0, 2, tag::UTF8_STRING, 0, 0xa1, 2, tag::UTF8_STRING, 0]),
                part(PartyNameField::NameAssigner, PartyNameRule::Empty),
            ),
            (
                party(&[0xa1, 3, tag::PRINTABLE_STRING, 1, 0]),
                party_name(PartyNameRule::Control),
            ),
            (
                party(&[0xa1, 6, 0x1e, 4, 0xd8, 0x3d, 0xde, 0]),
                party_name(PartyNameRule::Supplementary),
            ),
            (
                party(&[0xa1, 2, tag::UTF8_STRING, 0]),
                party_name(PartyNameRule::Empty),
            ),
            (
                party(&[0xa1, 3, tag::UTF8_STRING, 1, 0xff]),
                party_name(PartyNameRule::Encoding),
            ),
            (
                party(&[0xa1, 3, tag::IA5_STRING, 1, b'x']),
                party_name(PartyNameRule::Type),
            ),
            (encode_tlv(0x89, b"x"), Fault::AltNameForm),
            (encode_tlv(0x87, &[10, 0, 0]), Fault::AltAddressLength),
        ] {
            let foreign = directory(&postal_address);
            for entries in [
                alloc::vec![bad.clone()],
                alloc::vec![foreign.clone(), bad.clone()],
                alloc::vec![bad, foreign],
            ] {
                let san = raw(false, &entries);
                assert_eq!(read(&san), Err(Error::Malformed(fault)));
                assert_eq!(issue(&[san]).err(), Some(Error::Malformed(fault)));
            }
        }
        for (form, fault) in [
            (0xa0, Fault::EmptyAltName(GeneralNameForm::Other)),
            (0x81, blank(TextName::Email)),
            (0x82, blank(TextName::Dns)),
            (0xa3, Fault::EmptyAltName(GeneralNameForm::X400)),
            (0xa5, Fault::EmptyAltName(GeneralNameForm::EdiParty)),
            (0x86, blank(TextName::Uri)),
            (0x87, Fault::AltAddressLength),
            (0x88, Fault::EmptyAltName(GeneralNameForm::RegisteredId)),
        ] {
            for is_critical in [false, true] {
                let san = raw(is_critical, &[encode_tlv(form, &[])]);
                assert_eq!(read(&san), Err(Error::Malformed(fault)), "{form:02x}");
                assert_eq!(
                    issue(&[san]).err(),
                    Some(Error::Malformed(fault)),
                    "{form:02x}"
                );
            }
        }

        // It can be read and names nobody.
        let blank = cn(" ").to_der();
        let san = raw(false, &[encode_tlv(0xa4, &blank)]);
        assert_eq!(read(&san), Ok(()));
        assert_eq!(
            issue(&[san]).err(),
            Some(Error::Malformed(Fault::Name(
                NameField::AltName,
                NameRule::Blank
            )))
        );

        let trailing = [
            encode_sequence(&postal_address),
            straumr_crypto::der::encode_null(),
        ]
        .concat();
        let san = raw(false, &[encode_tlv(0xa4, &trailing)]);
        let expected = Some(Error::Der(straumr_crypto::der::Error::TrailingData));
        assert_eq!(issue(core::slice::from_ref(&san)).err(), expected);
        assert_eq!(read(&san).err(), expected);

        // Which of two would count is open.
        let san = extension::subject_alt_name(&[host()]).unwrap();
        assert!(issue(&[san.clone(), san]).is_err());
        let general = |host: &str| {
            Certificate::issue_general(
                &signer,
                &cn("ca"),
                &cn("leaf"),
                &public,
                &validity,
                1,
                false,
                &[host],
            )
        };
        assert!(general("10.0.0.1").is_ok());
        assert!(general("*.host.example").is_ok());
        assert!(general("::1").is_ok());
        assert!(general("10.1").is_err());
    }

    /// Both ways to a signature refuse what no verifier would take, and what
    /// they let through can be read.
    #[test]
    fn an_identity_that_no_reader_takes_is_not_signed() {
        let key = crate::test_util::p384_key(b"identity");
        let signer = CertSigner::Ecdsa(&key);
        let public = signer.public_key();
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let issue =
            |issuer: &DistinguishedName, subject: &DistinguishedName, serial, exts: &[_]| {
                let prepared = Certificate::prepare(
                    SignatureAlgId::Ecdsa(straumr_crypto::hash::HashId::Sha384),
                    issuer,
                    subject,
                    &public,
                    &validity,
                    serial,
                    exts,
                );
                let issued = Certificate::issue_with_extensions(
                    &signer, issuer, subject, &public, &validity, serial, exts,
                );
                assert_eq!(prepared.is_ok(), issued.is_ok());
                issued.map(|cert| Certificate::parse_der(cert.to_der()).unwrap())
            };
        let (empty, cn) = (DistinguishedName::new(), DistinguishedName::common_name);
        let (ca, leaf) = (cn("ca"), cn("leaf"));
        issue(&ca, &leaf, 1, &[]).unwrap();
        for (issuer, subject, serial) in [
            (&ca, &leaf, 0),
            (&empty, &leaf, 1),
            (&ca, &empty, 1),
            (&ca, &cn("two\nlines"), 1),
            (&cn("nul\0"), &leaf, 1),
            (&ca, &cn("leaf").with_country("Ø"), 1),
            (&ca, &cn("leaf").with_email_address("a@bücher.example"), 1),
        ] {
            assert!(issue(issuer, subject, serial, &[]).is_err(), "{subject:?}");
        }
        let mut san =
            extension::subject_alt_name(&[GeneralName::Dns("host.example".into())]).unwrap();
        assert!(issue(&ca, &empty, 1, core::slice::from_ref(&san)).is_err());
        san.critical = true;
        let san = core::slice::from_ref(&san);
        issue(&ca, &empty, 1, san).unwrap();

        // A blank name is no empty one, so nothing takes its place. One that was
        // read is no better than one that would be written.
        assert!(issue(&ca, &cn(""), 1, san).is_err());
        assert!(issue(&ca, &cn("leaf").with_organization(" "), 1, san).is_err());
        let blank = Name::from_der(&cn("").to_der()).unwrap();
        let ca = ca.to_name().unwrap();
        for (issuer, subject, field) in [
            (&ca, &blank, NameField::Subject),
            (&blank, &ca, NameField::Issuer),
        ] {
            let issued = Certificate::issue_with_extensions(
                &signer, issuer, subject, &public, &validity, 1, san,
            );
            assert_eq!(
                issued.err(),
                Some(Error::Malformed(Fault::Name(field, NameRule::Blank)))
            );
            let algorithm = SignatureAlgId::Ecdsa(straumr_crypto::hash::HashId::Sha384);
            let prepared =
                Certificate::prepare(algorithm, issuer, subject, &public, &validity, 1, san);
            assert_eq!(
                prepared.err(),
                Some(Error::Malformed(Fault::Name(field, NameRule::Blank)))
            );
        }
        // It is still read.
        let algorithm = signer.algorithm_identifier();
        let spki = public.to_spki_der();
        let tbs = build_tbs_raw(
            1,
            blank.to_der(),
            blank.to_der(),
            &validity,
            &spki,
            &algorithm,
            &[],
        )
        .unwrap();
        let der = encode_sequence(&[tbs, algorithm, encode_bit_string(&[1])].concat());
        let read = Certificate::parse_der(&der).unwrap();
        assert_eq!(read.check_well_formed(), Ok(()));
        assert_eq!(read.subject().unwrap(), blank);
    }

    /// What an extension holds is the caller's affair, and nothing else becomes it over an
    /// extension that this crate cannot read: whoever signs elsewhere is not handed a
    /// certificate that no reader takes either.
    #[test]
    fn an_unreadable_extension_hides_nothing() {
        use crate::x509::ParseLimit;
        use straumr_crypto::der::encode_null;
        use straumr_crypto::rsa::{BoxedRsaPublicKey, Error as RsaError, RsaPolicy};

        #[derive(Clone)]
        struct Order {
            issuer: DistinguishedName,
            validity: Validity,
            public: AnyPublicKey,
            serial: u64,
            extensions: Vec<Extension>,
        }
        let key = crate::test_util::p384_key(b"hiding");
        let signer = CertSigner::Ecdsa(&key);
        let subject = DistinguishedName::common_name("leaf");
        let issue = |order: &Order| {
            let prepared = Certificate::prepare(
                SignatureAlgId::Ecdsa(straumr_crypto::hash::HashId::Sha384),
                &order.issuer,
                &subject,
                &order.public,
                &order.validity,
                order.serial,
                &order.extensions,
            );
            let issued = Certificate::issue_with_extensions(
                &signer,
                &order.issuer,
                &subject,
                &order.public,
                &order.validity,
                order.serial,
                &order.extensions,
            );
            assert_eq!(prepared.err(), issued.as_ref().err().copied());
            issued
        };
        let rsa = |bits: usize| {
            let mut modulus = alloc::vec![0xff; bits.div_ceil(8)];
            modulus[0] >>= modulus.len() * 8 - bits;
            let der = encode_sequence(&[encode_integer(&modulus), encode_integer(&[3])].concat());
            let any = RsaPolicy {
                min_bits: 1,
                ..RsaPolicy::LEGACY
            };
            AnyPublicKey::Rsa(BoxedRsaPublicKey::from_pkcs1_der_with_policy(&der, &any).unwrap())
        };
        let at = |year| Time::utc(year, 1, 1, 0, 0, 0);
        // There are enough of them that nobody knows.
        let filled = |mut extensions: Vec<Extension>, count: usize| {
            for last in 0..100 {
                if extensions.len() < count {
                    extensions.push(Extension {
                        oid: Oid::from_body(&[0x2a, 3, last]).unwrap().into(),
                        critical: false,
                        value: encode_null(),
                    });
                }
            }
            extensions
        };

        let san = |critical, entry: &[u8]| Extension {
            oid: oid::SUBJECT_ALT_NAME.into(),
            critical,
            value: encode_sequence(entry),
        };
        let unreadable = Extension {
            oid: oid::BASIC_CONSTRAINTS.into(),
            critical: true,
            value: encode_null(),
        };
        let host = GeneralName::Dns("host.example".into()).to_der();
        for (extension, readable) in [
            (san(false, &host), true),
            // A `registeredID`, which only whoever relies on it has to know.
            (san(true, &[0x88, 3, 0x2b, 6, 1]), true),
            (unreadable, false),
        ] {
            let sound = Order {
                issuer: DistinguishedName::common_name("ca"),
                validity: Validity::new(at(2024), at(2034)),
                public: signer.public_key(),
                serial: 1,
                extensions: alloc::vec![extension],
            };
            let instant = Validity::new(at(2024), at(2024));
            let most = filled(sound.extensions.clone(), 64);
            for order in [
                sound.clone(),
                Order {
                    validity: instant,
                    ..sound.clone()
                },
                Order {
                    extensions: most,
                    ..sound.clone()
                },
                Order {
                    public: rsa(256),
                    ..sound.clone()
                },
            ] {
                let issued = issue(&order).unwrap();
                assert_eq!(issued.check_well_formed(), Ok(()));
                assert_eq!(Certificate::parse_der(issued.to_der()).is_ok(), readable);
            }

            let twice = [&sound.extensions[..], &sound.extensions].concat();
            let too_many = filled(sound.extensions.clone(), 65);
            // The repeated one is the last of them, beyond where the count is over.
            let both = [&too_many[..], &too_many[64..]].concat();
            for (order, expected) in [
                (
                    Order {
                        validity: Validity::new(at(2034), at(2024)),
                        ..sound.clone()
                    },
                    Error::Malformed(Fault::ValidityOrder),
                ),
                (
                    Order {
                        extensions: too_many,
                        ..sound.clone()
                    },
                    Error::LimitExceeded(ParseLimit::Extensions),
                ),
                (
                    Order {
                        extensions: both,
                        ..sound.clone()
                    },
                    Error::Malformed(Fault::Extensions(
                        ExtensionsField::Certificate,
                        ExtensionsRule::Duplicate,
                    )),
                ),
                (
                    Order {
                        extensions: twice,
                        ..sound.clone()
                    },
                    Error::Malformed(Fault::Extensions(
                        ExtensionsField::Certificate,
                        ExtensionsRule::Duplicate,
                    )),
                ),
                (
                    Order {
                        public: rsa(255),
                        ..sound.clone()
                    },
                    Error::Rsa(RsaError::ModulusBits {
                        bits: 255,
                        policy: RsaPolicy::LEGACY,
                    }),
                ),
                (
                    Order {
                        issuer: DistinguishedName::new(),
                        ..sound.clone()
                    },
                    Error::Malformed(Fault::Name(NameField::Issuer, NameRule::Empty)),
                ),
                (
                    Order {
                        serial: 0,
                        ..sound.clone()
                    },
                    Error::Malformed(Fault::SerialZero),
                ),
            ] {
                assert_eq!(issue(&order).err(), Some(expected));
            }

            // One that never got a signature is none.
            let prepared = Certificate::prepare(
                SignatureAlgId::Ecdsa(straumr_crypto::hash::HashId::Sha384),
                &sound.issuer,
                &subject,
                &sound.public,
                &sound.validity,
                sound.serial,
                &sound.extensions,
            );
            assert_eq!(
                prepared.unwrap().finish(&[]).err(),
                Some(Error::Malformed(Fault::EmptySignature))
            );
        }
    }

    /// A CA whose name this crate would not write itself keeps it in all that is
    /// issued under what its certificate says, and verifiers find the CA and its
    /// CRL by it.
    #[test]
    fn what_a_ca_issues_has_its_exact_name() {
        use crate::tls::{CertificatePolicy, CertificateReason, CrlStore, RootCertStore};
        use crate::x509::{CrlBuilder, KeyUsageBits};
        use straumr_crypto::der::{encode_oid, encode_string, encode_tlv, tag};
        const LOCALITY: Oid<'static> = straumr_crypto::oid!(2, 5, 4, 7);
        const SERIAL_NUMBER: Oid<'static> = straumr_crypto::oid!(2, 5, 4, 5);
        let atv = |id: Oid<'_>, tag, text: &str| {
            encode_sequence(&[encode_oid(id), encode_string(tag, text)].concat())
        };
        let rdn = |atvs: &[Vec<u8>]| encode_tlv(tag::SET, &atvs.concat());
        let der = encode_sequence(
            &[
                rdn(&[atv(oid::COMMON_NAME, tag::PRINTABLE_STRING, "ca")]),
                rdn(&[atv(oid::ORGANIZATIONAL_UNIT, tag::UTF8_STRING, "North")]),
                rdn(&[
                    atv(SERIAL_NUMBER, tag::PRINTABLE_STRING, "7"),
                    atv(LOCALITY, tag::UTF8_STRING, "Oslo"),
                ]),
                rdn(&[atv(oid::ORGANIZATIONAL_UNIT, tag::UTF8_STRING, "South")]),
            ]
            .concat(),
        );
        let ca_key = crate::test_util::p384_key(b"exact ca");
        let leaf_key = crate::test_util::p384_key(b"exact leaf");
        let (ca, holder) = (CertSigner::Ecdsa(&ca_key), CertSigner::Ecdsa(&leaf_key));
        let public = holder.public_key();
        let from = Time::utc(2024, 1, 1, 0, 0, 0);
        let until = Time::utc(2034, 1, 1, 0, 0, 0);
        let validity = Validity::new(from, until);
        let written = Name::from_der(&der).unwrap();
        let root =
            Certificate::self_signed_general(&ca, &written, &validity, 1, true, &[]).unwrap();
        let extended = Certificate::self_signed_with_extensions(
            &ca,
            &written,
            &validity,
            1,
            &legacy_extensions(true, &[]),
        )
        .unwrap();
        for cert in [&root, &extended] {
            assert_eq!(cert.subject_der().unwrap(), der);
            assert_eq!(cert.issuer_der().unwrap(), der);
        }

        let name = root.subject().unwrap();
        let host = DistinguishedName::common_name("host.example");
        let sans = ["host.example"];
        let extensions = legacy_extensions(false, &sans);
        let request = CertificationRequest::create(&holder, &host, &sans).unwrap();
        let prepared = Certificate::prepare(
            SignatureAlgId::Ecdsa(straumr_crypto::hash::HashId::Sha384),
            &name,
            &host,
            &public,
            &validity,
            4,
            &extensions,
        )
        .unwrap();
        let signature = ca.sign(prepared.tbs()).unwrap();
        let issued = [
            Certificate::issue_general(&ca, &name, &host, &public, &validity, 2, false, &sans)
                .unwrap(),
            Certificate::issue_from_csr(
                &ca,
                &name,
                &request.verify_self_signed().unwrap(),
                &validity,
                3,
                false,
            )
            .unwrap(),
            prepared.finish(&signature).unwrap(),
        ];
        let mut roots = RootCertStore::new();
        roots.add_der(root.to_der().to_vec()).unwrap();
        let policy = CertificatePolicy::new(roots);
        let now = Time::utc(2027, 1, 1, 0, 0, 0);
        for (cert, serial) in issued.iter().zip(2..) {
            assert_eq!(cert.issuer().unwrap(), name);
            let chain = [cert.to_der().to_vec()];
            policy.verify_server_path(&chain, &now).unwrap();

            let mut list = CrlBuilder::new(&name, from, until).unwrap();
            list.revoke(
                crate::x509::SerialNumber::from_magnitude(&[serial]),
                from,
                None,
            );
            let list = list.sign(&ca).unwrap();
            assert_eq!(*list.issuer(), name);
            let mut lists = CrlStore::new();
            lists.add(list);
            let refused = policy
                .clone()
                .with_crls(lists)
                .verify_server_path(&chain, &now);
            assert_eq!(
                refused.unwrap_err().certificate().unwrap().reason(),
                &CertificateReason::Revoked
            );
        }

        // It holds as a subject, in a request and in extensions too.
        let request = CertificationRequest::create(&holder, &name, &[]).unwrap();
        assert_eq!(*request.subject(), name);
        let exts = [
            extension::key_usage(KeyUsageBits::DIGITAL_SIGNATURE).unwrap(),
            extension::subject_alt_name(&[GeneralName::DirectoryName(name.clone())]).unwrap(),
        ];
        let cert =
            Certificate::issue_with_extensions(&ca, &host, &name, &public, &validity, 5, &exts)
                .unwrap();
        assert_eq!(cert.subject().unwrap(), name);
        assert_eq!(
            cert.subject_alt_directory_names().unwrap(),
            core::slice::from_ref(&name)
        );

        // The same words written anew are another name, and nobody finds the CA.
        let anew = DistinguishedName::common_name("ca").with_organizational_unit("South");
        let astray =
            Certificate::issue_general(&ca, &anew, &host, &public, &validity, 6, false, &sans)
                .unwrap();
        let chain = [astray.to_der().to_vec()];
        assert!(policy.verify_server_path(&chain, &now).is_err());
    }

    /// A source of one's own changes the signature at most, and with it nothing that the
    /// certificate or the request says.
    #[test]
    fn what_is_prepared_is_what_is_issued() {
        let key = crate::test_util::p384_key(b"both ways");
        let signer = CertSigner::Ecdsa(&key);
        let public = signer.public_key();
        let mut rng = crate::test_util::drbg(b"both ways", b"n");
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let ca = DistinguishedName::common_name("ca");
        let hosts = ["BÜCHER.example.", "*.EXAMPLE.org", "::1"];
        for subject in [
            DistinguishedName::new(),
            DistinguishedName::common_name("leaf"),
        ] {
            let request = CertificationRequest::create(&signer, &subject, &hosts).unwrap();
            assert_eq!(
                CertificationRequest::create_with_rng(&signer, &subject, &hosts, &mut rng),
                Ok(request.clone())
            );
            let proof = request.verify_self_signed().unwrap();
            let algorithm = signer.algorithm();
            for (prepared, issued) in [
                (
                    Certificate::prepare_general(
                        algorithm, &ca, &subject, &public, &validity, 7, false, &hosts,
                    ),
                    Certificate::issue_general(
                        &signer, &ca, &subject, &public, &validity, 7, false, &hosts,
                    ),
                ),
                (
                    Certificate::prepare_from_csr(algorithm, &ca, &proof, &validity, 7, false),
                    Certificate::issue_from_csr(&signer, &ca, &proof, &validity, 7, false),
                ),
            ] {
                let prepared = prepared.unwrap();
                let signature = signer.sign_with_rng(prepared.tbs(), &mut rng).unwrap();
                assert_eq!(prepared.finish(&signature), issued);
                assert!(issued.is_ok());
            }
        }
    }

    /// A request that names its host in the SAN alone, as ACME clients write
    /// them, gives a certificate that verifiers take.
    #[test]
    fn a_san_in_place_of_the_subject_is_critical() {
        let key = crate::test_util::p384_key(b"no subject");
        let signer = CertSigner::Ecdsa(&key);
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let ca = DistinguishedName::common_name("ca");
        for (subject, critical) in [
            (DistinguishedName::new(), true),
            (DistinguishedName::common_name("leaf"), false),
        ] {
            let request =
                CertificationRequest::create(&signer, &subject, &["host.example"]).unwrap();
            let public = signer.public_key();
            for cert in [
                Certificate::issue_from_csr(
                    &signer,
                    &ca,
                    &request.verify_self_signed().unwrap(),
                    &validity,
                    1,
                    false,
                )
                .unwrap(),
                Certificate::issue_general(
                    &signer,
                    &ca,
                    &subject,
                    &public,
                    &validity,
                    1,
                    false,
                    &["host.example"],
                )
                .unwrap(),
            ] {
                let cert = Certificate::parse_der(cert.to_der()).unwrap();
                assert_eq!(cert.subject_alt_names().unwrap(), ["host.example"]);
                let extensions = cert.extensions().unwrap();
                let san = extensions.iter().find(|e| e.oid == oid::SUBJECT_ALT_NAME);
                assert_eq!(san.unwrap().critical, critical);
            }
        }
        let bare = CertificationRequest::create(&signer, &DistinguishedName::new(), &[]).unwrap();
        assert_eq!(
            Certificate::issue_from_csr(
                &signer,
                &ca,
                &bare.verify_self_signed().unwrap(),
                &validity,
                1,
                false
            )
            .err(),
            Some(Error::Malformed(Fault::EmptySubject))
        );
    }
}
