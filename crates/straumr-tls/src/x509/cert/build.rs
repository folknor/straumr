//! Certificate issuance and assembly.

use alloc::vec::Vec;

use super::{Certificate, parse_ipv4};
use crate::der::{encode_bit_string, encode_context, encode_integer, encode_sequence};
use crate::rsa::{BoxedRsaPrivateKey, BoxedRsaPublicKey};
use crate::x509::{
    AnyPrivateKey, AnyPublicKey, CertSigner, CertificationRequest, Error, Extension, GeneralName,
    Name, SignatureAlgId, ToName, Validity,
};
use crate::x509::{extension, oid};

/// Translates the legacy `(is_ca, sans)` shape into a fresh [`Extension`]
/// vector: critical basicConstraints + (when non-empty) non-critical
/// subjectAltName. Each `sans` string is auto-routed to the correct
/// GeneralName variant by shape: an IPv4 dotted-quad becomes iPAddress
/// (`[7]` 4-byte form); any other string goes into dNSName (`[2]`). IPv6
/// strings require the explicit `GeneralName::IpV6` form via a caller
/// that builds extensions directly - this helper handles only IPv4 and
/// hostnames because that's what the existing `&[&str]` callers use.
pub(crate) fn legacy_extensions(is_ca: bool, sans: &[&str]) -> Vec<Extension> {
    let mut v = Vec::new();
    v.push(extension::basic_constraints(is_ca, None));
    if !sans.is_empty() {
        let names: Vec<GeneralName> = sans
            .iter()
            .map(|s| {
                if let Some(v4) = parse_ipv4(s) {
                    GeneralName::IpV4(v4)
                } else {
                    GeneralName::Dns((*s).into())
                }
            })
            .collect();
        v.push(extension::subject_alt_name(&names));
    }
    v
}

/// Encodes the `[3] Extensions` field for an arbitrary slice of extensions.
fn extensions_explicit(exts: &[Extension]) -> Vec<u8> {
    extension::encode_extensions_field(exts)
}

/// Builds the DER `TBSCertificate` from pre-encoded issuer and subject names,
/// `SubjectPublicKeyInfo`, inner `signature` AlgorithmIdentifier, and an
/// arbitrary slice of v3 extensions.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_tbs_raw(
    serial: u64,
    issuer_der: &[u8],
    subject_der: &[u8],
    validity: &Validity,
    spki_der: &[u8],
    sig_algid: &[u8],
    extensions: &[Extension],
) -> Result<Vec<u8>, Error> {
    let mut body = Vec::new();
    body.extend_from_slice(&encode_context(0, &encode_integer(&[2]))); // version v3
    body.extend_from_slice(&encode_integer(&serial.to_be_bytes()));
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
        body.extend_from_slice(&extensions_explicit(extensions));
    }
    Ok(encode_sequence(&body))
}

/// What this crate and other strict readers refuse a certificate for is not
/// signed: no issuer, no positive serial number (RFC 5280 §4.1.2.2 and
/// §4.1.2.4), and an empty subject without a critical `subjectAltName` in its
/// place (§4.1.2.6).
fn check_identity(
    issuer: &Name,
    subject: &Name,
    serial: u64,
    extensions: &[Extension],
) -> Result<(), Error> {
    let named_elsewhere = || {
        extensions
            .iter()
            .any(|e| e.critical && e.oid == oid::SUBJECT_ALT_NAME)
    };
    if serial == 0 || issuer.is_empty() || (subject.is_empty() && !named_elsewhere()) {
        return Err(Error::Malformed);
    }
    Ok(())
}

/// [`legacy_extensions`] for this subject: `subjectAltName` is critical if
/// nothing else names it (RFC 5280 §4.2.1.6).
fn default_extensions(subject: &Name, is_ca: bool, sans: &[&str]) -> Vec<Extension> {
    let mut extensions = legacy_extensions(is_ca, sans);
    if subject.is_empty() {
        for extension in &mut extensions {
            extension.critical |= extension.oid == oid::SUBJECT_ALT_NAME;
        }
    }
    extensions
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
    /// The DER `TBSCertificate` bytes the external signer must sign. The signer
    /// applies the hash/padding of the algorithm passed to
    /// [`Certificate::prepare`]; these bytes are unhashed.
    pub fn tbs(&self) -> &[u8] {
        &self.tbs
    }

    /// Assembles the final `Certificate` from the externally produced
    /// `signature` (the raw `signatureValue` bytes, encoded as documented on
    /// the [`SignatureAlgId`] variant).
    pub fn finish(self, signature: &[u8]) -> Certificate {
        let der = encode_sequence(&[self.tbs, self.algid, encode_bit_string(signature)].concat());
        Certificate { der }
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
        serial: u64,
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
    /// the given dNSName entries (the modern way to bind host names).
    #[allow(clippy::too_many_arguments)]
    pub fn issue_with_sans(
        issuer_key: &BoxedRsaPrivateKey,
        issuer: &dyn ToName,
        subject: &dyn ToName,
        subject_key: &BoxedRsaPublicKey,
        validity: &Validity,
        serial: u64,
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
        serial: u64,
        is_ca: bool,
    ) -> Result<Certificate, Error> {
        let name = subject.to_name()?;
        Self::issue(
            key,
            &name,
            &name,
            &key.public_key(),
            validity,
            serial,
            is_ca,
        )
    }

    /// Issues a self-signed certificate carrying a `subjectAltName` with the
    /// given dNSName entries, signed by any [`AnyPrivateKey`] capable of
    /// signing (RSA, ECDSA, ML-DSA). A key-agreement key (X25519) returns [`Error::UnsupportedAlgorithm`].
    pub fn self_signed_with_sans(
        key: &AnyPrivateKey,
        subject: &dyn ToName,
        validity: &Validity,
        serial: u64,
        is_ca: bool,
        dns_names: &[&str],
    ) -> Result<Certificate, Error> {
        let signer = key.cert_signer()?;
        let subject_key = signer.public_key();
        let name = subject.to_name()?;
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
        serial: u64,
        is_ca: bool,
        dns_names: &[&str],
    ) -> Result<Certificate, Error> {
        let subject = subject.to_name()?;
        let exts = default_extensions(&subject, is_ca, dns_names);
        Self::issue_under(
            signer,
            &issuer.to_name()?,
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
    /// either a wrapper around it ([`issue_general`](Self::issue_general)
    /// translates `is_ca`/`dns_names` into a default extension vector and
    /// calls into here) or a thin RSA-only convenience.
    ///
    /// Issuing is [`Error::Malformed`] or a DER error, here as in the others
    /// and in [`prepare`](Self::prepare), if verifiers would have to refuse the
    /// certificate for who it is about: the serial number is zero, the issuer
    /// is empty, a name has a character that it cannot hold, or the subject is
    /// empty and no critical `subjectAltName` takes its place. The extensions
    /// are the caller's own affair otherwise.
    #[allow(clippy::too_many_arguments)]
    pub fn issue_with_extensions(
        signer: &CertSigner,
        issuer: &dyn ToName,
        subject: &dyn ToName,
        subject_key: &AnyPublicKey,
        validity: &Validity,
        serial: u64,
        extensions: &[Extension],
    ) -> Result<Certificate, Error> {
        Self::issue_under(
            signer,
            &issuer.to_name()?,
            &subject.to_name()?,
            subject_key,
            validity,
            serial,
            extensions,
        )
    }

    /// What all of them end in, with both names settled.
    fn issue_under(
        signer: &CertSigner,
        issuer: &Name,
        subject: &Name,
        subject_key: &AnyPublicKey,
        validity: &Validity,
        serial: u64,
        extensions: &[Extension],
    ) -> Result<Certificate, Error> {
        check_identity(issuer, subject, serial, extensions)?;
        let algid = signer.algorithm_identifier();
        let tbs = build_tbs_raw(
            serial,
            issuer.to_der(),
            subject.to_der(),
            validity,
            &subject_key.to_spki_der(),
            &algid,
            extensions,
        )?;
        let sig = signer.sign(&tbs)?;
        Ok(PreparedCertificate { tbs, algid }.finish(&sig))
    }

    /// Begins two-phase issuance for a CA key held outside the process
    /// (TPM/HSM): encodes the `TBSCertificate` with the `sig_alg` algorithm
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
        serial: u64,
        extensions: &[Extension],
    ) -> Result<PreparedCertificate, Error> {
        let (issuer, subject) = (issuer.to_name()?, subject.to_name()?);
        check_identity(&issuer, &subject, serial, extensions)?;
        let algid = sig_alg.algorithm_identifier();
        let tbs = build_tbs_raw(
            serial,
            issuer.to_der(),
            subject.to_der(),
            validity,
            &subject_key.to_spki_der(),
            &algid,
            extensions,
        )?;
        Ok(PreparedCertificate { tbs, algid })
    }

    /// Issues a self-signed certificate (issuer == subject, signed by `signer`)
    /// carrying an arbitrary slice of v3 extensions.
    pub fn self_signed_with_extensions(
        signer: &CertSigner,
        subject: &dyn ToName,
        validity: &Validity,
        serial: u64,
        extensions: &[Extension],
    ) -> Result<Certificate, Error> {
        let (key, name) = (signer.public_key(), subject.to_name()?);
        Self::issue_under(signer, &name, &name, &key, validity, serial, extensions)
    }

    /// Issues a self-signed certificate using `signer` for both the key and the
    /// signature (RSA, ECDSA or ML-DSA).
    pub fn self_signed_general(
        signer: &CertSigner,
        subject: &dyn ToName,
        validity: &Validity,
        serial: u64,
        is_ca: bool,
        dns_names: &[&str],
    ) -> Result<Certificate, Error> {
        let (key, name) = (signer.public_key(), subject.to_name()?);
        Self::issue_general(
            signer, &name, &name, &key, validity, serial, is_ca, dns_names,
        )
    }

    /// Issues a certificate from a verified PKCS#10 [`CertificationRequest`].
    ///
    /// The CSR's self-signature is checked first; the new certificate takes its
    /// complete subject, public key, and `subjectAltName` dNSNames from the
    /// request. The caller must authorize all of that: every one of the
    /// [`Name::attributes`] of [`CertificationRequest::subject`] and of the
    /// [`subject_alt_names`](CertificationRequest::subject_alt_names).
    pub fn issue_from_csr(
        signer: &CertSigner,
        issuer: &dyn ToName,
        csr: &CertificationRequest,
        validity: &Validity,
        serial: u64,
        is_ca: bool,
    ) -> Result<Certificate, Error> {
        csr.verify_self_signed()?;
        let subject = csr.subject()?;
        let subject_key = csr.public_key()?;
        let sans = csr.subject_alt_names()?;
        let san_refs: Vec<&str> = sans.iter().map(alloc::string::String::as_str).collect();
        let extensions = default_extensions(&subject, is_ca, &san_refs);
        Self::issue_under(
            signer,
            &issuer.to_name()?,
            &subject,
            &subject_key,
            validity,
            serial,
            &extensions,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::x509::{DistinguishedName, Time};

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
                    SignatureAlgId::EcdsaSha384,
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
        let mut san = extension::subject_alt_name(&[GeneralName::Dns("host.example".into())]);
        assert!(issue(&ca, &empty, 1, core::slice::from_ref(&san)).is_err());
        san.critical = true;
        issue(&ca, &empty, 1, core::slice::from_ref(&san)).unwrap();
    }

    /// A CA whose name this crate would not write itself keeps it in all that is
    /// issued under what its certificate says, and verifiers find the CA and its
    /// CRL by it.
    #[test]
    fn what_a_ca_issues_has_its_exact_name() {
        use crate::der::{encode_string, encode_tlv, oid_tlv, tag};
        use crate::tls::{CertificatePolicy, CertificateReason, CrlStore, RootCertStore};
        use crate::x509::{CrlBuilder, KeyUsageBits};
        const LOCALITY: &[u64] = &[2, 5, 4, 7];
        const SERIAL_NUMBER: &[u64] = &[2, 5, 4, 5];
        let atv = |arcs: &[u64], tag, text: &str| {
            encode_sequence(&[oid_tlv(arcs), encode_string(tag, text)].concat())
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
        let validity = Validity::new(from.clone(), until.clone());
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
            SignatureAlgId::EcdsaSha384,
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
            Certificate::issue_from_csr(&ca, &name, &request, &validity, 3, false).unwrap(),
            prepared.finish(&signature),
        ];
        let mut roots = RootCertStore::new();
        roots.add_der(root.to_der().to_vec()).unwrap();
        let policy = CertificatePolicy::new(roots);
        let now = Time::utc(2027, 1, 1, 0, 0, 0);
        for (cert, serial) in issued.iter().zip(2..) {
            assert_eq!(cert.issuer().unwrap(), name);
            let chain = [cert.to_der().to_vec()];
            policy.verify_server_path(&chain, &now).unwrap();

            let mut list = CrlBuilder::new(&name, from.clone(), until.clone()).unwrap();
            list.revoke(&[serial], from.clone(), None);
            let list = list.sign(&ca).unwrap();
            assert_eq!(list.issuer().unwrap(), name);
            let mut lists = CrlStore::new();
            lists.add(list).unwrap();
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
        assert_eq!(request.subject().unwrap(), name);
        let exts = [
            extension::key_usage(KeyUsageBits::DIGITAL_SIGNATURE),
            extension::subject_alt_name(&[GeneralName::DirectoryName(name.clone())]),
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
                Certificate::issue_from_csr(&signer, &ca, &request, &validity, 1, false).unwrap(),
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
            Certificate::issue_from_csr(&signer, &ca, &bare, &validity, 1, false).err(),
            Some(Error::Malformed)
        );
    }
}
