//! PKCS#10 certification requests (CSRs).
//!
//! A `CertificationRequest` binds a subject name (and an optional `subjectAltName`,
//! carried as an `extensionRequest` attribute) to a public key, signed
//! by the corresponding private key. A CA turns one into a certificate with
//! [`Certificate::issue_from_csr`](super::Certificate::issue_from_csr).

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use super::cert::{check_extensions, names_from_strings, parse_general_names};
use super::extension::{self, Extension, GeneralName};
use super::{CertSigner, Error, Name, ToName, oid};
use straumr_crypto::der::{
    Oid, Reader, encode_bit_string, encode_context, encode_integer, encode_oid, encode_sequence,
    encode_tlv, pem_decode, pem_encode, tag,
};
use straumr_crypto::keys::AnyPublicKey;

const PEM_LABEL: &str = "CERTIFICATE REQUEST";

/// A PKCS#10 certification request, stored as its DER encoding.
#[derive(Clone, PartialEq, Eq)]
pub struct CertificationRequest {
    der: Vec<u8>,
}

impl core::fmt::Debug for CertificationRequest {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CertificationRequest")
            .field("der_len", &self.der.len())
            .finish()
    }
}

/// The three top-level fields of a `CertificationRequest`.
struct CsrParts<'a> {
    /// Raw `CertificationRequestInfo` element (TLV), used for signing.
    cri: &'a [u8],
    /// DER of the complete `signatureAlgorithm` AlgorithmIdentifier.
    sig_algid: &'a [u8],
    /// Signature bits.
    signature: &'a [u8],
}

/// Encodes the `[0] attributes` field of a `CertificationRequestInfo`: empty, or
/// a single `extensionRequest` attribute carrying the given Extensions.
fn attributes(exts: &[Extension]) -> Vec<u8> {
    if exts.is_empty() {
        return encode_context(0, &[]);
    }
    // extensionRequest ::= Extensions ::= SEQUENCE OF Extension.
    let exts_seq = extension::encode_extensions(exts);
    let values = encode_tlv(tag::SET, &exts_seq); // values SET OF { Extensions }
    let attr = encode_sequence(&[encode_oid(oid::EXTENSION_REQUEST), values].concat());
    encode_context(0, &attr) // [0] IMPLICIT SET OF Attribute
}

impl CertificationRequest {
    /// Creates a CSR for `subject`, signed by `signer`. The request's public key
    /// is the signer's; `dns_names`, when non-empty, are requested as a
    /// `subjectAltName` via an `extensionRequest` attribute. As in
    /// [`Certificate::issue_general`](super::Certificate::issue_general) both IPv4 and IPv6 become
    /// iPAddress entries. DNS names are normalized to ASCII and may start
    /// with `*.`. Duplicate entries are omitted.
    pub fn create(
        signer: &CertSigner,
        subject: &dyn ToName,
        dns_names: &[&str],
    ) -> Result<Self, Error> {
        let exts = if dns_names.is_empty() {
            Vec::new()
        } else {
            let names = names_from_strings(dns_names, true)?;
            vec![extension::subject_alt_name(&names)]
        };
        Self::create_with_extensions(signer, subject, &exts)
    }

    /// Creates a CSR for `subject` carrying an arbitrary slice of v3 extensions
    /// inside an `extensionRequest` PKCS#9 attribute (`SEQUENCE OF Extension`).
    /// An empty slice yields a CSR with an empty `attributes [0]` field.
    ///
    /// Not signed is what a CA would have to refuse, by the rules of
    /// [`Certificate::issue_with_extensions`](super::Certificate::issue_with_extensions):
    /// a subject with a character that its attribute cannot hold or with nothing
    /// but white space, an extension that is there twice, and a `subjectAltName`
    /// with an entry that names nobody or that a reader has to refuse. The subject
    /// can be empty. The other extensions are the caller's own affair.
    pub fn create_with_extensions(
        signer: &CertSigner,
        subject: &dyn ToName,
        extensions: &[Extension],
    ) -> Result<Self, Error> {
        let subject = subject.to_name()?;
        subject.check_for_signing()?;
        check_extensions(extensions)?;
        Self::sign(signer, &subject, extensions)
    }

    /// Signs whatever it is given.
    fn sign(signer: &CertSigner, subject: &Name, extensions: &[Extension]) -> Result<Self, Error> {
        let spki = signer.public_key().to_spki_der();
        let cri = encode_sequence(
            &[
                encode_integer(&[0]), // version v1 (0)
                subject.to_der().to_vec(),
                spki,
                attributes(extensions),
            ]
            .concat(),
        );
        let algid = signer.algorithm_identifier();
        let sig = signer.sign(&cri)?;
        let der = encode_sequence(&[cri, algid, encode_bit_string(&sig)].concat());
        Ok(CertificationRequest { der })
    }

    /// Wraps existing CSR DER (validating that it is a single SEQUENCE with
    /// no trailing bytes - matches the strict-DER posture of
    /// [`super::Certificate::from_der`] and
    /// [`super::CertificateRevocationList::from_der`]). Two implementations
    /// parsing the same blob then agree on what was signed. Nothing else is
    /// checked: before [`verify_self_signed`](Self::verify_self_signed) nobody
    /// has shown to hold the key, and what the accessors return is a claim.
    pub fn from_der(der: Vec<u8>) -> Result<Self, Error> {
        Reader::only_sequence(&der)?;
        Ok(CertificationRequest { der })
    }

    /// Parses a PEM `CERTIFICATE REQUEST` document. The decoded body goes
    /// through the same structural check as [`from_der`](Self::from_der): a
    /// single SEQUENCE with no trailing bytes.
    pub fn from_pem(pem: &str) -> Result<Self, Error> {
        Self::from_der(pem_decode(pem, PEM_LABEL)?)
    }

    /// The DER encoding.
    pub fn to_der(&self) -> &[u8] {
        &self.der
    }

    /// The PEM encoding.
    pub fn to_pem(&self) -> String {
        pem_encode(PEM_LABEL, &self.der)
    }

    /// Splits the request into its three top-level fields.
    fn parts(&self) -> Result<CsrParts<'_>, Error> {
        let mut csr = Reader::only_sequence(&self.der)?;
        let cri = csr.read_element()?;
        let sig_algid = csr.read_element()?;
        let signature = csr.read_bit_string()?;
        // Strict DER (X.690 §11): no trailing bytes inside the outer
        // SEQUENCE.
        csr.finish()?;
        Ok(CsrParts {
            cri,
            sig_algid,
            signature,
        })
    }

    /// A sub-reader over the `CertificationRequestInfo`, positioned at `subject`.
    ///
    /// RFC 2986 §4.1 defines `version INTEGER { v1(0) } (v1,...)` and no
    /// later revision has added a value, so anything but the single octet
    /// `0` is rejected as [`Error::Malformed`] - the same stance the
    /// certificate and CRL parsers take on their version fields.
    fn cri_after_version(&self) -> Result<Reader<'_>, Error> {
        let cri = self.parts()?.cri;
        let mut seq = Reader::only_sequence(cri)?;
        if seq.read_integer_bytes()? != [0x00] {
            return Err(Error::Malformed);
        }
        Ok(seq)
    }

    /// The requested subject. Issuance copies all of it, so whoever authorizes
    /// the request goes through every one of [`Name::attributes`].
    pub fn subject(&self) -> Result<Name, Error> {
        Name::decode(&mut self.cri_after_version()?)
    }

    /// The requested public key.
    pub fn public_key(&self) -> Result<AnyPublicKey, Error> {
        let mut seq = self.cri_after_version()?;
        Name::skip(&mut seq)?; // subject
        let spki = seq.read_element()?;
        Ok(AnyPublicKey::from_spki_der(spki)?)
    }

    /// Walks every extension requested through `extensionRequest` PKCS#9
    /// attributes (RFC 2985 §5.4.2), calling `f(oid, critical, extnValue)`
    /// for each in order.
    ///
    /// The structure is held to the same strictness as a certificate's
    /// extensions ([`Certificate::walk_extensions`](super::Certificate)):
    /// every SEQUENCE and SET must be fully consumed, the attribute's
    /// values SET holds exactly one `Extensions` SEQUENCE, and an OID may
    /// appear only once across all requests - a CA that honours the first
    /// `subjectAltName` and a reviewer who reads the last would otherwise
    /// certify different names from the same CSR.
    fn walk_extension_requests(
        &self,
        mut f: impl FnMut(Oid<'_>, bool, &[u8]) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let mut seq = self.cri_after_version()?;
        Name::skip(&mut seq)?; // subject
        seq.read_element()?; // subjectPublicKeyInfo
        // RFC 2986 §4.1 requires the final [0] IMPLICIT SET OF even
        // when there are no attributes. Both SET levels use DER ordering.
        let mut attrs = seq.read_tagged_set_of(tag::context(0))?;
        seq.finish()?;
        let mut seen: Vec<Oid<'_>> = Vec::new();
        while !attrs.is_empty() {
            let mut attr = attrs.read_sequence()?;
            let id = attr.read_oid()?;
            let mut values = attr.read_set_of()?;
            attr.finish()?;
            if values.is_empty() {
                return Err(Error::Malformed);
            }
            if id != oid::EXTENSION_REQUEST {
                continue;
            }
            // RFC 2985 §5.4.2 makes extensionRequest single-valued.
            let mut exts = values.read_sequence()?;
            values.finish()?;
            if !seen.is_empty() || exts.is_empty() {
                return Err(Error::Malformed);
            }
            while !exts.is_empty() {
                let mut ext = exts.read_sequence()?;
                let eid = ext.read_oid()?;
                if seen.contains(&eid) {
                    return Err(Error::Malformed);
                }
                if seen.len() >= super::cert::MAX_CERT_EXTENSIONS {
                    return Err(Error::LimitExceeded(super::ParseLimit::Extensions));
                }
                seen.push(eid);
                let critical = super::read_default_false_boolean(&mut ext)?;
                let value = ext.read_octet_string()?;
                ext.finish()?;
                f(eid, critical, value)?;
            }
        }
        Ok(())
    }

    /// Every name requested as a `subjectAltName`, of whatever form and in order,
    /// or an empty list without that extension. Issuance copies all of them, so
    /// whoever authorizes the request goes through the whole list.
    ///
    /// It is [`Error::UnsupportedName`] if there is an entry that [`GeneralName`]
    /// cannot express, such as an `otherName`, whether or not the extension is
    /// critical. [`extension_requests`](Self::extension_requests) gives the
    /// encoded value then.
    pub fn requested_alt_names(&self) -> Result<Vec<GeneralName>, Error> {
        // All of the request is read first, so that no error about a name hides a
        // second `subjectAltName` after this one.
        let mut names = None;
        self.walk_extension_requests(|eid, _critical, value| {
            if eid == oid::SUBJECT_ALT_NAME {
                names = Some(value.to_vec());
            }
            Ok(())
        })?;
        names.map_or(Ok(Vec::new()), |value| parse_general_names(&value))
    }

    /// Returns every v3 extension this CSR requests via its
    /// `extensionRequest` PKCS#9 attribute, in order. An empty list if the
    /// CSR has no extension request.
    pub fn extension_requests(&self) -> Result<Vec<Extension>, Error> {
        let mut out = Vec::new();
        self.walk_extension_requests(|eid, critical, value| {
            out.push(Extension {
                oid: eid.into(),
                critical,
                value: value.to_vec(),
            });
            Ok(())
        })?;
        Ok(out)
    }

    /// The OID of the request's `signatureAlgorithm` field, parameters
    /// ignored; see [`signature_algorithm`](Self::signature_algorithm).
    pub fn signature_algorithm_oid(&self) -> Result<Oid<'_>, Error> {
        super::sigalg::algid_oid(self.parts()?.sig_algid)
    }

    /// The request's `signatureAlgorithm` - OID plus the parameters that
    /// select the verifier (the `RSASSA-PSS-params` of an `id-RSASSA-PSS`
    /// signature, RFC 4055 §3.1).
    pub fn signature_algorithm(&self) -> Result<super::SignatureAlgorithmIdentifier<'_>, Error> {
        super::SignatureAlgorithmIdentifier::from_der(self.parts()?.sig_algid)
    }

    /// Verifies the request's self-signature against its own public key.
    ///
    /// A PKCS#10 `CertificationRequestInfo` carries no inner signature
    /// AlgorithmIdentifier, so there is no RFC 5280 §4.1.1.2-style inner/outer
    /// consistency check to perform here (unlike certificates and CRLs).
    ///
    /// The public key parser applies its default RSA size limits. Verification
    /// imposes no further strength policy on the signature algorithm. A caller
    /// must separately decide which keys and algorithms to trust.
    pub fn verify_self_signed(&self) -> Result<(), Error> {
        let parts = self.parts()?;
        let key = self.public_key()?;
        let alg = super::SignatureAlgorithmIdentifier::from_der(parts.sig_algid)?;
        crate::signature_registry::verify(&key, &alg, parts.cri, parts.signature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::x509::{Certificate, DistinguishedName, Time, Validity};
    use straumr_crypto::der::OidBuf;
    use straumr_crypto::ec::BoxedEcdsaPrivateKey;

    fn dns(name: &str) -> GeneralName {
        GeneralName::Dns(name.into())
    }

    fn ec_signer_key() -> BoxedEcdsaPrivateKey {
        let mut rng = crate::test_util::drbg(b"csr-test", b"nonce");
        BoxedEcdsaPrivateKey::try_generate(straumr_crypto::ec::CurveId::P256, &mut rng).unwrap()
    }

    #[test]
    fn csr_roundtrip_and_verify() {
        let key = ec_signer_key();
        let signer = CertSigner::Ecdsa(&key);
        let subject = DistinguishedName::common_name("csr.example").with_organization("PC");
        let csr =
            CertificationRequest::create(&signer, &subject, &["csr.example", "www.csr.example"])
                .unwrap();

        // PEM round-trip.
        let pem = csr.to_pem();
        assert!(pem.starts_with("-----BEGIN CERTIFICATE REQUEST-----"));
        let parsed = CertificationRequest::from_pem(&pem).unwrap();
        assert_eq!(parsed, csr);

        // Fields parse back, signature verifies.
        assert_eq!(csr.subject().unwrap(), subject.to_name().unwrap());
        assert_eq!(
            csr.requested_alt_names().unwrap(),
            [dns("csr.example"), dns("www.csr.example")]
        );
        assert!(matches!(csr.public_key().unwrap(), AnyPublicKey::Ecdsa(_)));
        csr.verify_self_signed().unwrap();
    }

    /// `from_pem` must apply the same trailing-bytes check as `from_der`.
    #[test]
    fn from_pem_rejects_trailing_bytes() {
        let key = ec_signer_key();
        let csr = CertificationRequest::create(
            &CertSigner::Ecdsa(&key),
            &DistinguishedName::common_name("x"),
            &[],
        )
        .unwrap();
        let mut der = csr.to_der().to_vec();
        der.push(0x00);
        assert!(CertificationRequest::from_der(der.clone()).is_err());
        assert!(CertificationRequest::from_pem(&pem_encode(PEM_LABEL, &der)).is_err());
        CertificationRequest::from_pem(&csr.to_pem()).unwrap();
    }

    /// RFC 2986 §4.1: `version` is `v1(0)` and nothing else. A request whose
    /// version octet is anything but 0 is Malformed from every field accessor.
    #[test]
    fn csr_version_must_be_zero() {
        let key = ec_signer_key();
        let csr = CertificationRequest::create(
            &CertSigner::Ecdsa(&key),
            &DistinguishedName::common_name("v"),
            &[],
        )
        .unwrap();
        // Locate the version INTEGER: it is the first element inside the
        // CertificationRequestInfo SEQUENCE, i.e. `02 01 00` right after the
        // two nested SEQUENCE headers.
        let der = csr.to_der().to_vec();
        let outer_hdr = hdr_len(&der);
        let off = outer_hdr + hdr_len(&der[outer_hdr..]);
        assert_eq!(&der[off..off + 3], &[0x02, 0x01, 0x00]);
        let mut bad = der.clone();
        bad[off + 2] = 0x01;
        let bad = CertificationRequest::from_der(bad).unwrap();
        assert!(matches!(bad.subject(), Err(Error::Malformed)));
        assert!(matches!(bad.public_key(), Err(Error::Malformed)));
        assert!(matches!(bad.requested_alt_names(), Err(Error::Malformed)));
        assert!(bad.verify_self_signed().is_err());
        // The untouched request still parses.
        CertificationRequest::from_der(der)
            .unwrap()
            .subject()
            .unwrap();
    }

    /// Length of a DER element's tag + length header, for a short- or
    /// long-form length (the CRI is well over 127 bytes here).
    fn hdr_len(tlv: &[u8]) -> usize {
        if tlv[1] < 0x80 {
            2
        } else {
            2 + (tlv[1] & 0x7f) as usize
        }
    }

    #[test]
    fn tampered_csr_fails() {
        let key = ec_signer_key();
        let csr = CertificationRequest::create(
            &CertSigner::Ecdsa(&key),
            &DistinguishedName::common_name("x"),
            &[],
        )
        .unwrap();
        let mut der = csr.to_der().to_vec();
        let idx = der.len() / 3;
        der[idx] ^= 1;
        let bad = CertificationRequest::from_der(der).unwrap();
        assert!(bad.verify_self_signed().is_err());
    }

    #[test]
    fn csr_create_with_extensions_round_trip() {
        use crate::x509::extension::{
            self as ext, GeneralName, KeyUsageBits, basic_constraints, extended_key_usage,
            key_usage, subject_alt_name,
        };

        let key = ec_signer_key();
        let signer = CertSigner::Ecdsa(&key);
        let subject = DistinguishedName::common_name("ext-csr.example");
        let exts = [
            basic_constraints(false, None),
            key_usage(KeyUsageBits::DIGITAL_SIGNATURE | KeyUsageBits::KEY_ENCIPHERMENT),
            extended_key_usage(&[oid::ID_KP_SERVER_AUTH]),
            subject_alt_name(&[
                GeneralName::Dns("ext-csr.example".into()),
                GeneralName::Dns("alt.example".into()),
            ]),
        ];
        let csr = CertificationRequest::create_with_extensions(&signer, &subject, &exts).unwrap();
        csr.verify_self_signed().unwrap();

        assert_eq!(
            csr.requested_alt_names().unwrap(),
            [dns("ext-csr.example"), dns("alt.example")]
        );
        // The full extension list comes back, byte-for-byte, in order.
        let got = csr.extension_requests().unwrap();
        assert_eq!(got.len(), 4);
        assert_eq!(got[0].oid, oid::BASIC_CONSTRAINTS);
        assert_eq!(got[1].oid, oid::KEY_USAGE);
        assert_eq!(got[2].oid, oid::EXT_KEY_USAGE);
        assert_eq!(got[3].oid, oid::SUBJECT_ALT_NAME);
        // The expected bytes match the builder output.
        assert_eq!(got[0], ext::basic_constraints(false, None));
    }

    /// The bound is ours, a duplicate is a defect, wherever it stands.
    #[test]
    fn csr_requested_extensions_are_capped() {
        use crate::x509::ParseLimit;
        let key = ec_signer_key();
        let request = |ids: &[u128]| {
            let exts: Vec<Extension> = ids
                .iter()
                .map(|&id| Extension {
                    oid: OidBuf::from_arcs(&[1, 3, 6, 1, 4, 1, 99_999, id]).unwrap(),
                    critical: false,
                    value: alloc::vec![5, 0],
                })
                .collect();
            let name = DistinguishedName::common_name("many").to_name().unwrap();
            let signer = CertSigner::Ecdsa(&key);
            let csr = CertificationRequest::sign(&signer, &name, &exts).unwrap();
            // Whoever asks is held to the defect, not to the bound.
            let created = CertificationRequest::create_with_extensions(&signer, &name, &exts);
            let repeats = ids[1..].contains(&ids[0]);
            assert_eq!(created.err(), repeats.then_some(Error::Malformed));
            let count = csr.extension_requests().map(|exts| exts.len());
            assert_eq!(csr.requested_alt_names().err(), count.err());
            count
        };
        let ids: Vec<u128> = (0..65).collect();
        assert_eq!(request(&ids[..64]), Ok(64));
        assert_eq!(
            request(&ids),
            Err(Error::LimitExceeded(ParseLimit::Extensions))
        );
        let repeated = [&ids[..64], &[0]].concat();
        assert_eq!(request(&repeated), Err(Error::Malformed));
    }

    #[test]
    fn requested_identifiers_can_be_of_any_size() {
        let key = ec_signer_key();
        let signer = CertSigner::Ecdsa(&key);
        let name = DistinguishedName::common_name("x").to_name().unwrap();
        let mut exts = oid::of_any_size().map(|oid| Extension {
            oid,
            critical: true,
            value: alloc::vec![5, 0],
        });
        let csr = CertificationRequest::create_with_extensions(&signer, &name, &exts).unwrap();
        assert_eq!(csr.extension_requests().unwrap(), exts);
        exts[0] = exts[3].clone();
        assert_eq!(
            CertificationRequest::create_with_extensions(&signer, &name, &exts),
            Err(Error::Malformed)
        );
    }

    /// A CSR requesting the same extension twice is rejected, as a
    /// certificate carrying a duplicate would be - a CA honouring the first
    /// `subjectAltName` and a reviewer reading the last would otherwise
    /// disagree on the names requested.
    #[test]
    fn csr_rejects_duplicate_requested_extension() {
        use crate::x509::extension::subject_alt_name;
        let key = ec_signer_key();
        let signer = CertSigner::Ecdsa(&key);
        let name = DistinguishedName::common_name("dup").to_name().unwrap();
        let second = subject_alt_name(&[dns("b.example")]);
        // One that cannot be read does not hide that there is another.
        let foreign = Extension {
            value: encode_sequence(&encode_tlv(0x88, &[0x2b, 6, 1])),
            ..second.clone()
        };
        for first in [subject_alt_name(&[dns("a.example")]), foreign] {
            let exts = [first, second.clone()];
            let csr = CertificationRequest::sign(&signer, &name, &exts).unwrap();
            csr.verify_self_signed().unwrap();
            assert_eq!(csr.extension_requests(), Err(Error::Malformed));
            assert_eq!(csr.requested_alt_names(), Err(Error::Malformed));
            assert_eq!(
                CertificationRequest::create_with_extensions(&signer, &name, &exts),
                Err(Error::Malformed)
            );
        }
    }

    fn issue(signer: &CertSigner, csr: &CertificationRequest) -> Result<Certificate, Error> {
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let issuer = DistinguishedName::common_name("Issuing CA");
        Certificate::issue_from_csr(signer, &issuer, csr, &validity, 7, false)
    }

    /// What the CA is shown is what it certifies, down to the bytes: names of
    /// every form, in their order, twice if they are there twice.
    #[test]
    fn a_certificate_has_the_names_of_the_request() {
        let key = ec_signer_key();
        let signer = CertSigner::Ecdsa(&key);
        let atv = |id: Oid<'_>, text: &str| {
            encode_sequence(
                &[
                    encode_oid(id),
                    encode_tlv(tag::UTF8_STRING, text.as_bytes()),
                ]
                .concat(),
            )
        };
        let rdn = [atv(oid::COMMON_NAME, "x"), atv(oid::ORGANIZATION, "Corp")].concat();
        let directory = Name::from_der(&encode_sequence(&encode_tlv(tag::SET, &rdn))).unwrap();
        let names = [
            dns("Host.Example."),
            GeneralName::IpV6(core::net::Ipv6Addr::LOCALHOST.octets()),
            GeneralName::Email("a@host.example".into()),
            dns("host.example"),
            GeneralName::DirectoryName(directory),
            GeneralName::Uri("https://host.example/".into()),
            GeneralName::IpV4([10, 0, 0, 1]),
            dns("host.example"),
        ];
        let mut san = extension::subject_alt_name(&names);
        for (subject, critical) in [
            (DistinguishedName::new(), true),
            (DistinguishedName::common_name("host"), false),
        ] {
            // Whether it is critical is decided by the certificate.
            san.critical = !critical;
            let exts = core::slice::from_ref(&san);
            let csr =
                CertificationRequest::create_with_extensions(&signer, &subject, exts).unwrap();
            assert_eq!(csr.requested_alt_names().unwrap(), names);
            let extensions = issue(&signer, &csr).unwrap().extensions().unwrap();
            let issued = extensions.iter().find(|e| e.oid == san.oid).unwrap();
            assert_eq!(issued.value, san.value);
            assert_eq!(issued.critical, critical);
        }
        let hosts = ["10.0.0.1", "host.example"];
        let csr = CertificationRequest::create(&signer, &DistinguishedName::new(), &hosts).unwrap();
        assert_eq!(
            csr.requested_alt_names().unwrap(),
            [GeneralName::IpV4([10, 0, 0, 1]), dns("host.example")]
        );
        issue(&signer, &csr).unwrap();
    }

    /// Nobody signs a request with names that a CA has to refuse. If somebody else
    /// did, they are not left out without a word.
    #[test]
    fn a_name_that_no_ca_takes_is_not_requested() {
        let key = ec_signer_key();
        let signer = CertSigner::Ecdsa(&key);
        let subject = DistinguishedName::common_name("x").to_name().unwrap();
        for bad in ["", " ", "a..b", "a.*.example", "10.1", "010.0.0.1"] {
            let refused = CertificationRequest::create(&signer, &subject, &["a.example", bad]);
            assert_eq!(refused, Err(Error::Malformed), "{bad:?}");
        }
        let san = |entries: &[Vec<u8>]| Extension {
            oid: oid::SUBJECT_ALT_NAME.into(),
            critical: false,
            value: encode_sequence(&entries.concat()),
        };
        let blank = encode_sequence(&encode_tlv(
            tag::SET,
            &encode_sequence(&[encode_oid(oid::COMMON_NAME), encode_tlv(0x0c, &[])].concat()),
        ));
        let foreign = encode_tlv(0x88, &[0x2b, 6, 1]);
        for (ext, signed, read) in [
            (san(&[]), false, Some(Error::Malformed)),
            // Others can read it.
            (
                san(&[dns("a.example").to_der(), foreign.clone()]),
                true,
                Some(Error::UnsupportedName),
            ),
            (
                san(&[foreign, dns("").to_der()]),
                false,
                Some(Error::Malformed),
            ),
            (san(&[encode_tlv(0xa4, &blank)]), false, None),
        ] {
            let exts = core::slice::from_ref(&ext);
            let created = CertificationRequest::create_with_extensions(&signer, &subject, exts);
            assert_eq!(created.is_ok(), signed, "{ext:02x?}");
            let csr = CertificationRequest::sign(&signer, &subject, exts).unwrap();
            assert_eq!(csr.requested_alt_names().err(), read, "{ext:02x?}");
            assert_eq!(
                issue(&signer, &csr).err(),
                Some(read.unwrap_or(Error::Malformed))
            );
        }

        // A subject that is there and names nobody, beside a host.
        let blank = Name::from_der(&blank).unwrap();
        let hosts = ["a.example"];
        assert!(CertificationRequest::create(&signer, &blank, &hosts).is_err());
        let names = names_from_strings(&hosts, true).unwrap();
        let exts = [extension::subject_alt_name(&names)];
        let csr = CertificationRequest::sign(&signer, &blank, &exts).unwrap();
        assert_eq!(csr.subject().unwrap(), blank);
        assert_eq!(issue(&signer, &csr).err(), Some(Error::Malformed));
    }

    /// The `extensionRequest` attribute is read as strictly as a
    /// certificate's extensions - no bytes after `extnValue` inside an
    /// `Extension`, exactly one `Extensions` SEQUENCE in the values SET,
    /// nothing after the last Extension, and no explicit `critical FALSE`.
    #[test]
    fn csr_extension_request_rejects_loose_structure() {
        use crate::x509::extension::{GeneralName, subject_alt_name};
        use straumr_crypto::der::{encode_boolean, encode_null, encode_octet_string};

        let key = ec_signer_key();
        let signer = CertSigner::Ecdsa(&key);
        let san = subject_alt_name(&[GeneralName::Dns("strict.example".into())]);
        // Builds an unsigned CSR around a hand-made `Extension` (`critical`
        // slot and bytes after extnValue), `Extensions` tail and values-SET
        // tail. The accessors do not verify the signature, so an empty BIT
        // STRING will do.
        let build = |critical: &[u8], ext_tail: &[u8], exts_tail: &[u8], set_tail: &[u8]| {
            let mut ext_body = encode_oid(san.oid.as_oid());
            ext_body.extend_from_slice(critical);
            ext_body.extend_from_slice(&encode_octet_string(&san.value));
            ext_body.extend_from_slice(ext_tail);
            let ext = encode_sequence(&ext_body);
            let exts = encode_sequence(&[ext, exts_tail.to_vec()].concat());
            let values = encode_tlv(tag::SET, &[exts, set_tail.to_vec()].concat());
            let attr = encode_sequence(&[encode_oid(oid::EXTENSION_REQUEST), values].concat());
            let cri = encode_sequence(
                &[
                    encode_integer(&[0]),
                    DistinguishedName::common_name("strict").to_der(),
                    signer.public_key().to_spki_der(),
                    encode_context(0, &attr),
                ]
                .concat(),
            );
            let der = encode_sequence(
                &[cri, signer.algorithm_identifier(), encode_bit_string(&[])].concat(),
            );
            CertificationRequest::from_der(der).unwrap()
        };
        let clean = build(&[], &[], &[], &[]);
        assert_eq!(
            clean.requested_alt_names().unwrap(),
            [dns("strict.example")]
        );
        assert_eq!(
            clean.extension_requests().unwrap(),
            core::slice::from_ref(&san)
        );
        // Explicit `critical TRUE` is fine; an explicit FALSE encodes the
        // DEFAULT and is not DER.
        assert!(
            build(&encode_boolean(true), &[], &[], &[])
                .extension_requests()
                .unwrap()[0]
                .critical
        );
        assert!(matches!(
            build(&encode_boolean(false), &[], &[], &[]).extension_requests(),
            Err(Error::Malformed)
        ));
        // A NULL after extnValue inside the Extension SEQUENCE.
        let junk = build(&[], &encode_null(), &[], &[]);
        assert!(junk.extension_requests().is_err());
        assert!(junk.requested_alt_names().is_err());
        // Junk after the last Extension inside the Extensions SEQUENCE.
        assert!(
            build(&[], &[], &encode_null(), &[])
                .extension_requests()
                .is_err()
        );
        // A second value in the SET: the attribute must hold exactly one
        // Extensions SEQUENCE.
        assert!(
            build(&[], &[], &[], &encode_sequence(&[]))
                .extension_requests()
                .is_err()
        );
    }

    #[test]
    fn csr_attribute_sets_have_der_order_and_exact_framing() {
        let key = ec_signer_key();
        let signer = CertSigner::Ecdsa(&key);
        let read = |tail: &[u8]| {
            let cri = encode_sequence(
                &[
                    encode_integer(&[0]),
                    DistinguishedName::common_name("example").to_der(),
                    signer.public_key().to_spki_der(),
                    tail.to_vec(),
                ]
                .concat(),
            );
            let csr = CertificationRequest::from_der(encode_sequence(
                &[cri, signer.algorithm_identifier(), encode_bit_string(&[])].concat(),
            ))
            .unwrap();
            csr.extension_requests()
        };
        let attr = |id, values: &[u8]| {
            let id = OidBuf::from_arcs(&[1, 2, id]).unwrap();
            encode_sequence(&[encode_oid(id.as_oid()), encode_tlv(tag::SET, values)].concat())
        };
        for id in oid::of_any_size() {
            let values = encode_tlv(tag::SET, &encode_integer(&[1]));
            let unknown = encode_sequence(&[encode_oid(id.as_oid()), values].concat());
            assert!(read(&encode_context(0, &unknown)).unwrap().is_empty());
        }
        let a = attr(1, &encode_integer(&[1]));
        let b = attr(2, &encode_integer(&[2]));
        let ordered = encode_context(0, &[&a[..], &b[..]].concat());
        assert!(read(&ordered).unwrap().is_empty());
        assert!(read(&[]).is_err());
        assert!(read(&[ordered, straumr_crypto::der::encode_null()].concat()).is_err());
        assert!(read(&encode_context(0, &[b, a].concat())).is_err());
        assert!(read(&encode_context(0, &attr(1, &[]))).is_err());
        let unordered = [encode_integer(&[2]), encode_integer(&[1])].concat();
        assert!(read(&encode_context(0, &attr(1, &unordered))).is_err());

        let request = |extensions: &[u8]| {
            encode_sequence(
                &[
                    encode_oid(oid::EXTENSION_REQUEST),
                    encode_tlv(tag::SET, &encode_sequence(extensions)),
                ]
                .concat(),
            )
        };
        assert!(read(&encode_context(0, &request(&[]))).is_err());
        let mut repeated = [
            request(&extension::basic_constraints(false, None).to_der()),
            request(&extension::subject_alt_name(&[GeneralName::Dns("example".into())]).to_der()),
        ];
        repeated.sort();
        assert!(read(&encode_context(0, &repeated.concat())).is_err());
    }

    /// What is signed can be read, by the reader here as well.
    #[test]
    fn a_subject_that_no_reader_takes_is_not_signed() {
        let key = ec_signer_key();
        let create = |subject: &DistinguishedName| {
            CertificationRequest::create(&CertSigner::Ecdsa(&key), subject, &[])
        };
        let name = DistinguishedName::common_name;
        for subject in [
            name("two\nlines"),
            name("x").with_country("Ø"),
            name("x").with_email_address("a@bücher.example"),
        ] {
            assert!(create(&subject).is_err(), "{subject:?}");
        }
        let unusual = name("Ø").with_organization("Þórsmörk");
        assert_eq!(
            create(&unusual).unwrap().subject().unwrap(),
            unusual.to_name().unwrap()
        );
    }

    #[test]
    fn csr_empty_extension_requests() {
        let key = ec_signer_key();
        let csr = CertificationRequest::create(
            &CertSigner::Ecdsa(&key),
            &DistinguishedName::common_name("x"),
            &[],
        )
        .unwrap();
        assert!(csr.extension_requests().unwrap().is_empty());
    }

    /// A CSR self-signed with `id-RSASSA-PSS` carries its `RSASSA-PSS-params`
    /// in `signatureAlgorithm`; the self-signature verifies under the
    /// digest they name (the subject key is the PSS-restricted form the
    /// signer certifies), and a CA issues from it.
    #[test]
    fn pss_signed_csr_verifies_under_its_parameters() {
        use straumr_crypto::keys::{AnyPublicKey, PssParams, PssRestriction};
        use straumr_crypto::rsa::BoxedRsaPrivateKey;
        let key =
            BoxedRsaPrivateKey::from_pkcs1_der(&crate::test_util::rsa_test_key_a().to_pkcs1_der())
                .unwrap();
        for hash in [
            straumr_crypto::hash::HashId::Sha256,
            straumr_crypto::hash::HashId::Sha384,
            straumr_crypto::hash::HashId::Sha512,
        ] {
            let signer = CertSigner::RsaPss(&key, hash);
            let csr = CertificationRequest::create(
                &signer,
                &DistinguishedName::common_name("pss.example"),
                &["pss.example"],
            )
            .unwrap();
            assert_eq!(
                csr.signature_algorithm_oid().unwrap(),
                straumr_crypto::algorithm_oid::ID_RSASSA_PSS
            );
            assert_eq!(
                csr.signature_algorithm().unwrap().pss_params(),
                Some(&PssParams::for_hash(hash))
            );
            assert!(matches!(
                csr.public_key().unwrap(),
                AnyPublicKey::RsaPss(_, r) if r == PssRestriction::for_hash(hash)
            ));
            csr.verify_self_signed().unwrap();
            let mut der = csr.to_der().to_vec();
            let i = der.len() / 2;
            der[i] ^= 0x01;
            if let Ok(bad) = CertificationRequest::from_der(der) {
                assert!(bad.verify_self_signed().is_err());
            }
            let ca_key = ec_signer_key();
            let ca_signer = CertSigner::Ecdsa(&ca_key);
            let ca_name = DistinguishedName::common_name("Issuing CA");
            let validity = Validity::new(
                Time::utc(2024, 1, 1, 0, 0, 0),
                Time::utc(2034, 1, 1, 0, 0, 0),
            );
            let cert = Certificate::issue_from_csr(&ca_signer, &ca_name, &csr, &validity, 7, false)
                .unwrap();
            cert.verify_signature_with(&ca_signer.public_key()).unwrap();
            assert!(matches!(
                cert.subject_public_key().unwrap(),
                AnyPublicKey::RsaPss(_, r) if r == PssRestriction::for_hash(hash)
            ));
        }
    }

    #[test]
    fn issuance_keeps_the_signed_rdn_sequence() {
        let key = ec_signer_key();
        let signer = CertSigner::Ecdsa(&key);
        let rdn = |oid: Oid<'_>, text: &str| {
            let atv = encode_sequence(
                &[
                    encode_oid(oid),
                    encode_tlv(tag::UTF8_STRING, text.as_bytes()),
                ]
                .concat(),
            );
            encode_tlv(tag::SET, &atv)
        };
        let subject = encode_sequence(
            &[
                rdn(oid::ORGANIZATIONAL_UNIT, "North"),
                rdn(straumr_crypto::oid!(2, 5, 4, 7), "Oslo"),
                rdn(oid::ORGANIZATIONAL_UNIT, "Operations"),
            ]
            .concat(),
        );
        let cri = encode_sequence(
            &[
                encode_integer(&[0]),
                subject.clone(),
                signer.public_key().to_spki_der(),
                attributes(&[]),
            ]
            .concat(),
        );
        let signature = signer.sign(&cri).unwrap();
        let request = CertificationRequest::from_der(encode_sequence(
            &[
                cri,
                signer.algorithm_identifier(),
                encode_bit_string(&signature),
            ]
            .concat(),
        ))
        .unwrap();
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );
        let issuer = DistinguishedName::common_name("Issuing CA");
        let cert =
            Certificate::issue_from_csr(&signer, &issuer, &request, &validity, 7, false).unwrap();
        assert_eq!(cert.subject_der().unwrap(), subject);
        // Whoever authorizes the request sees all three.
        let requested = request.subject().unwrap();
        let listed: Vec<_> = requested.attributes().map(|a| a.value()).collect();
        let text = |s: &str| crate::x509::NameValue::Text(s.into());
        assert_eq!(listed, [text("North"), text("Oslo"), text("Operations")]);
        cert.verify_signature_with(&signer.public_key()).unwrap();
    }

    #[test]
    fn ca_issues_from_csr() {
        // EC subject requests; RSA CA would also work, but keep it all-EC here.
        let subj_key = ec_signer_key();
        let csr = CertificationRequest::create(
            &CertSigner::Ecdsa(&subj_key),
            &DistinguishedName::common_name("leaf.example"),
            &["leaf.example"],
        )
        .unwrap();

        let mut rng = crate::test_util::drbg(b"ca-key", b"nonce");
        let ca_key =
            BoxedEcdsaPrivateKey::try_generate(straumr_crypto::ec::CurveId::P384, &mut rng)
                .unwrap();
        let ca_signer = CertSigner::Ecdsa(&ca_key);
        let ca_name = DistinguishedName::common_name("Issuing CA");
        let validity = Validity::new(
            Time::utc(2024, 1, 1, 0, 0, 0),
            Time::utc(2034, 1, 1, 0, 0, 0),
        );

        let cert =
            Certificate::issue_from_csr(&ca_signer, &ca_name, &csr, &validity, 7, false).unwrap();

        assert_eq!(
            cert.subject().unwrap(),
            DistinguishedName::common_name("leaf.example")
                .to_name()
                .unwrap()
        );
        assert_eq!(cert.issuer().unwrap(), ca_name.to_name().unwrap());
        assert_eq!(cert.subject_alt_names().unwrap(), ["leaf.example"]);
        // The cert verifies under the CA's public key.
        cert.verify_signature_with(&ca_signer.public_key()).unwrap();
    }

    // CertificationRequest::from_der rejects trailing bytes after the
    // outer SEQUENCE - matches the strict-DER behavior of
    // Certificate::from_der and CertificateRevocationList::from_der.
    #[test]
    fn csr_rejects_trailing_data_after_sequence() {
        let key = ec_signer_key();
        let signer = CertSigner::Ecdsa(&key);
        let subject = DistinguishedName::common_name("trail.example");
        let csr = CertificationRequest::create(&signer, &subject, &["trail.example"]).unwrap();

        let mut der = csr.to_der().to_vec();
        // Append a stray byte; self-signature still verifies if the
        // body is taken to be the original SEQUENCE - so this is exactly
        // the covert-channel / parser-mismatch case the check defends.
        der.push(0x00);
        assert!(CertificationRequest::from_der(der).is_err());
    }
}
