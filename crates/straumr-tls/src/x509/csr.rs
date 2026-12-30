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
use super::extension::{self, Extension, Extensions, GeneralName};
use super::fault::{ExtensionsField, NameField};
use super::signed::{Envelope, KeptSignature, Signed};
use super::{CertSigner, Error, Fault, Name, ToName, oid};
#[cfg(test)]
use straumr_crypto::der::encode_bit_string;
use straumr_crypto::der::{
    Oid, PemLabel, Reader, encode_context, encode_integer, encode_oid, encode_sequence, encode_tlv,
    pem_decode, pem_encode, tag,
};
use straumr_crypto::keys::AnyPublicKey;
use straumr_crypto::rng::{CryptoRng, OsRng};

const PEM_LABEL: PemLabel = PemLabel::CertificateRequest;

/// A signed, DER-encoded PKCS#10 certification request. Its structure is read once, all of
/// it, when the value is made: one with a fault in that never exists.
#[derive(Clone)]
pub struct CertificationRequest {
    signed: KeptSignature,
    subject: Name,
    key: Option<AnyPublicKey>,
    names: Option<Vec<GeneralName>>,
    /// What is asked for in the `extensionRequest`.
    extensions: Vec<Extension>,
}

impl PartialEq for CertificationRequest {
    fn eq(&self, other: &Self) -> bool {
        self.to_der() == other.to_der()
    }
}
impl Eq for CertificationRequest {}
impl core::fmt::Debug for CertificationRequest {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CertificationRequest")
            .field("der_len", &self.signed.der().len())
            .finish()
    }
}

/// All of a request, read in one pass. There is no other reader of one, so nobody gets a
/// name or a key out of a request that another refuses.
struct Frame<'a> {
    /// The `CertificationRequestInfo`, its algorithm and the signature. There is no RFC 5280
    /// §4.1.1.2-style second algorithm inside, unlike in certificates and CRLs.
    signed: Signed<'a>,
    subject: Name,
    /// The `SubjectPublicKeyInfo` element, framed as one.
    spki: crate::x509::SpkiRef<'a>,
    /// What is asked for in the `extensionRequest`.
    extensions: Extensions<'a>,
}

impl<'a> Frame<'a> {
    fn read(der: &'a [u8]) -> Result<Self, Error> {
        let signed = Envelope::from_der(der)?.signed()?;
        let mut info = Reader::only_sequence(signed.tbs())?;
        // RFC 2986 §4.1 defines `version INTEGER { v1(0) } (v1,...)` and no
        // later revision has added a value.
        if info.read_integer_body()? != [0] {
            return Err(Error::Malformed(Fault::RequestVersion));
        }
        let subject = Name::decode(NameField::Subject, &mut info)?;
        let spki = info.read_element()?.encoded();
        let spki = crate::x509::SpkiRef::from_der(spki)?;
        // RFC 2986 §4.1 requires the final [0] IMPLICIT SET OF even
        // when there are no attributes. Both SET levels use DER ordering.
        let attributes = info.read_tagged_set_of(tag::context::<0>())?;
        info.finish()?;
        Ok(Self {
            signed,
            subject,
            spki,
            extensions: requested_extensions(attributes)?,
        })
    }
}

/// The extensions in the `extensionRequest` among these attributes (RFC 2985 §5.4.2).
///
/// It is held to the same strictness as a certificate's extensions, and there is only one
/// of it with one value: a CA that honours the first `subjectAltName` and a reviewer who
/// reads the last would otherwise certify different names from the same CSR.
fn requested_extensions(mut attributes: Reader<'_>) -> Result<Extensions<'_>, Error> {
    let mut requested = Extensions::default();
    while !attributes.is_empty() {
        let mut attribute = attributes.read_sequence()?;
        let id = attribute.read_oid()?;
        let mut values = attribute.read_set_of()?;
        attribute.finish()?;
        if values.is_empty() {
            return Err(Error::Malformed(Fault::EmptyAttribute));
        }
        if id != oid::EXTENSION_REQUEST {
            continue;
        }
        let extensions = Extensions::read(ExtensionsField::Request, &mut values)?;
        values.finish()?;
        if !requested.is_empty() {
            return Err(Error::Malformed(Fault::DuplicateExtensionRequest));
        }
        requested = extensions;
    }
    Ok(requested)
}

/// Encodes the `[0] attributes` field of a `CertificationRequestInfo`: empty, or
/// a single `extensionRequest` attribute carrying the given Extensions.
fn attributes(exts: &[Extension]) -> Vec<u8> {
    if exts.is_empty() {
        return encode_context::<0>(&[]);
    }
    // extensionRequest ::= Extensions ::= SEQUENCE OF Extension.
    let exts_seq = extension::encode_extensions(exts);
    let values = encode_tlv(tag::SET, &exts_seq); // values SET OF { Extensions }
    let attr = encode_sequence(&[encode_oid(oid::EXTENSION_REQUEST), values].concat());
    encode_context::<0>(&attr) // [0] IMPLICIT SET OF Attribute
}

/// A PKCS#10 request ready for the holder of the subject key to sign.
pub struct PreparedRequest {
    info: Vec<u8>,
    algorithm: super::SignatureAlgorithm,
}

impl PreparedRequest {
    /// Signs with the supplied source after checking the prepared algorithm.
    /// The caller must select the correct key among keys of that algorithm.
    pub fn sign_with_rng(
        self,
        signer: &crate::x509::CertSigner<'_>,
        rng: &mut impl CryptoRng,
    ) -> Result<CertificationRequest, Error> {
        let signature = signer.sign_as(self.algorithm, self.tbs(), rng)?;
        self.finish(&signature)
    }

    fn encode(
        algorithm: super::SignatureAlgorithm,
        subject: &Name,
        key: &AnyPublicKey,
        extensions: &[Extension],
    ) -> Self {
        let info = encode_sequence(
            &[
                encode_integer(&[0]),
                subject.to_der().to_vec(),
                key.to_spki_der(),
                attributes(extensions),
            ]
            .concat(),
        );
        Self { info, algorithm }
    }

    /// DER CertificationRequestInfo, before hashing.
    pub fn tbs(&self) -> &[u8] {
        &self.info
    }

    fn assemble(self, signature: &[u8]) -> Vec<u8> {
        encode_sequence(&crate::x509::signed::signed_fields(
            self.info,
            &self.algorithm.algorithm_identifier(),
            signature,
        ))
    }

    /// Checks the returned signature against the request's public key and algorithm.
    pub fn finish(self, signature: &[u8]) -> Result<CertificationRequest, Error> {
        let request = CertificationRequest::from_der(self.assemble(signature))?;
        request.verify_self_signed()?;
        Ok(request)
    }
}

/// Tests can deliberately sign malformed requests.
#[cfg(test)]
fn sign(
    signer: &CertSigner,
    subject: &Name,
    extensions: &[Extension],
    rng: &mut impl CryptoRng,
) -> Result<Vec<u8>, Error> {
    let request = PreparedRequest::encode(
        signer.algorithm(),
        subject,
        &signer.public_key(),
        extensions,
    );
    let signature = signer.sign_with_rng(request.tbs(), rng)?;
    Ok(request.assemble(&signature))
}

/// Proof of possession for this exact request. The issuer still decides
/// whether the key, names, requested extensions and role are authorised.
#[derive(Debug)]
pub struct VerifiedRequest<'a> {
    request: &'a CertificationRequest,
    key: &'a AnyPublicKey,
}

/// The exact proposed grant. The requester's other extensions are ignored.
pub struct RequestReview<'a> {
    subject: &'a Name,
    key: &'a AnyPublicKey,
    names: Vec<GeneralName>,
    role: super::DeclaredRole,
}

/// An application approved this subject, key, ordered names and role together.
pub struct AuthorizedRequest<'a>(RequestReview<'a>);

impl<'a> RequestReview<'a> {
    pub fn subject(&self) -> &'a Name {
        self.subject
    }
    pub fn public_key(&self) -> &'a AnyPublicKey {
        self.key
    }
    pub fn alt_names(&self) -> &[GeneralName] {
        &self.names
    }
    pub fn role(&self) -> super::DeclaredRole {
        self.role
    }
    /// The application must check every requested identity and the proposed authority.
    pub fn authorize(self, approve: impl FnOnce(&Self) -> bool) -> Option<AuthorizedRequest<'a>> {
        approve(&self).then_some(AuthorizedRequest(self))
    }
}

impl<'a> AuthorizedRequest<'a> {
    pub(super) fn grant(self) -> RequestReview<'a> {
        self.0
    }
}

impl<'a> VerifiedRequest<'a> {
    /// Decode all requested names before presenting a proposed grant for approval.
    pub fn review(&self, role: super::DeclaredRole) -> Result<RequestReview<'_>, Error> {
        Ok(RequestReview {
            subject: self.request.subject(),
            key: self.key,
            names: self
                .request
                .requested_alt_names()
                .ok_or(Error::UnsupportedName)?
                .to_vec(),
            role,
        })
    }

    /// The request whose signature was verified.
    pub fn request(&self) -> &'a CertificationRequest {
        self.request
    }

    /// The key that verified the request.
    pub fn public_key(&self) -> &AnyPublicKey {
        self.key
    }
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
        // system source: `create_with_rng` takes another
        Self::create_with_rng(signer, subject, dns_names, &mut OsRng)
    }

    /// [`create`](Self::create) with a random source of the caller's
    /// ([`CertSigner::sign_with_rng`] says what for).
    pub fn create_with_rng(
        signer: &CertSigner,
        subject: &dyn ToName,
        dns_names: &[&str],
        rng: &mut impl CryptoRng,
    ) -> Result<Self, Error> {
        let exts = if dns_names.is_empty() {
            Vec::new()
        } else {
            let names = names_from_strings(dns_names, crate::x509::HostInput::Patterns)?;
            vec![extension::subject_alt_name(&names)?]
        };
        Self::create_with_extensions_and_rng(signer, subject, &exts, rng)
    }

    /// Creates a CSR for `subject` carrying an arbitrary slice of v3 extensions
    /// inside an `extensionRequest` PKCS#9 attribute (`SEQUENCE OF Extension`).
    /// An empty slice yields a CSR with an empty `attributes [0]` field.
    ///
    /// Not signed is what a CA would have to refuse, by the rules of
    /// [`Certificate::issue_with_extensions`](super::Certificate::issue_with_extensions):
    /// a subject with a character that its attribute cannot hold or with nothing
    /// but white space, an extension that is there twice, more extensions than [`ParseLimit::Extensions`](crate::x509::ParseLimit::Extensions) allows
    /// ([`Error::ExtensionLimit`]), and a `subjectAltName`
    /// with an entry that names nobody or that a reader has to refuse. The subject
    /// can be empty. The other extensions are the caller's own affair.
    pub fn create_with_extensions(
        signer: &CertSigner,
        subject: &dyn ToName,
        extensions: &[Extension],
    ) -> Result<Self, Error> {
        // system source: `create_with_extensions_and_rng` takes another
        Self::create_with_extensions_and_rng(signer, subject, extensions, &mut OsRng)
    }

    /// [`create_with_extensions`](Self::create_with_extensions) with a random source of the
    /// caller's ([`CertSigner::sign_with_rng`] says what for).
    pub fn create_with_extensions_and_rng(
        signer: &CertSigner,
        subject: &dyn ToName,
        extensions: &[Extension],
        rng: &mut impl CryptoRng,
    ) -> Result<Self, Error> {
        let request = Self::prepare(
            signer.algorithm(),
            subject,
            &signer.public_key(),
            extensions,
        )?;
        request.sign_with_rng(signer, rng)
    }

    /// Validates the subject and extensions as in [`Self::create_with_extensions`].
    /// Sign [`PreparedRequest::tbs`] with the private key corresponding to
    /// `subject_key`, using `sig_alg`, then call [`PreparedRequest::finish`].
    pub fn prepare(
        sig_alg: super::SignatureAlgorithm,
        subject: &dyn ToName,
        subject_key: &AnyPublicKey,
        extensions: &[Extension],
    ) -> Result<PreparedRequest, Error> {
        let subject = subject.to_field(NameField::Subject)?;
        subject.check_for_signing(NameField::Subject)?;
        check_extensions(ExtensionsField::Request, extensions)?;
        crate::x509::signer::check_issuance(sig_alg)?;
        Ok(PreparedRequest::encode(
            sig_alg,
            &subject,
            subject_key,
            extensions,
        ))
    }

    /// Reads the structure of all of a request, down to what the next paragraph lists. It is
    /// refused, as a certificate would be, for anything in it that is
    /// not strict DER or left over, a version other than 1, no signature, a subject that cannot
    /// be read, a second `extensionRequest`, an extension that is there twice, and more extensions than
    /// [`ParseLimit::Extensions`](crate::x509::ParseLimit::Extensions) allows.
    ///
    /// The key, the signature's algorithm and the values of the extensions are framed and not
    /// looked into. They can be damaged, or of a kind that this crate does not know, and only
    /// who asks for them hears of it. So it is with the values of any attribute other than the
    /// `extensionRequest`, and those nobody can ask for here. Before
    /// [`verify_self_signed`](Self::verify_self_signed) nobody
    /// has shown to hold the key, and what the accessors return is a claim.
    pub fn from_der(der: Vec<u8>) -> Result<Self, Error> {
        Self::from_der_with_budget(der, crate::x509::ParseBudget::STANDARD)
    }

    /// Read with explicit per-document limits. Bound the input at its source as well.
    pub fn from_der_with_budget(
        der: Vec<u8>,
        budget: crate::x509::ParseBudget,
    ) -> Result<Self, Error> {
        budget.admit(der.len(), 0)?;
        let der = alloc::sync::Arc::new(der);
        let Frame {
            signed,
            subject,
            spki,
            extensions,
        } = Frame::read(&der)?;
        budget.admit(0, extensions.iter().count())?;
        let key = match AnyPublicKey::from_spki_der(spki.as_bytes()).map_err(Error::from) {
            Ok(key) => Some(key),
            Err(Error::UnsupportedAlgorithm) => None,
            Err(error) => return Err(error),
        };
        let names = match extensions
            .get(oid::SUBJECT_ALT_NAME)
            .map(|ext| parse_general_names(ext.value))
            .transpose()
        {
            Ok(names) => Some(names.unwrap_or_default()),
            Err(Error::UnsupportedName) => None,
            Err(error) => return Err(error),
        };
        Ok(Self {
            signed: KeptSignature::of(&der, signed)?,
            subject,
            key,
            names,
            extensions: extensions.iter().map(Extension::from).collect(),
        })
    }

    /// Parses a PEM `CERTIFICATE REQUEST` document. The decoded body goes
    /// through exactly the checks of [`from_der`](Self::from_der).
    pub fn from_pem(pem: &str) -> Result<Self, Error> {
        Self::from_pem_with_budget(pem, crate::x509::ParseBudget::STANDARD)
    }

    /// Read with explicit per-document limits. Bound the input at its source as well.
    pub fn from_pem_with_budget(
        pem: &str,
        budget: crate::x509::ParseBudget,
    ) -> Result<Self, Error> {
        budget.pem(pem)?;
        Self::from_der_with_budget(pem_decode(pem, PEM_LABEL)?, budget)
    }

    /// The DER encoding.
    pub fn to_der(&self) -> &[u8] {
        self.signed.der()
    }

    /// The PEM encoding.
    pub fn to_pem(&self) -> String {
        pem_encode(PEM_LABEL, self.signed.der())
    }

    /// The subject is a claim even when the key or signature algorithm is unknown.
    /// Only a [`VerifiedRequest`] can be used for issuance. Whoever authorizes
    /// the request goes through every one of [`Name::attributes`].
    pub fn subject(&self) -> &Name {
        &self.subject
    }

    /// An unknown key algorithm can be inspected but cannot prove possession.
    pub fn public_key(&self) -> Option<&AnyPublicKey> {
        self.key.as_ref()
    }

    /// All requested names in order. An unsupported form makes the whole list
    /// unavailable for authorization. The encoded request remains inspectable.
    pub fn requested_alt_names(&self) -> Option<&[GeneralName]> {
        self.names.as_deref()
    }

    /// Returns every v3 extension this CSR requests via its
    /// `extensionRequest` PKCS#9 attribute, in order. An empty list if the
    /// CSR has no extension request.
    pub fn extension_requests(&self) -> &[Extension] {
        &self.extensions
    }

    /// The OID of the request's `signatureAlgorithm` field, parameters
    /// ignored; see [`signature_algorithm`](Self::signature_algorithm).
    pub fn signature_algorithm_oid(&self) -> Oid<'_> {
        self.signed.algorithm_oid()
    }

    /// The request's `signatureAlgorithm` - OID plus the parameters that
    /// select the verifier (the `RSASSA-PSS-params` of an `id-RSASSA-PSS`
    /// signature, RFC 4055 §3.1).
    pub fn signature_algorithm(&self) -> super::SignatureAlgorithmIdentifier<'_> {
        self.signed.algorithm()
    }

    /// Verifies the request's self-signature against its own public key.
    ///
    /// The public key parser applies its default RSA size limits. Verification
    /// imposes no further strength policy on the signature algorithm. A caller
    /// must separately decide which keys and algorithms to trust.
    pub fn verify_self_signed(&self) -> Result<VerifiedRequest<'_>, Error> {
        let key = self.public_key().ok_or(Error::UnsupportedAlgorithm)?;
        self.signed.evidence().verify(key)?;
        Ok(VerifiedRequest { request: self, key })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::x509::fault::{ExtensionsRule, NameRule, TextName};
    use crate::x509::{Certificate, DistinguishedName};
    use straumr_crypto::der::OidBuf;
    use straumr_crypto::ec::EcdsaPrivateKey;

    fn dns(name: &str) -> GeneralName {
        GeneralName::Dns(name.into())
    }

    fn ec_signer_key() -> EcdsaPrivateKey {
        let mut rng = crate::test_util::drbg(b"csr-test", b"nonce");
        EcdsaPrivateKey::try_generate(straumr_crypto::ec::CurveId::P256, &mut rng).unwrap()
    }

    #[test]
    fn csr_external_signature_is_checked() {
        let key = ec_signer_key();
        let signer = CertSigner::Ecdsa(&key);
        let prepare = |name| {
            CertificationRequest::prepare(
                signer.algorithm(),
                &DistinguishedName::common_name(name),
                &signer.public_key(),
                &[],
            )
        };
        let request = prepare("example.org").unwrap();
        let signature = signer.sign(request.tbs()).unwrap();
        request.finish(&signature).unwrap();
        assert!(
            prepare("other.example")
                .unwrap()
                .finish(&signature)
                .is_err()
        );
        assert!(prepare(" ").is_err());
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
        assert_eq!(*csr.subject(), subject.to_name().unwrap());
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
    /// version octet is anything but 0 is Malformed.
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
        assert_eq!(
            CertificationRequest::from_der(bad),
            Err(Error::Malformed(Fault::RequestVersion))
        );
        // The untouched request still parses.
        CertificationRequest::from_der(der).unwrap();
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
        // The last letter before the key is the common name, which can be any.
        let spki = csr.public_key().unwrap().to_spki_der();
        let start = der.windows(spki.len()).position(|w| w == spki).unwrap();
        let common_name = der[..start].iter().rposition(|&byte| byte == b'x').unwrap();
        der[common_name] = b'y';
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
            basic_constraints(crate::x509::DeclaredRole::EndEntity),
            key_usage(KeyUsageBits::DIGITAL_SIGNATURE | KeyUsageBits::KEY_ENCIPHERMENT).unwrap(),
            extended_key_usage(&[oid::ID_KP_SERVER_AUTH]).unwrap(),
            subject_alt_name(&[
                GeneralName::Dns("ext-csr.example".into()),
                GeneralName::Dns("alt.example".into()),
            ])
            .unwrap(),
        ];
        let csr = CertificationRequest::create_with_extensions(&signer, &subject, &exts).unwrap();
        csr.verify_self_signed().unwrap();

        assert_eq!(
            csr.requested_alt_names().unwrap(),
            [dns("ext-csr.example"), dns("alt.example")]
        );
        // The full extension list comes back, byte-for-byte, in order.
        let got = csr.extension_requests();
        assert_eq!(got.len(), 4);
        assert_eq!(got[0].oid, oid::BASIC_CONSTRAINTS);
        assert_eq!(got[1].oid, oid::KEY_USAGE);
        assert_eq!(got[2].oid, oid::EXT_KEY_USAGE);
        assert_eq!(got[3].oid, oid::SUBJECT_ALT_NAME);
        // The expected bytes match the builder output.
        assert_eq!(
            got[0],
            ext::basic_constraints(crate::x509::DeclaredRole::EndEntity)
        );
    }

    /// The bound is ours, a duplicate is a defect, wherever it stands.
    #[test]
    fn csr_requested_extensions_are_capped() {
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
            let csr = CertificationRequest::from_der(
                sign(
                    &signer,
                    &name,
                    &exts,
                    &mut crate::test_util::drbg(b"csr", b"sign"),
                )
                .unwrap(),
            );
            let count = csr.map(|csr| csr.extension_requests().len());
            // Nobody signs what is refused, and for the same reason.
            let created = CertificationRequest::create_with_extensions(&signer, &name, &exts);
            assert_eq!(created.err(), count.err());
            count
        };
        let cap = crate::x509::ParseLimit::Extensions.max();
        let ids: Vec<u128> = (0..=cap as u128).collect();
        assert_eq!(request(&ids[..cap]), Ok(cap));
        assert_eq!(
            request(&ids),
            Err(Error::ExtensionLimit(ExtensionsField::Request, cap))
        );
        let repeated = [&ids[..cap], &[0]].concat();
        assert_eq!(
            request(&repeated),
            Err(Error::Malformed(Fault::Extensions(
                ExtensionsField::Request,
                ExtensionsRule::Duplicate
            )))
        );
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
        assert_eq!(csr.extension_requests(), exts);
        exts[0] = exts[3].clone();
        assert_eq!(
            CertificationRequest::create_with_extensions(&signer, &name, &exts),
            Err(Error::Malformed(Fault::Extensions(
                ExtensionsField::Request,
                ExtensionsRule::Duplicate
            )))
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
        let second = subject_alt_name(&[dns("b.example")]).unwrap();
        // One that cannot be read does not hide that there is another.
        let foreign = Extension {
            value: encode_sequence(&encode_tlv(0x88, &[0x2b, 6, 1])),
            ..second.clone()
        };
        for first in [subject_alt_name(&[dns("a.example")]).unwrap(), foreign] {
            let exts = [first, second.clone()];
            // The signature is good, and no reason to go on.
            let der = sign(
                &signer,
                &name,
                &exts,
                &mut crate::test_util::drbg(b"csr", b"sign"),
            )
            .unwrap();
            assert_eq!(
                CertificationRequest::from_der(der),
                Err(Error::Malformed(Fault::Extensions(
                    ExtensionsField::Request,
                    ExtensionsRule::Duplicate
                )))
            );
            assert_eq!(
                CertificationRequest::create_with_extensions(&signer, &name, &exts),
                Err(Error::Malformed(Fault::Extensions(
                    ExtensionsField::Request,
                    ExtensionsRule::Duplicate
                )))
            );
        }
    }

    fn issue(signer: &CertSigner, csr: &CertificationRequest) -> Result<Certificate, Error> {
        let validity = crate::test_dates::validity();
        let issuer = DistinguishedName::common_name("Issuing CA");
        Certificate::issue_from_csr(
            signer,
            &issuer,
            csr.verify_self_signed()?
                .review(crate::x509::DeclaredRole::EndEntity)?
                .authorize(|_| true)
                .unwrap(),
            &validity,
            7,
        )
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
            GeneralName::Ip(core::net::Ipv6Addr::LOCALHOST.into()),
            GeneralName::Email("a@host.example".into()),
            dns("host.example"),
            GeneralName::DirectoryName(directory),
            GeneralName::Uri("https://host.example/".into()),
            GeneralName::Ip([10, 0, 0, 1].into()),
            dns("host.example"),
        ];
        let mut san = extension::subject_alt_name(&names).unwrap();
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
            let extensions = issue(&signer, &csr).unwrap().extensions();
            let issued = extensions.iter().find(|e| e.oid == san.oid).unwrap();
            assert_eq!(issued.value, san.value);
            assert_eq!(issued.critical, critical);
        }
        let hosts = ["10.0.0.1", "host.example"];
        let csr = CertificationRequest::create(&signer, &DistinguishedName::new(), &hosts).unwrap();
        assert_eq!(
            csr.requested_alt_names().unwrap(),
            [GeneralName::Ip([10, 0, 0, 1].into()), dns("host.example")]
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
            assert_eq!(refused, Err(Error::Malformed(Fault::HostName)), "{bad:?}");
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
            (
                san(&[]),
                false,
                Some(Error::Malformed(Fault::EmptyAltNames)),
            ),
            // Others can read it.
            (
                san(&[dns("a.example").to_der(), foreign.clone()]),
                true,
                Some(Error::UnsupportedName),
            ),
            (
                san(&[foreign, dns("").to_der()]),
                false,
                Some(Error::Malformed(Fault::AltNameBlank(TextName::Dns))),
            ),
            // This one can be read, and is not signed.
            (san(&[encode_tlv(0xa4, &blank)]), false, None),
        ] {
            let exts = core::slice::from_ref(&ext);
            let created = CertificationRequest::create_with_extensions(&signer, &subject, exts);
            assert_eq!(created.is_ok(), signed, "{ext:02x?}");
            let der = sign(
                &signer,
                &subject,
                exts,
                &mut crate::test_util::drbg(b"csr", b"sign"),
            )
            .unwrap();
            let csr = CertificationRequest::from_der(der);
            if let Some(expected) = read.filter(|e| *e != Error::UnsupportedName) {
                assert_eq!(csr.unwrap_err(), expected, "{ext:02x?}");
                continue;
            }
            let csr = csr.unwrap();
            assert_eq!(
                csr.requested_alt_names().is_none(),
                read.is_some(),
                "{ext:02x?}"
            );
            assert_eq!(
                issue(&signer, &csr).err(),
                Some(read.unwrap_or(Error::Malformed(Fault::Name(
                    NameField::AltName,
                    NameRule::Blank
                ))))
            );
        }

        // A subject that is there and names nobody, beside a host.
        let blank = Name::from_der(&blank).unwrap();
        let hosts = ["a.example"];
        assert_eq!(
            CertificationRequest::create(&signer, &blank, &hosts),
            Err(NameField::Subject.breaks(NameRule::Blank))
        );
        let names = names_from_strings(hosts, crate::x509::HostInput::Patterns).unwrap();
        let exts = [extension::subject_alt_name(&names).unwrap()];
        let csr = CertificationRequest::from_der(
            sign(
                &signer,
                &blank,
                &exts,
                &mut crate::test_util::drbg(b"csr", b"sign"),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(*csr.subject(), blank);
        assert_eq!(
            issue(&signer, &csr).err(),
            Some(Error::Malformed(Fault::Name(
                NameField::Subject,
                NameRule::Blank
            )))
        );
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
        let san = subject_alt_name(&[GeneralName::Dns("strict.example".into())]).unwrap();
        // Builds an unsigned CSR around a hand-made `Extension` (`critical`
        // slot and bytes after extnValue), `Extensions` tail and values-SET
        // tail. No reader verifies the signature, so any will do.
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
                    encode_context::<0>(&attr),
                ]
                .concat(),
            );
            let der = encode_sequence(
                &[cri, signer.algorithm_identifier(), encode_bit_string(&[1])].concat(),
            );
            CertificationRequest::from_der(der)
        };
        let clean = build(&[], &[], &[], &[]).unwrap();
        assert_eq!(
            clean.requested_alt_names().unwrap(),
            [dns("strict.example")]
        );
        assert_eq!(clean.extension_requests(), core::slice::from_ref(&san));
        // Explicit `critical TRUE` is fine; an explicit FALSE encodes the
        // DEFAULT and is not DER.
        assert!(
            build(&encode_boolean(true), &[], &[], &[])
                .unwrap()
                .extension_requests()[0]
                .critical
        );
        assert_eq!(
            build(&encode_boolean(false), &[], &[], &[]),
            Err(Error::Malformed(Fault::Extensions(
                ExtensionsField::Request,
                ExtensionsRule::CriticalFalse
            )))
        );
        // A NULL after extnValue inside the Extension SEQUENCE.
        assert!(build(&[], &encode_null(), &[], &[]).is_err());
        // Junk after the last Extension inside the Extensions SEQUENCE.
        assert!(build(&[], &[], &encode_null(), &[]).is_err());
        // A second value in the SET: the attribute must hold exactly one
        // Extensions SEQUENCE.
        assert!(build(&[], &[], &[], &encode_sequence(&[])).is_err());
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
            CertificationRequest::from_der(encode_sequence(
                &[cri, signer.algorithm_identifier(), encode_bit_string(&[1])].concat(),
            ))
            .map(|csr| csr.extension_requests().to_vec())
        };
        let attr = |id, values: &[u8]| {
            let id = OidBuf::from_arcs(&[1, 2, id]).unwrap();
            encode_sequence(&[encode_oid(id.as_oid()), encode_tlv(tag::SET, values)].concat())
        };
        for id in oid::of_any_size() {
            let values = encode_tlv(tag::SET, &encode_integer(&[1]));
            let unknown = encode_sequence(&[encode_oid(id.as_oid()), values].concat());
            assert!(read(&encode_context::<0>(&unknown)).unwrap().is_empty());
        }
        let a = attr(1, &encode_integer(&[1]));
        let b = attr(2, &encode_integer(&[2]));
        let ordered = encode_context::<0>(&[&a[..], &b[..]].concat());
        assert!(read(&ordered).unwrap().is_empty());
        assert!(read(&[]).is_err());
        assert!(read(&[ordered, straumr_crypto::der::encode_null()].concat()).is_err());
        assert!(read(&encode_context::<0>(&[b, a].concat())).is_err());
        assert_eq!(
            read(&encode_context::<0>(&attr(1, &[]))),
            Err(Error::Malformed(Fault::EmptyAttribute))
        );
        // The tag number of a value that nobody here knows can be one that nothing here uses.
        let high = attr(1, &[0x9f, 0x1f, 1, 0]);
        assert!(read(&encode_context::<0>(&high)).unwrap().is_empty());
        assert!(read(&encode_context::<0>(&[0x9f, 0x1f, 1, 0])).is_err());
        let unordered = [encode_integer(&[2]), encode_integer(&[1])].concat();
        assert!(read(&encode_context::<0>(&attr(1, &unordered))).is_err());

        let request = |extensions: &[u8]| {
            encode_sequence(
                &[
                    encode_oid(oid::EXTENSION_REQUEST),
                    encode_tlv(tag::SET, &encode_sequence(extensions)),
                ]
                .concat(),
            )
        };
        assert_eq!(
            read(&encode_context::<0>(&request(&[]))),
            Err(ExtensionsField::Request.breaks(ExtensionsRule::Empty))
        );
        let mut repeated = [
            request(&extension::basic_constraints(crate::x509::DeclaredRole::EndEntity).to_der()),
            request(
                &extension::subject_alt_name(&[GeneralName::Dns("example".into())])
                    .unwrap()
                    .to_der(),
            ),
        ];
        repeated.sort();
        assert_eq!(
            read(&encode_context::<0>(&repeated.concat())),
            Err(Error::Malformed(Fault::DuplicateExtensionRequest))
        );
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
            *create(&unusual).unwrap().subject(),
            unusual.to_name().unwrap()
        );
    }

    /// A key or an algorithm that nobody here knows is a matter for whoever needs it.
    #[test]
    fn a_request_with_an_unknown_key_can_be_looked_at() {
        let unknown = straumr_crypto::oid!(1, 3, 6, 1, 4, 1, 99_999, 1);
        let algorithm = encode_sequence(&encode_oid(unknown));
        let key = encode_sequence(&[algorithm.clone(), encode_bit_string(&[4, 5])].concat());
        let name = DistinguishedName::common_name("x").to_name().unwrap();
        let info = [
            encode_integer(&[0]),
            name.to_der().to_vec(),
            key,
            attributes(&[]),
        ];
        let der = [
            encode_sequence(&info.concat()),
            algorithm,
            encode_bit_string(&[1]),
        ];
        let csr = CertificationRequest::from_der(encode_sequence(&der.concat())).unwrap();
        assert_eq!(*csr.subject(), name);
        assert_eq!(csr.signature_algorithm_oid(), unknown);
        assert!(csr.public_key().is_none());
        assert_eq!(
            csr.verify_self_signed().unwrap_err(),
            Error::UnsupportedAlgorithm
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
        assert!(csr.extension_requests().is_empty());
    }

    /// A CSR self-signed with `id-RSASSA-PSS` carries its `RSASSA-PSS-params`
    /// in `signatureAlgorithm`; the self-signature verifies under the
    /// digest they name (the subject key is the PSS-restricted form the
    /// signer certifies), and a CA issues from it.
    #[test]
    fn pss_signed_csr_verifies_under_its_parameters() {
        use straumr_crypto::keys::{AnyPublicKey, PssRestriction};
        use straumr_crypto::rsa::PssParams;
        let key = crate::test_util::rsa_test_key_a();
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
                csr.signature_algorithm_oid(),
                straumr_crypto::algorithm_oid::ID_RSASSA_PSS
            );
            assert_eq!(
                csr.signature_algorithm().pss_params(),
                Some(&PssParams::for_hash(hash))
            );
            assert!(matches!(
                csr.public_key().unwrap(),
                AnyPublicKey::RsaPss(_, r) if *r == PssRestriction::for_hash(hash)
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
            let validity = crate::test_dates::validity();
            let cert = Certificate::issue_from_csr(
                &ca_signer,
                &ca_name,
                csr.verify_self_signed()
                    .unwrap()
                    .review(crate::x509::DeclaredRole::EndEntity)
                    .unwrap()
                    .authorize(|_| true)
                    .unwrap(),
                &validity,
                7,
            )
            .unwrap();
            cert.verify_signature_with(&ca_signer.public_key()).unwrap();
            assert!(matches!(
                cert.decoded_key().clone(),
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
        let validity = crate::test_dates::validity();
        let issuer = DistinguishedName::common_name("Issuing CA");
        let cert = Certificate::issue_from_csr(
            &signer,
            &issuer,
            request
                .verify_self_signed()
                .unwrap()
                .review(crate::x509::DeclaredRole::EndEntity)
                .unwrap()
                .authorize(|_| true)
                .unwrap(),
            &validity,
            7,
        )
        .unwrap();
        assert_eq!(cert.subject_der().as_bytes(), subject);
        // Whoever authorizes the request sees all three.
        let requested = request.subject();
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
            EcdsaPrivateKey::try_generate(straumr_crypto::ec::CurveId::P384, &mut rng).unwrap();
        let ca_signer = CertSigner::Ecdsa(&ca_key);
        let ca_name = DistinguishedName::common_name("Issuing CA");
        let validity = crate::test_dates::validity();

        let proof = csr.verify_self_signed().unwrap();
        let approves = |grant: &RequestReview<'_>| {
            grant.subject() == csr.subject()
                && grant.public_key().to_spki_der() == proof.public_key().to_spki_der()
                && grant.alt_names() == [dns("leaf.example")]
                && grant.role() == crate::x509::DeclaredRole::EndEntity
        };
        assert!(
            proof
                .review(crate::x509::DeclaredRole::Ca { path_len: Some(0) })
                .unwrap()
                .authorize(approves)
                .is_none()
        );
        let cert = Certificate::issue_from_csr(
            &ca_signer,
            &ca_name,
            csr.verify_self_signed()
                .unwrap()
                .review(crate::x509::DeclaredRole::EndEntity)
                .unwrap()
                .authorize(approves)
                .unwrap(),
            &validity,
            7,
        )
        .unwrap();

        assert_eq!(
            cert.subject(),
            DistinguishedName::common_name("leaf.example")
                .to_name()
                .unwrap()
        );
        assert_eq!(cert.issuer(), ca_name.to_name().unwrap());
        assert_eq!(cert.subject_alt_names(), ["leaf.example"]);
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
