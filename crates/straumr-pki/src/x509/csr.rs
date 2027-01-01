//! PKCS#10 certification requests (CSRs).
//!
//! A `CertificationRequest` binds a subject name (and an optional `subjectAltName`,
//! carried as an `extensionRequest` attribute) to a public key, signed
//! by the corresponding private key. A CA turns one into a certificate with
//! [`crate::issue::Profile::from_request`].

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use super::extension::{self, Extension, Extensions, check_extensions};
use super::fault::{ExtensionsField, NameField};
use super::general_name::parse_general_names;
use super::signed::{Envelope, KeptSignature, Signed};
use super::{CertSigner, Error, Fault, GeneralName, Name, ParseBudget, ToName, oid};
use straumr_base::entropy::OsRng;
use straumr_crypto::der::{
    Oid, PemLabel, Reader, encode_context, encode_integer, encode_oid, encode_sequence, encode_tlv,
    pem_encode, tag,
};
use straumr_crypto::keys::AnyPublicKey;
use straumr_crypto::rng::CryptoRng;

const PEM_LABEL: PemLabel = PemLabel::CertificateRequest;

/// A signed, DER-encoded PKCS#10 certification request. Its structure is read once, all of
/// it, when the value is made: one with a fault in that never exists.
#[derive(Clone)]
pub struct CertificationRequest {
    signed: KeptSignature,
    subject: Name,
    key: Result<AnyPublicKey, Error>,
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
pub(crate) fn attributes(exts: &[Extension]) -> Vec<u8> {
    if exts.is_empty() {
        return encode_context::<0>(&[]);
    }
    // extensionRequest ::= Extensions ::= SEQUENCE OF Extension.
    let exts_seq = extension::encode_extensions(exts);
    let values = encode_tlv(tag::Tag::SET, &exts_seq); // values SET OF { Extensions }
    let attr = encode_sequence(&[encode_oid(oid::EXTENSION_REQUEST), values].concat());
    encode_context::<0>(&attr) // [0] IMPLICIT SET OF Attribute
}

fn request_info(subject: &Name, key: &AnyPublicKey, extensions: &[Extension]) -> Vec<u8> {
    encode_sequence(
        &[
            encode_integer(&[0]),
            subject.to_der().to_vec(),
            key.to_spki_der(),
            attributes(extensions),
        ]
        .concat(),
    )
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
    pub(crate) fn grant(self) -> RequestReview<'a> {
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
    /// Request exactly these identities, in order.
    pub fn create(
        signer: &CertSigner,
        subject: &dyn ToName,
        names: &[GeneralName],
    ) -> Result<Self, Error> {
        // system source: `create_with_rng` takes another
        Self::create_with_rng(signer, subject, names, &mut OsRng)
    }

    /// [`create`](Self::create) with a random source of the caller's
    /// ([`CertSigner::sign_with_rng`] says what for).
    pub fn create_with_rng(
        signer: &CertSigner,
        subject: &dyn ToName,
        names: &[GeneralName],
        rng: &mut impl CryptoRng,
    ) -> Result<Self, Error> {
        super::ParseLimit::Hosts.check(names.len())?;
        let exts = if names.is_empty() {
            Vec::new()
        } else {
            vec![extension::subject_alt_name(names)?]
        };
        Self::create_with_extensions_and_rng(signer, subject, &exts, rng)
    }

    /// Creates a CSR for `subject` carrying an arbitrary slice of v3 extensions
    /// inside an `extensionRequest` PKCS#9 attribute (`SEQUENCE OF Extension`).
    /// An empty slice yields a CSR with an empty `attributes [0]` field.
    ///
    /// Not signed is what a CA would have to refuse, by the rules of
    /// [`crate::issue::Profile::from_extensions`]:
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
    /// Sign [`super::Prepared::tbs`] with the private key corresponding to
    /// `subject_key`, using `sig_alg`, then call [`super::Prepared::finish`].
    pub fn prepare(
        sig_alg: super::SignatureAlgorithm,
        subject: &dyn ToName,
        subject_key: &AnyPublicKey,
        extensions: &[Extension],
    ) -> Result<super::Prepared<Self>, Error> {
        let subject = subject.to_field(NameField::Subject)?;
        subject.check_for_signing(NameField::Subject)?;
        check_extensions(ExtensionsField::Request, extensions)?;
        super::Prepared::new(
            super::Tbs::request(request_info(&subject, subject_key, extensions), sig_alg),
            subject_key,
            |fields| Self::from_der(encode_sequence(&fields)),
        )
    }

    /// Reads the structure of all of a request, down to what the next paragraph lists. It is
    /// refused, as a certificate would be, for anything in it that is
    /// not strict DER or left over, a version other than 1, no signature, a subject that cannot
    /// be read, a second `extensionRequest`, an extension that is there twice, and more extensions than
    /// [`ParseLimit::Extensions`](crate::x509::ParseLimit::Extensions) allows.
    ///
    /// So it is for a key, parameters of the signature or a requested `subjectAltName` that are
    /// damaged. That a key, an algorithm or a form of name is of a kind that this crate does not
    /// know is no fault, and only who asks for it hears of it. The values of other extensions
    /// are returned as they are, and those of any attribute other than the `extensionRequest`
    /// are passed over. Before
    /// [`verify_self_signed`](Self::verify_self_signed) nobody
    /// has shown to hold the key, and what the accessors return is a claim.
    pub fn from_der(der: Vec<u8>) -> Result<Self, Error> {
        ParseBudget::STANDARD.der(der.len())?;
        let der = alloc::sync::Arc::new(der);
        let Frame {
            signed,
            subject,
            spki,
            extensions,
        } = Frame::read(&der)?;
        let key = match AnyPublicKey::from_spki_der(spki.as_bytes()).map_err(Error::from) {
            Ok(key) => Ok(key),
            Err(
                error @ (Error::UnsupportedAlgorithm
                | Error::UnknownKeyAlgorithm(_)
                | Error::UnknownKeyCurve(_)
                | Error::UnsupportedPssParameters),
            ) => Err(error),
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
        Self::from_der(ParseBudget::STANDARD.pem(pem, PEM_LABEL)?)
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
        self.key.as_ref().ok()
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
        let key = self.key.as_ref().map_err(Clone::clone)?;
        self.signed.evidence().verify(key)?;
        Ok(VerifiedRequest { request: self, key })
    }
}

#[cfg(test)]
pub(crate) mod tests;
