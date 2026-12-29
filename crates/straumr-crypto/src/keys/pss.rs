//! The parameters of RSASSA-PSS (RFC 4055), as a key and a signature state them.

#[cfg(doc)]
use super::AnyPublicKey;
use crate::algorithm_oid;
use crate::der::{
    AlgorithmIdentifier, Error, Oid, Reader, algorithm_identifier, encode_context, encode_integer,
    encode_sequence, tag,
};
use crate::hash::HashId;
use alloc::vec::Vec;

/// Why the parameters of RSASSA-PSS cannot be read. Whose they are, a key's or a signature's,
/// is for the reader of that to say.
///
/// Closed on purpose, as [`PublicKeyError`](super::PublicKeyError) is: whoever says what a key or
/// a signature is refused for has to have an answer for each of these.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PssParamsError {
    /// They are not valid DER, or not the structure that RFC 4055 gives them.
    Der(Error),
    /// A digest other than SHA-256, SHA-384 and SHA-512, such as the SHA-1 that is meant where none
    /// is written, or a mask other than MGF1.
    UnsupportedAlgorithm,
    /// The structure is there, and a value in it breaks this rule.
    Rule(PssRule),
}

impl From<Error> for PssParamsError {
    fn from(cause: Error) -> Self {
        Self::Der(cause)
    }
}

impl core::fmt::Display for PssParamsError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Der(_) => f.write_str("the RSASSA-PSS parameters cannot be read"),
            Self::UnsupportedAlgorithm => {
                f.write_str("a digest or the mask in the RSASSA-PSS parameters is not supported")
            }
            Self::Rule(rule) => write!(f, "the RSASSA-PSS parameters {rule}"),
        }
    }
}

impl core::error::Error for PssParamsError
where
    Self: Send + Sync + 'static,
{
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Der(cause) => Some(cause),
            Self::UnsupportedAlgorithm | Self::Rule(_) => None,
        }
    }
}

/// A rule for the values in the parameters of RSASSA-PSS. Its text goes on from whatever names the
/// parameters. Closed, so that a further rule is decided on wherever they are told apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PssRule {
    /// The saltLength is written out though it is the default, 20, which DER leaves out.
    ExplicitDefaultSaltLength,
    /// The saltLength needs more than 32 bits. That is a limit of this crate, and no RSA modulus
    /// that it reads has room for such a salt.
    SaltLengthTooWide,
    /// The trailerField is not the DER encoding of 1, the only value that RFC 4055 allows. It can
    /// be a longer encoding of 1.
    TrailerField,
}

impl core::fmt::Display for PssRule {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::ExplicitDefaultSaltLength => {
                return write!(f, "spell out the default saltLength of {DEFAULT_SALT_LEN}");
            }
            Self::SaltLengthTooWide => "have a saltLength of more than 32 bits",
            Self::TrailerField => "have a trailerField that is not the DER encoding of 1",
        })
    }
}

const DEFAULT_SALT_LEN: u32 = 20;

/// The exact salt length in a signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExactSalt;
/// A key's minimum salt length.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MinimumSalt;
/// Named digest roles, including unsupported algorithms.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NamedDigests<'a> {
    /// Message hash.
    pub message: Oid<'a>,
    /// MGF1 hash, absent only for an unknown mask.
    pub mask: Option<Oid<'a>>,
}

/// Supported RSASSA-PSS parameters. RFC 4055 fixes the trailer to 1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PssParams<S = ExactSalt> {
    hash: HashId,
    mgf1_hash: HashId,
    salt_len: u32,
    role: core::marker::PhantomData<S>,
}
impl PssParams {
    /// A signature with these exact parameters.
    pub const fn new(hash: HashId, mgf1_hash: HashId, salt_len: u32) -> Self {
        Self {
            hash,
            mgf1_hash,
            salt_len,
            role: core::marker::PhantomData,
        }
    }
    /// Require these hashes and at least this salt length on a key.
    pub const fn minimum(self) -> PssParams<MinimumSalt> {
        PssParams {
            hash: self.hash,
            mgf1_hash: self.mgf1_hash,
            salt_len: self.salt_len,
            role: core::marker::PhantomData,
        }
    }
    /// The TLS 1.3 / X.509 profile for `hash`: MGF1 with the same digest and
    /// a salt as long as the digest output.
    pub fn for_hash(hash: HashId) -> Self {
        PssParams {
            hash,
            mgf1_hash: hash,
            salt_len: u32::try_from(hash.output_len()).expect("SHA-2 digest length fits u32"),
            role: core::marker::PhantomData,
        }
    }

    /// Reads the strict `RSASSA-PSS-params` that the parameters of `algorithm` are. The
    /// caller says before what it means if there are none: an unrestricted key, or a
    /// signature that nobody can verify.
    ///
    /// DER `DEFAULT` handling is load-bearing: an *absent* field encodes the
    /// SHA-1 / MGF1-SHA-1 / saltLength 20 default, so an empty SEQUENCE names
    /// SHA-1 and is rejected as unsupported like any other that does,
    /// and a written saltLength of 20 is not DER. A `trailerField` other
    /// than 1 breaks a rule too. Its default may be written: RFC 4055 §3.1 has
    /// every verifier accept both. [`PssRule`] has these rules.
    pub fn from_algorithm(algorithm: &AlgorithmIdentifier<'_>) -> Result<Self, PssParamsError> {
        let written = Written::read(algorithm)?;
        let hash = supported_hash(&written.hash)?;
        let mgf1_hash = written
            .mgf1_hash
            .ok_or(PssParamsError::UnsupportedAlgorithm)?;
        let mgf1_hash = supported_hash(&mgf1_hash)?;
        let salt_len = match written.salt_len {
            None => DEFAULT_SALT_LEN,
            Some(body) => match crate::der::unsigned_u32(body)? {
                None => return Err(PssParamsError::Rule(PssRule::SaltLengthTooWide)),
                Some(DEFAULT_SALT_LEN) => {
                    return Err(PssParamsError::Rule(PssRule::ExplicitDefaultSaltLength));
                }
                Some(len) => len,
            },
        };
        if !matches!(written.trailer_field, None | Some([1])) {
            return Err(PssParamsError::Rule(PssRule::TrailerField));
        }
        Ok(PssParams {
            hash,
            mgf1_hash,
            salt_len,
            role: core::marker::PhantomData,
        })
    }

    /// The digests that the parameters of `algorithm` name, supported or not: the one over
    /// the message, and the one in the mask. There is none in a mask that is not MGF1. What is
    /// left out stands for SHA-1, but there have to be parameters.
    ///
    /// This does not judge the salt length or the trailer field.
    pub fn named_digests<'a>(
        algorithm: &AlgorithmIdentifier<'a>,
    ) -> Result<NamedDigests<'a>, Error> {
        let written = Written::read(algorithm)?;
        Ok(NamedDigests {
            message: written.hash.oid(),
            mask: written.mgf1_hash.map(|a| a.oid()),
        })
    }
}
impl<S> PssParams<S> {
    /// Message digest.
    pub const fn hash(&self) -> HashId {
        self.hash
    }
    /// MGF1 digest.
    pub const fn mgf1_hash(&self) -> HashId {
        self.mgf1_hash
    }
    /// Salt length in octets, exact for a signature and a lower bound for a key.
    pub const fn salt_len(&self) -> u32 {
        self.salt_len
    }
    /// Encodes the DER `RSASSA-PSS-params` SEQUENCE (fields equal to their
    /// `DEFAULT` omitted, as DER requires; the digest `AlgorithmIdentifier`s
    /// carry absent parameters per RFC 4055 §2.1). The trailer is always omitted.
    pub fn encode(&self) -> Vec<u8> {
        let mut body = Vec::new();
        // hashAlgorithm: a `HashId` is never the SHA-1 default.
        let hash = algorithm_identifier(self.hash.oid(), crate::der::Parameters::Absent);
        body.extend_from_slice(&encode_context::<0>(&hash));
        let mgf1_hash = algorithm_identifier(self.mgf1_hash.oid(), crate::der::Parameters::Absent);
        let mgf = algorithm_identifier(
            algorithm_oid::ID_MGF1,
            crate::der::Parameters::element(&mgf1_hash).expect("one encoded parameter"),
        );
        body.extend_from_slice(&encode_context::<1>(&mgf));
        if self.salt_len != DEFAULT_SALT_LEN {
            let salt = encode_integer(&self.salt_len.to_be_bytes());
            body.extend_from_slice(&encode_context::<2>(&salt));
        }
        encode_sequence(&body)
    }
}

/// The RFC 4055 §1.2 use restriction an `id-RSASSA-PSS` SPKI places on its
/// RSA key: "the key MUST only be used with RSASSA-PSS", and - when
/// `RSASSA-PSS-params` are present - only with parameters compatible with
/// them (§3.3: same digest, MGF1 digest and trailer field, a salt at least
/// as long).
///
/// Carried by [`AnyPublicKey::RsaPss`] so the restriction survives the
/// round trip through [`AnyPublicKey::to_spki_der`]: a PSS-restricted key
/// re-encodes as `id-RSASSA-PSS` (parameters included), never as
/// `rsaEncryption`, and therefore never verifies a PKCS#1 v1.5 signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PssRestriction {
    /// Parameters absent: any RSASSA-PSS parameter set, never PKCS#1 v1.5.
    Unrestricted,
    /// These parameters: the digest, MGF1 digest and trailer field exactly,
    /// and at least this salt length ([`permits_params`](Self::permits_params)).
    Restricted(PssParams<MinimumSalt>),
}

impl PssRestriction {
    /// The restriction that pins the key to the TLS 1.3 / X.509 profile for
    /// `hash` ([`PssParams::for_hash`]).
    pub fn for_hash(hash: HashId) -> Self {
        PssRestriction::Restricted(PssParams::for_hash(hash).minimum())
    }

    /// Whether a signature with the parameters [`PssParams::for_hash`] (MGF1
    /// over `hash`, salt = digest length) is permitted under this
    /// restriction, see [`permits_params`](Self::permits_params).
    pub fn permits(&self, hash: HashId) -> bool {
        self.permits_params(&PssParams::for_hash(hash))
    }

    /// Whether a signature made with `params` is compatible with this
    /// restriction, per RFC 4055 §3.3: always for an unrestricted key;
    /// for a restricted one the digest, the MGF1 digest and the trailer
    /// field must be the key's and the signature's salt must be at least as
    /// long as the key's.
    pub fn permits_params(&self, params: &PssParams) -> bool {
        match self {
            PssRestriction::Unrestricted => true,
            PssRestriction::Restricted(k) => {
                k.hash == params.hash
                    && k.mgf1_hash == params.mgf1_hash
                    && params.salt_len >= k.salt_len
            }
        }
    }
}

/// `RSASSA-PSS-params` as they are written, with SHA-1 where they leave a digest out. Only the
/// structure has been checked: every field is what its type has it be, in order, and nothing
/// follows.
struct Written<'a> {
    hash: AlgorithmIdentifier<'a>,
    /// `None` if the mask is not MGF1, whose parameters are the only ones known here.
    mgf1_hash: Option<AlgorithmIdentifier<'a>>,
    /// The body of an INTEGER, which nobody has looked at yet.
    salt_len: Option<&'a [u8]>,
    trailer_field: Option<&'a [u8]>,
}

impl<'a> Written<'a> {
    fn read(algorithm: &AlgorithmIdentifier<'a>) -> Result<Self, Error> {
        if algorithm.oid() != algorithm_oid::ID_RSASSA_PSS {
            return Err(Error::Malformed);
        }
        let mut params = algorithm.parameters().read_sequence()?;
        let mut field = |number| {
            let number = tag::ShortTag::new(number)
                .expect("fixed field number")
                .constructed();
            (params.peek_tag() == Some(number))
                .then(|| params.read_tlv(number))
                .transpose()
        };
        let [hash, mask, salt_len, trailer_field] = [field(0)?, field(1)?, field(2)?, field(3)?];
        params.finish()?;

        let sha1 = AlgorithmIdentifier::new(algorithm_oid::ID_SHA1);
        let hash = hash.map_or(Ok(sha1), AlgorithmIdentifier::from_der)?;
        let mgf1_hash = match mask.map(AlgorithmIdentifier::from_der).transpose()? {
            None => Some(sha1),
            Some(mask) if mask.oid() == algorithm_oid::ID_MGF1 => {
                let mut parameters = mask.parameters();
                Some(AlgorithmIdentifier::read(&mut parameters)?)
            }
            Some(_) => None,
        };
        let integer = |body| {
            let mut field = Reader::new(body);
            let integer = field.read_integer_body()?;
            field.finish()?;
            Ok::<_, crate::der::Error>(integer)
        };
        Ok(Self {
            hash,
            mgf1_hash,
            salt_len: salt_len.map(integer).transpose()?,
            trailer_field: trailer_field.map(integer).transpose()?,
        })
    }
}

/// The digest that `algorithm` names, with `NULL` or without parameters (RFC 4055 §2.1). What
/// another digest has for parameters is no fault.
fn supported_hash(algorithm: &AlgorithmIdentifier<'_>) -> Result<HashId, PssParamsError> {
    let hash = HashId::from_oid(algorithm.oid()).ok_or(PssParamsError::UnsupportedAlgorithm)?;
    algorithm.null_or_nothing()?;
    Ok(hash)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::der::encode_tlv;

    #[test]
    fn supported_parameters_roundtrip() {
        let hashes = [HashId::Sha256, HashId::Sha384, HashId::Sha512];
        for hash in hashes {
            for mask in hashes {
                for len in [0, 20, 32, u32::MAX] {
                    let params = PssParams::new(hash, mask, len);
                    let encoded = params.encode();
                    let element = crate::der::Parameters::element(&encoded).unwrap();
                    let der = algorithm_identifier(algorithm_oid::ID_RSASSA_PSS, element);
                    let alg = AlgorithmIdentifier::from_der(&der).unwrap();
                    assert_eq!(PssParams::from_algorithm(&alg), Ok(params));
                    let wrong = algorithm_identifier(algorithm_oid::RSA_ENCRYPTION, element);
                    let wrong = AlgorithmIdentifier::from_der(&wrong).unwrap();
                    assert!(PssParams::from_algorithm(&wrong).is_err());
                    assert!(PssParams::named_digests(&wrong).is_err());
                }
            }
        }
    }

    /// Every salt length has one encoding, also one that is its default, which
    /// is not written.
    #[test]
    fn a_salt_length_is_read_in_its_only_encoding() {
        let hash = algorithm_identifier(algorithm_oid::ID_SHA256, crate::der::Parameters::Absent);
        let mgf = algorithm_identifier(
            algorithm_oid::ID_MGF1,
            crate::der::Parameters::element(&hash).expect("one encoded parameter"),
        );
        let read = |salt: Option<&[u8]>| {
            let salt = salt.map_or_else(Vec::new, |body| {
                encode_context::<2>(&encode_tlv(tag::INTEGER, body))
            });
            let params = [encode_context::<0>(&hash), encode_context::<1>(&mgf), salt].concat();
            let der = encode_sequence(&params);
            let algorithm = algorithm_identifier(
                algorithm_oid::ID_RSASSA_PSS,
                crate::der::Parameters::element(&der).expect("one encoded parameter"),
            );
            let read = PssParams::from_algorithm(&AlgorithmIdentifier::from_der(&algorithm)?)?;
            assert_eq!(read.encode(), der);
            Ok::<_, PssParamsError>(read.salt_len)
        };
        for (salt, len) in [
            (Some(&[0][..]), 0),
            (Some(&[32]), 32),
            (Some(&[0, 0x80]), 128),
            (Some(&[1, 0]), 256),
            (None, 20),
        ] {
            assert_eq!(read(salt), Ok(len), "{salt:?}");
        }
        assert_eq!(read(Some(&[0, 0xff, 0xff, 0xff, 0xff])), Ok(u32::MAX));
        let not_der = PssParamsError::Der(Error::Malformed);
        let rule = PssParamsError::Rule;
        for (salt, refused) in [
            (&[20][..], rule(PssRule::ExplicitDefaultSaltLength)),
            (&[0, 20], not_der),
            (&[0, 32], not_der),
            (&[0, 0, 0x80], not_der),
            (&[0x80], not_der),
            (&[], not_der),
            (&[1, 0, 0, 0, 0], rule(PssRule::SaltLengthTooWide)),
        ] {
            assert_eq!(read(Some(salt)), Err(refused), "{salt:?}");
        }
    }

    /// The structure comes first, then the algorithms, then the salt length and the trailer field.
    /// Certificates are refused for the first fault, so the order is part of the behaviour.
    #[test]
    fn of_several_faults_the_first_is_told() {
        let digest = |oid| algorithm_identifier(oid, crate::der::Parameters::Absent);
        let read = |hash, salt: &[u8], trailer: &[u8]| {
            let mask = digest(algorithm_oid::ID_SHA256);
            let mask = algorithm_identifier(
                algorithm_oid::ID_MGF1,
                crate::der::Parameters::element(&mask).expect("one encoded parameter"),
            );
            let fields = [
                encode_context::<0>(&digest(hash)),
                encode_context::<1>(&mask),
                encode_context::<2>(&encode_tlv(tag::INTEGER, salt)),
                encode_context::<3>(trailer),
            ];
            let params = encode_sequence(&fields.concat());
            let algorithm = algorithm_identifier(
                algorithm_oid::ID_RSASSA_PSS,
                crate::der::Parameters::element(&params).expect("one encoded parameter"),
            );
            PssParams::from_algorithm(&AlgorithmIdentifier::from_der(&algorithm).unwrap())
                .map(|params| params.salt_len)
        };
        let (known, foreign) = (algorithm_oid::ID_SHA256, algorithm_oid::ID_SHA1);
        let integer = |body: &[u8]| encode_tlv(tag::INTEGER, body);
        assert_eq!(read(known, &[32], &integer(&[1])), Ok(32));

        let null = crate::der::encode_null();
        let wrong_tag = PssParamsError::Der(Error::UnexpectedTag {
            expected: tag::INTEGER,
            found: tag::NULL,
        });
        assert_eq!(read(foreign, &[20], &null), Err(wrong_tag));
        let unsupported = PssParamsError::UnsupportedAlgorithm;
        assert_eq!(read(foreign, &[20], &integer(&[])), Err(unsupported));
        let default = PssParamsError::Rule(PssRule::ExplicitDefaultSaltLength);
        assert_eq!(read(known, &[20], &integer(&[2])), Err(default));
        // The second is a 1 too, only not in DER.
        for trailer in [&[2][..], &[0, 1], &[]] {
            let refused = PssParamsError::Rule(PssRule::TrailerField);
            assert_eq!(read(known, &[32], &integer(trailer)), Err(refused));
        }
    }

    /// Nothing here says that there is a key, and only the reader of one does.
    #[test]
    fn parameters_are_told_without_a_key_until_one_has_them() {
        use crate::keys::PublicKeyError;
        use alloc::string::ToString;
        use core::error::Error as _;
        let cause = Error::Truncated;
        for (error, in_key) in [
            (PssParamsError::Der(cause), PublicKeyError::Der(cause)),
            (
                PssParamsError::UnsupportedAlgorithm,
                PublicKeyError::PssAlgorithm,
            ),
            (
                PssParamsError::Rule(PssRule::TrailerField),
                PublicKeyError::PssParameters(PssRule::TrailerField),
            ),
        ] {
            assert!(!error.to_string().contains("key"), "{error}");
            assert_eq!(PublicKeyError::from(error), in_key);
            let causes = [error.source(), in_key.source()];
            let causes = causes.map(|cause| cause.and_then(|cause| cause.downcast_ref()));
            let expected = matches!(error, PssParamsError::Der(_)).then_some(&cause);
            assert_eq!(causes, [expected; 2]);
        }
        assert_eq!(
            PublicKeyError::PssParameters(PssRule::ExplicitDefaultSaltLength).to_string(),
            "the RSASSA-PSS parameters of the public key spell out the default saltLength of 20"
        );
    }
}
