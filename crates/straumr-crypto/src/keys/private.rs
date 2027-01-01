//! Generic private-key loading - the private-key mirror of
//! [`AnyPublicKey`](super::AnyPublicKey).
//!
//! PKCS#8 `PrivateKeyInfo` (RFC 5958) is self-describing: the
//! `privateKeyAlgorithm` OID names the key type. [`PrivateKeyReadOptions::read_der`]
//! reads that OID and dispatches to the concrete key type's own parser, so a
//! caller can load "whatever key is in this file" without knowing its type up
//! front. What the structure around the key may look like is the same for every
//! type, see [`keys::pkcs8`](crate::keys::pkcs8). Encrypted keys (PBES2
//! `EncryptedPrivateKeyInfo`) are decrypted transparently when a password is
//! supplied via [`PrivateKeyReadOptions`]. [`AnyPrivateKey::to_pkcs8_der`] and its
//! kin write whatever key it is. [`PrivateKeyReadOptions::read_pem`] goes by the label and also reads the
//! formats that are for one type of key, SEC 1 and PKCS#1.

use super::{Codec, Fixed, PrivateFormat};
use super::{
    only_private_key,
    pbes2::{self, Pbes2Limits},
    pkcs8::PrivateKeyInfo,
};
#[cfg(test)]
use crate::algorithm_oid;
use crate::der::{Reader, SecretWriter, tag};
use crate::ec::{EcdsaPrivateKey, X25519PrivateKey};
use crate::mldsa;
use crate::rsa::RsaPrivateKey;
use crate::secret::SecretBytes;

/// Why a private key cannot be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PrivateKeyError {
    /// A plaintext key was supplied where encryption was required.
    EncryptionRequired,
    /// The key family differs from the requested family.
    WrongKind,
    /// Input text or decoded DER exceeds its configured byte budget.
    TooLarge {
        /// Maximum bytes for this representation.
        limit: usize,
    },
    /// It is not valid DER or not a PKCS#8 structure (see
    /// [`keys::pkcs8`](crate::keys::pkcs8)), or the text does not have exactly one private key in a
    /// PEM format that is read here.
    Der(crate::der::Error),
    /// The RSA key is not well formed, or outside the limits that were asked for.
    Rsa(crate::rsa::Error),
    /// The elliptic curve key is not well formed.
    Ec(crate::ec::Error),
    /// The X25519 key is not well formed.
    X25519Length,
    /// The supplied public key differs from the derived key.
    PublicKeyMismatch,
    /// The ML-DSA key is not well formed.
    MlDsa(crate::mldsa::Error),
    /// Unsupported key family or curve.
    UnsupportedAlgorithm,
    /// The PEM label and the first tag disagree on whether the PKCS#8 key is encrypted.
    PemLabelMismatch,
    /// The PKCS#8 sequence starts with neither a version nor an encryption algorithm.
    Pkcs8FirstTag {
        /// Start of the first field, just after the outer header.
        position: usize,
    },
    /// The key is encrypted and no password was given, see
    /// [`PrivateKeyReadOptions::password`].
    PasswordRequired,
    /// The encrypted key was not decrypted. The cause tells a
    /// wrong password or a damaged file from parameters that are not accepted.
    Decryption(pbes2::Error),
}

impl core::fmt::Display for PrivateKeyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::EncryptionRequired => "this reader requires an encrypted key",
            Self::WrongKind => "unexpected private key family",
            Self::TooLarge { limit } => {
                return write!(f, "private key exceeds the {limit}-byte limit");
            }
            Self::Der(_) => "the private key cannot be read",
            Self::Rsa(_) => "the RSA private key cannot be used",
            Self::Ec(_) => "the elliptic curve private key cannot be used",
            Self::X25519Length => "X25519 private key must contain 32 octets",
            Self::PublicKeyMismatch => "embedded public key does not match the private key",
            Self::MlDsa(_) => "the ML-DSA private key cannot be used",
            Self::UnsupportedAlgorithm => "private key algorithm not supported",
            Self::PemLabelMismatch => {
                "the PEM label does not match the encryption indicated by the PKCS#8 body"
            }
            Self::Pkcs8FirstTag { position } => {
                return write!(
                    f,
                    "expected a PKCS#8 INTEGER or SEQUENCE at byte {position}"
                );
            }
            Self::PasswordRequired => "the encrypted private key requires a password",
            Self::Decryption(_) => "the encrypted private key was not decrypted",
        })
    }
}

impl core::error::Error for PrivateKeyError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Der(cause) => Some(cause),
            Self::Rsa(cause) => Some(cause),
            Self::Ec(cause) => Some(cause),
            Self::X25519Length | Self::PublicKeyMismatch => None,
            Self::MlDsa(cause) => Some(cause),
            Self::Decryption(cause) => Some(cause),
            Self::EncryptionRequired
            | Self::WrongKind
            | Self::TooLarge { .. }
            | Self::UnsupportedAlgorithm
            | Self::PemLabelMismatch
            | Self::Pkcs8FirstTag { .. }
            | Self::PasswordRequired => None,
        }
    }
}
impl straumr_base::QuotesNobody for PrivateKeyError {}

/// A private key loaded by [`PrivateKeyReadOptions::read_pem`] or
/// [`PrivateKeyReadOptions::read_der`]. Mirrors [`AnyPublicKey`](super::AnyPublicKey).
///
/// A `Debug` is provided but deliberately redacts the secret key material.
#[derive(Clone)]
#[cfg_attr(
    target_pointer_width = "64",
    expect(
        clippy::large_enum_variant,
        reason = "each key is held inline; the enum is built by the parsers and moved rarely, so boxing the largest buys nothing"
    )
)]
pub enum AnyPrivateKey {
    /// An RSA private key (runtime-sized).
    Rsa(RsaPrivateKey),
    /// An ECDSA private key on one of the supported curves.
    Ecdsa(EcdsaPrivateKey),
    /// An X25519 key-agreement private key.
    X25519(X25519PrivateKey),
    /// An RFC 9881 ML-DSA signing key.
    MlDsa(crate::mldsa::MlDsaPrivateKey),
}

/// A local key that can sign. Certification restrictions are supplied separately.
#[derive(Clone, Copy)]
pub enum SigningKeyRef<'a> {
    Rsa(&'a RsaPrivateKey),
    Ecdsa(&'a EcdsaPrivateKey),
    MlDsa(&'a crate::mldsa::MlDsaPrivateKey),
}
impl SigningKeyRef<'_> {
    /// Bare public material. An RSA key alone says nothing about PSS restrictions.
    pub fn public_key(self) -> super::AnyPublicKey {
        use super::AnyPublicKey;
        match self {
            Self::Rsa(k) => AnyPublicKey::Rsa(k.public_key().clone()),
            Self::Ecdsa(k) => AnyPublicKey::Ecdsa(k.public_key()),
            Self::MlDsa(k) => AnyPublicKey::MlDsa(k.public_key().clone()),
        }
    }
}
impl AnyPrivateKey {
    pub fn signing_key(&self) -> Option<SigningKeyRef<'_>> {
        Some(match self {
            Self::Rsa(k) => SigningKeyRef::Rsa(k),
            Self::Ecdsa(k) => SigningKeyRef::Ecdsa(k),
            Self::MlDsa(k) => SigningKeyRef::MlDsa(k),
            Self::X25519(_) => return None,
        })
    }
}

crate::secret_type!(redacted AnyPrivateKey => |key, wipes| {
    match key {
        AnyPrivateKey::Rsa(k) => wipes(k),
        AnyPrivateKey::Ecdsa(k) => wipes(k),
        AnyPrivateKey::X25519(k) => wipes(k),
        AnyPrivateKey::MlDsa(k) => wipes(k),
    }
});
crate::secret_type!(redacted LoadedPrivateKey => |loaded, wipes| {
    wipes(&loaded.key);
});

impl core::fmt::Debug for AnyPrivateKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "AnyPrivateKey::{:?}(<redacted>)", self.kind())
    }
}

/// Byte limits applied before and after PEM decoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyBudget {
    pub input: usize,
    pub decoded: usize,
}
impl Default for KeyBudget {
    fn default() -> Self {
        Self {
            input: 16 * 1024 * 1024,
            decoded: 8 * 1024 * 1024,
        }
    }
}
fn check_size(len: usize, limit: usize) -> Result<(), PrivateKeyError> {
    if len > limit {
        Err(PrivateKeyError::TooLarge { limit })
    } else {
        Ok(())
    }
}

/// Family an importer may require.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrivateKeyKind {
    /// RSA.
    Rsa,
    /// ECDSA.
    Ecdsa,
    /// X25519.
    X25519,
    /// ML-DSA.
    MlDsa,
}

/// Container and protection actually observed by the reader.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyOrigin {
    /// Plain PKCS#1.
    Pkcs1,
    /// Plain SEC 1.
    Sec1,
    /// Plain PKCS#8.
    Pkcs8,
    /// Encrypted PKCS#8. CBC provides no authentication.
    Encrypted(pbes2::CipherChoice),
}

/// An imported key together with its source.
#[derive(Debug)]
pub struct LoadedPrivateKey {
    /// Imported key.
    pub key: AnyPrivateKey,
    /// Protection and container.
    pub origin: KeyOrigin,
}

#[derive(Clone, Copy, Default)]
enum Requirement {
    #[default]
    Mixed,
    Encrypted,
    Authenticated,
}

/// Options controlling how a private key is read: the limits for an RSA key, the password used to
/// decrypt a PBES2 `EncryptedPrivateKeyInfo`, and what such an envelope may
/// ask for. Build with [`PrivateKeyReadOptions::new`] and the chained setters.
#[derive(Clone, Default)]
pub struct PrivateKeyReadOptions<'a> {
    password: Option<crate::kdf::Password<'a>>,
    budget: KeyBudget,
    requirement: Requirement,
    format: Option<PrivateFormat>,
    expected: Option<PrivateKeyKind>,
    limits: Pbes2Limits,
    rsa_sizes: crate::rsa::ModulusSizes,
}

impl<'a> PrivateKeyReadOptions<'a> {
    /// Default options: no password (plaintext keys only).
    pub fn new() -> Self {
        Self::default()
    }

    /// Limit input bytes (default 16 MiB) and DER bytes (default 8 MiB).
    /// DER input must fit both. PEM decoding checks the selected block
    /// before reserving memory. An encrypted envelope includes its headers.
    pub fn byte_limits(mut self, budget: KeyBudget) -> Self {
        self.budget = budget;
        self
    }

    /// Sets which sizes an RSA modulus may have, whatever the format of the key. Other key
    /// types ignore this setting. Defaults to [`crate::rsa::ModulusSizes::DEFAULT`].
    pub fn rsa_sizes(mut self, sizes: crate::rsa::ModulusSizes) -> Self {
        self.rsa_sizes = sizes;
        self
    }

    /// Sets the password used to decrypt an encrypted PKCS#8 key. Ignored for a
    /// plaintext key.
    pub fn password(mut self, password: crate::kdf::Password<'a>) -> Self {
        self.password = Some(password);
        self
    }

    /// Require a password-protected envelope, permitting CBC if the limits allow it.
    pub fn encrypted(password: crate::kdf::Password<'a>) -> Self {
        Self {
            requirement: Requirement::Encrypted,
            ..Self::new().password(password)
        }
    }

    /// Require a successfully authenticated GCM envelope. Changing the limits
    /// cannot re-enable CBC on this reader.
    pub fn authenticated(password: crate::kdf::Password<'a>) -> Self {
        Self {
            requirement: Requirement::Authenticated,
            ..Self::new().password(password)
        }
    }

    /// Restrict the family in either DER or PEM input.
    pub fn expected(mut self, kind: PrivateKeyKind) -> Self {
        self.expected = Some(kind);
        self
    }

    /// Sets what an encrypted key may ask for, in place of
    /// [`Pbes2Limits::DEFAULT`]: more iterations, say, or no CBC, which whoever
    /// opens envelopes of others should refuse (see
    /// [`pbes2`]). A plaintext key is
    /// read all the same, so this does not insist on encryption.
    pub fn limits(mut self, limits: Pbes2Limits) -> Self {
        self.limits = limits;
        self
    }
}

/// A concrete private key supported by the shared reader.
pub trait PrivateKeyType: sealed::Key {}
mod sealed {
    use super::*;
    pub trait Key: Sized {
        const KIND: PrivateKeyKind;
        fn take(key: AnyPrivateKey) -> Result<Self, PrivateKeyError>;
    }
}
// Each private family gets all protection modes, typed extraction, and a
// mandatory public encoding shared with SPKI for the RFC 5958 comparison.
macro_rules! families {
    ($($kind:ident($ty:ty) $key:ident => ($public:expr, $algorithm:expr, $inner:expr);)+) => {
        impl AnyPrivateKey {
            /// Family of this key.
            pub fn kind(&self) -> PrivateKeyKind {
                match self { $(Self::$kind(_) => PrivateKeyKind::$kind,)+ }
            }

            /// Public half, without certificate restrictions.
            pub fn public_key(&self) -> super::AnyPublicKey {
                match self { $(Self::$kind($key) => super::AnyPublicKey::$kind($public),)+ }
            }

            /// Encodes an unencrypted PKCS#8 key.
            pub fn to_pkcs8_der(&self) -> SecretBytes {
                match self { $(Self::$kind(k) => k.to_pkcs8_der(),)+ }
            }
        }

        $(
            impl PrivateKeyType for $ty {}
            impl sealed::Key for $ty {
                const KIND: PrivateKeyKind = PrivateKeyKind::$kind;

                fn take(key: AnyPrivateKey) -> Result<Self, PrivateKeyError> {
                    match key {
                        AnyPrivateKey::$kind(k) => Ok(k),
                        _ => Err(PrivateKeyError::WrongKind),
                    }
                }
            }

            impl $ty {
                /// Encodes an unencrypted PKCS#8 key.
                pub fn to_pkcs8_der(&self) -> SecretBytes {
                    let $key = self;
                    super::pkcs8::encode(&$algorithm, &$inner)
                }
            }
            super::pkcs8::pkcs8_writers!($ty);
        )+
    }
}

families! {
    Rsa(RsaPrivateKey) k => (k.public_key().clone(), Fixed::Rsa.fixed(), k.pkcs1_element());
    Ecdsa(EcdsaPrivateKey) k => (k.public_key(), Codec::ec(k.curve()), k.sec1_element());
    X25519(X25519PrivateKey) k => (
        k.public_key(), Fixed::X25519.fixed(), SecretWriter::tlv(tag::Tag::OCTET_STRING, k.as_bytes())
    );
    MlDsa(mldsa::MlDsaPrivateKey) k => (
        k.public_key().clone(), Fixed::MlDsa(k.parameter_set()).fixed(),
        match k.seed() {
            Some(seed) => SecretWriter::tlv(tag::Tag::primitive::<0>(), seed),
            None => SecretWriter::tlv(tag::Tag::OCTET_STRING, k.expanded_bytes()),
        }
    );
}

impl RsaPrivateKey {
    /// Writes a traditional RSA PRIVATE KEY document.
    pub fn to_pkcs1_pem(&self) -> crate::SecretPem {
        crate::der::pem_encode_secret(PrivateFormat::Pkcs1.label(), &self.to_pkcs1_der())
    }
}
impl EcdsaPrivateKey {
    /// Writes a traditional EC PRIVATE KEY document.
    pub fn to_sec1_pem(&self) -> crate::SecretPem {
        crate::der::pem_encode_secret(PrivateFormat::Sec1.label(), &self.to_sec1_der())
    }
}

// RFC 9881 permits a seed, an expanded key or a consistent pair.
fn ml_dsa(
    set: mldsa::ParameterSet,
    mut inner: Reader<'_>,
) -> Result<mldsa::MlDsaPrivateKey, PrivateKeyError> {
    let seed = |bytes: &[u8]| -> Result<_, mldsa::Error> {
        let seed = bytes.try_into().map_err(|_| mldsa::Error::InvalidKey {
            set,
            form: mldsa::KeyForm::Seed,
            fault: mldsa::ImportFault::Length,
        })?;
        Ok(mldsa::MlDsaPrivateKey::from_seed(set, seed))
    };
    let start = inner.position();
    let (kind, value) = inner.read_element()?.parts();
    let position = inner.position() - value.len();
    inner.finish()?;
    Ok(match kind {
        t if t == tag::context_primitive::<0>() => seed(value)?,
        tag::OCTET_STRING => mldsa::MlDsaPrivateKey::from_expanded_bytes(set, value)?,
        tag::SEQUENCE => {
            let mut pair = Reader::at(value, position, true);
            let short = pair.read_octet_string()?;
            let expanded = pair.read_octet_string()?;
            pair.finish()?;
            let key = seed(short)?;
            key.check_expanded(expanded)?;
            key
        }
        _ => {
            return Err(crate::der::Error::At {
                position: start,
                expected: None,
                fault: crate::der::Fault::MlDsaForm,
            }
            .into());
        }
    })
}

#[derive(Clone, Copy)]
enum Envelope<'a> {
    Plain(&'a [u8]),
    Encrypted(&'a [u8]),
}

impl PrivateKeyReadOptions<'_> {
    fn permit_plain(&self) -> Result<(), PrivateKeyError> {
        if matches!(self.requirement, Requirement::Mixed) {
            Ok(())
        } else {
            Err(PrivateKeyError::EncryptionRequired)
        }
    }

    fn check_kind(&self, kind: PrivateKeyKind) -> Result<(), PrivateKeyError> {
        if self.expected.is_some_and(|expected| kind != expected) {
            return Err(PrivateKeyError::WrongKind);
        }
        Ok(())
    }
    /// Restrict PEM input to one label. DER input always expects PKCS#8.
    pub fn pem_format(mut self, format: PrivateFormat) -> Self {
        self.format = Some(format);
        self
    }
    /// Read PKCS#8 as a concrete key, checking the family before its parameters.
    pub fn read_der_as<K: PrivateKeyType>(&self, der: &[u8]) -> Result<K, PrivateKeyError> {
        self.check_kind(K::KIND)?;
        K::take(self.clone().expected(K::KIND).read_der(der)?.key)
    }
    /// Read the sole private key in a PEM bundle as a concrete key.
    pub fn read_pem_as<K: PrivateKeyType>(&self, pem: &str) -> Result<K, PrivateKeyError> {
        self.check_kind(K::KIND)?;
        K::take(self.clone().expected(K::KIND).read_pem(pem)?.key)
    }
    fn import(
        &self,
        info: &PrivateKeyInfo<'_>,
        origin: KeyOrigin,
    ) -> Result<LoadedPrivateKey, PrivateKeyError> {
        let algorithm = info.algorithm();
        let unsupported = if self.expected.is_some() {
            PrivateKeyError::WrongKind
        } else {
            PrivateKeyError::UnsupportedAlgorithm
        };
        let codec = Codec::of(algorithm.oid()).ok_or(unsupported)?;
        self.check_kind(codec.private().ok_or(unsupported)?)?;
        if let Codec::Fixed(fixed) = codec {
            fixed.check_fixed(algorithm)?;
        }
        let bytes = info.inner();
        let key = match codec {
            Codec::RsaPss => return Err(unsupported),
            Codec::Fixed(Fixed::Rsa) => {
                AnyPrivateKey::Rsa(RsaPrivateKey::read_pkcs1(bytes, self.rsa_sizes)?)
            }
            Codec::Ec => {
                let curve = crate::ec::CurveId::read_parameters(
                    crate::ec::EcParameterFormat::NamedOrExplicit,
                    algorithm.parameters(),
                )?;
                AnyPrivateKey::Ecdsa(EcdsaPrivateKey::parse_sec1(bytes, Some(curve))?)
            }
            Codec::Fixed(Fixed::MlDsa(set)) => AnyPrivateKey::MlDsa(ml_dsa(set, bytes)?),
            Codec::Fixed(Fixed::X25519) => {
                let mut inner = bytes;
                let scalar = inner
                    .read_octet_string()?
                    .try_into()
                    .map_err(|_| PrivateKeyError::X25519Length)?;
                inner.finish()?;
                AnyPrivateKey::X25519(X25519PrivateKey::from_bytes(scalar))
            }
        };
        info.bind(key, origin)
    }
    fn load(&self, envelope: Envelope<'_>) -> Result<LoadedPrivateKey, PrivateKeyError> {
        match envelope {
            Envelope::Plain(der) => {
                self.permit_plain()?;
                self.import(&PrivateKeyInfo::parse(der)?, KeyOrigin::Pkcs8)
            }
            Envelope::Encrypted(der) => {
                let password = self.password.ok_or(PrivateKeyError::PasswordRequired)?;
                let limits = if matches!(self.requirement, Requirement::Authenticated) {
                    self.limits.gcm_only()
                } else {
                    self.limits
                };
                pbes2::decrypt_private_key(der, password, &limits, |info, cipher| {
                    // A location in decrypted material has no counterpart in the input.
                    self.import(info, KeyOrigin::Encrypted(cipher))
                        .map_err(|error| match error {
                            PrivateKeyError::Der(crate::der::Error::At { .. }) => {
                                PrivateKeyError::Der(crate::der::Error::Malformed)
                            }
                            other => other,
                        })
                })
                .map_err(PrivateKeyError::Decryption)?
            }
        }
    }

    /// Parses a PKCS#8 private key from DER and reports the protection that it was
    /// under. Handles both plaintext `PrivateKeyInfo` and PBES2
    /// `EncryptedPrivateKeyInfo` - the latter requires
    /// [`password`](PrivateKeyReadOptions::password) (else
    /// [`PrivateKeyError::PasswordRequired`]); a plaintext key ignores any supplied
    /// password.
    ///
    /// What attributes in the structure say, such as a key usage or a certificate, is
    /// neither heeded nor kept (see [`keys::pkcs8`](crate::keys::pkcs8)).
    ///
    /// Encrypted input is PBES2 (PBKDF2 with HMAC-SHA-256 or HMAC-SHA-512, and
    /// AES-256 in CBC or GCM mode) within the
    /// [`limits`](PrivateKeyReadOptions::limits), by default those that admit what
    /// `openssl pkcs8 -topk8` writes.
    /// Anything else in its place is [`PrivateKeyError::Decryption`] with the cause: a
    /// wrong password, which cannot be told from a damaged file, or an iteration
    /// count outside the limits. In CBC mode a changed file can also be read as another
    /// key, since nothing authenticates it (see [`pbes2`]).
    pub fn read_der(&self, der: &[u8]) -> Result<LoadedPrivateKey, PrivateKeyError> {
        check_size(der.len(), self.budget.input.min(self.budget.decoded))?;
        self.load(classify(der)?)
    }

    /// Reads the private key in a PEM text, whatever it is: PKCS#8, encrypted or not, SEC 1
    /// (`EC PRIVATE KEY`) or PKCS#1 (`RSA PRIVATE KEY`).
    ///
    /// Certificates, EC parameters and whatever else is no private key are passed over, and the
    /// parameters are not used. More than one block with the label of a private key is an error,
    /// also if one of them is damaged or in a format that is not read here: which one is meant
    /// is not for this function to say. [`pem_blocks`](crate::der::pem_blocks) says what counts as
    /// a block.
    ///
    /// For PKCS#8 the label must agree with the body, and the rest is as in
    /// [`read_der`](Self::read_der). The traditional encryption of OpenSSL is not
    /// read.
    pub fn read_pem(&self, pem: &str) -> Result<LoadedPrivateKey, PrivateKeyError> {
        check_size(pem.len(), self.budget.input)?;
        let der_error = crate::der::Error::from;
        let block = only_private_key(pem).map_err(der_error)?;

        check_size(block.decoded_len().map_err(der_error)?, self.budget.decoded)?;
        let der = block.decode_secret().map_err(der_error)?;
        if self.format.is_some_and(|format| format != block.format) {
            return Err(der_error(block.unwanted()).into());
        }
        match block.format {
            PrivateFormat::Sec1 => {
                self.permit_plain()?;
                self.check_kind(PrivateKeyKind::Ecdsa)?;
                let key = EcdsaPrivateKey::from_sec1_der(&der)?;
                Ok(LoadedPrivateKey {
                    key: AnyPrivateKey::Ecdsa(key),
                    origin: KeyOrigin::Sec1,
                })
            }
            PrivateFormat::Pkcs1 => {
                self.permit_plain()?;
                self.check_kind(PrivateKeyKind::Rsa)?;
                let key = RsaPrivateKey::from_pkcs1_der_with_sizes(&der, self.rsa_sizes)?;
                Ok(LoadedPrivateKey {
                    key: AnyPrivateKey::Rsa(key),
                    origin: KeyOrigin::Pkcs1,
                })
            }
            format => {
                let envelope = classify(&der)?;
                if matches!(envelope, Envelope::Encrypted(_))
                    != (format == PrivateFormat::Encrypted)
                {
                    return Err(PrivateKeyError::PemLabelMismatch);
                }
                self.load(envelope)
            }
        }
    }
}

crate::keys::pkcs8::pkcs8_writers!(AnyPrivateKey);

/// Distinguishes a plaintext `PrivateKeyInfo` (first inner element is the
/// version `INTEGER`) from an `EncryptedPrivateKeyInfo` (first inner element is
/// the PBES2 `AlgorithmIdentifier` `SEQUENCE`).
fn classify(der: &[u8]) -> Result<Envelope<'_>, PrivateKeyError> {
    let seq = Reader::key(der).into_sequence()?;
    match seq.peek_tag() {
        Some(tag::INTEGER) => Ok(Envelope::Plain(der)),
        Some(tag::SEQUENCE) => Ok(Envelope::Encrypted(der)),
        _ => Err(PrivateKeyError::Pkcs8FirstTag {
            position: seq.position(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::der::PemLabel;
    use crate::ec::CurveId;
    use crate::hash::Sha256;
    use crate::keys::pbes2::CipherChoice;
    use crate::test_util::FixtureDrbg;
    use alloc::vec::Vec;

    fn rng(seed: &[u8]) -> FixtureDrbg<Sha256> {
        crate::test_util::drbg(seed, b"nonce")
    }

    #[test]
    fn dispatch_ecdsa() {
        let mut r = rng(b"any-ec");
        let sk = EcdsaPrivateKey::try_generate(CurveId::P256, &mut r).unwrap();
        let der = sk.to_pkcs8_der();
        match PrivateKeyReadOptions::new().read_der(&der).unwrap().key {
            AnyPrivateKey::Ecdsa(k) => {
                assert_eq!(k.public_key().to_sec1(), sk.public_key().to_sec1());
            }
            other => panic!("wrong variant: {other:?}"),
        }
        // PEM path too.
        let pem = sk.to_pkcs8_pem();
        assert!(matches!(
            PrivateKeyReadOptions::new().read_pem(&pem).unwrap().key,
            AnyPrivateKey::Ecdsa(_)
        ));
    }

    #[test]
    fn pkcs8_pem_uses_the_encapsulation_label() {
        use crate::der::pem_encode;
        let key = X25519PrivateKey::from_bytes(&[42; 32]);
        let plain = key.to_pkcs8_pem();
        let parse = |s: &str| {
            PrivateKeyReadOptions::new()
                .read_pem(s)
                .map(|loaded| loaded.key)
        };
        let commented = ["Convert to ENCRYPTED PRIVATE KEY after import.\n", &plain].concat();
        assert!(matches!(parse(&commented), Ok(AnyPrivateKey::X25519(_))));
        let mislabeled = pem_encode(
            crate::der::PemLabel::EncryptedPrivateKey,
            &key.to_pkcs8_der(),
        );
        assert_eq!(
            parse(&mislabeled).unwrap_err(),
            PrivateKeyError::PemLabelMismatch
        );
        // The label is checked before asking for a password or reading the algorithm.
        let envelope = pem_encode(crate::der::PemLabel::PrivateKey, &[0x30, 2, 0x30, 0]);
        assert_eq!(
            parse(&envelope).unwrap_err(),
            PrivateKeyError::PemLabelMismatch
        );
        assert!(parse(&[&plain, &mislabeled[..]].concat()).is_err());
    }

    #[test]
    fn pkcs8_needs_a_first_tag_before_the_label_can_be_checked() {
        for der in [&[0x30, 0][..], &[0x30, 2, 5, 0]] {
            let pem = crate::der::pem_encode(crate::der::PemLabel::PrivateKey, der);
            for result in [
                PrivateKeyReadOptions::new()
                    .read_der(der)
                    .map(|loaded| loaded.key),
                PrivateKeyReadOptions::new()
                    .read_pem(&pem)
                    .map(|loaded| loaded.key),
            ] {
                assert_eq!(
                    result.unwrap_err(),
                    PrivateKeyError::Pkcs8FirstTag { position: 2 }
                );
            }
        }
    }

    #[test]
    fn budgets_precede_parsing_and_decryption() {
        let pem = crate::der::pem_encode(PemLabel::EncryptedPrivateKey, &[1, 2, 3]);
        let options = || {
            PrivateKeyReadOptions::new().byte_limits(KeyBudget {
                input: pem.len(),
                decoded: 2,
            })
        };
        assert_eq!(
            options().read_pem(&pem).unwrap_err(),
            PrivateKeyError::TooLarge { limit: 2 }
        );
        assert_eq!(
            options().read_der(&[1, 2, 3]).unwrap_err(),
            PrivateKeyError::TooLarge { limit: 2 }
        );
        let short = options().byte_limits(KeyBudget {
            input: 1,
            decoded: 100,
        });
        assert_eq!(
            short.read_pem(&pem).unwrap_err(),
            PrivateKeyError::TooLarge { limit: 1 }
        );
    }

    /// Whatever private key it is, and only if there is one.
    #[test]
    fn a_text_gives_its_only_private_key() {
        use crate::der::{Error as DerError, PemError, pem_encode};
        let read = |pem: &str| {
            PrivateKeyReadOptions::new()
                .read_pem(pem)
                .map(|loaded| loaded.key)
        };
        let ec = EcdsaPrivateKey::try_generate(CurveId::P256, &mut rng(b"any-pem")).unwrap();
        let rsa = crate::test_util::rsa_test_key_a();
        let pems = [
            ec.to_sec1_pem(),
            ec.to_pkcs8_pem(),
            rsa.to_pkcs1_pem(),
            rsa.to_pkcs8_pem(),
        ];
        let beside = pem_encode(crate::der::PemLabel::EcParameters, &[5, 0])
            + &pem_encode(crate::der::PemLabel::Certificate, &[5, 0]);
        let several = Some(PrivateKeyError::Der(PemError::Several.into()));
        for (i, pem) in pems.iter().enumerate() {
            let key = read(&[&beside, &**pem].concat()).unwrap();
            assert_eq!(matches!(key, AnyPrivateKey::Ecdsa(_)), i < 2);
            assert_eq!(
                *key.to_pkcs8_der(),
                *read(&pems[i | 1]).unwrap().to_pkcs8_der()
            );
            for other in &pems {
                assert_eq!(read(&[&**pem, &**other].concat()).err(), several);
            }
            // One that is not read here counts too.
            let foreign = pem_encode(
                crate::der::CheckedPemLabel::try_from("DSA PRIVATE KEY").unwrap(),
                &[5, 0],
            );
            assert_eq!(read(&[&**pem, &foreign].concat()).err(), several);
        }

        let strict = crate::rsa::ModulusSizes::DEFAULT.at_least(4096).unwrap();
        let opts = PrivateKeyReadOptions::new().rsa_sizes(strict);
        let refused = opts.read_pem(&pems[2]).err();
        assert!(matches!(refused, Some(PrivateKeyError::Rsa(_))));
        // P-224 is no curve of this crate.
        let curve =
            crate::der::encode_context::<0>(&crate::der::encode_oid(crate::oid!(1, 3, 132, 0, 33)));
        let fields = [
            crate::der::encode_integer(&[1]),
            crate::der::encode_octet_string(&[1; 28]),
            curve,
        ];
        let p224 = pem_encode(
            crate::der::PemLabel::EcPrivateKey,
            &crate::der::encode_sequence(&fields.concat()),
        );
        assert_eq!(
            read(&p224).err(),
            Some(PrivateKeyError::UnsupportedAlgorithm)
        );

        let traditional = "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n\
                           DEK-Info: AES-256-CBC,00\n\nAAAA\n-----END RSA PRIVATE KEY-----\n";
        let other = |found| PemError::OtherLabel { found };
        for (pem, expected) in [
            ("secret", PemError::NoBlock),
            (traditional, PemError::Headers),
            (&beside, other(Some(PemLabel::EcParameters))),
            (
                &pem_encode(crate::der::PemLabel::OpensshPrivateKey, b"openssh"),
                other(Some(PemLabel::OpensshPrivateKey)),
            ),
            (
                &pem_encode(
                    crate::der::CheckedPemLabel::try_from("DSA PRIVATE KEY").unwrap(),
                    &[5, 0],
                ),
                other(None),
            ),
        ] {
            let expected = PrivateKeyError::Der(DerError::Pem(expected));
            assert_eq!(read(pem).err(), Some(expected), "{pem}");
        }
    }

    #[test]
    fn unsupported_encryption_algorithm_is_reported() {
        use crate::der::{encode_octet_string, encode_oid, encode_sequence};
        let alg = encode_sequence(&encode_oid(crate::oid!(1, 2, 840, 113549, 1, 5, 3)));
        let envelope = encode_sequence(&[alg, encode_octet_string(&[0; 16])].concat());
        assert!(matches!(
            PrivateKeyReadOptions::new()
                .password(crate::kdf::Password(b"pw"))
                .read_der(&envelope)
                .map(|loaded| loaded.key),
            Err(PrivateKeyError::Decryption(pbes2::Error::UnsupportedScheme))
        ));
    }

    #[test]
    fn dispatch_rsa() {
        let key = crate::test_util::rsa_test_key_a();
        let der = key.to_pkcs8_der();
        let strict = crate::rsa::ModulusSizes::DEFAULT.at_least(4096).unwrap();
        let opts = PrivateKeyReadOptions::new().rsa_sizes(strict);
        assert!(opts.read_der(&der).is_err());
        let params = pbes2::test_params(CipherChoice::Aes256Gcm);
        let pem = key
            .to_pkcs8_pem_encrypted(
                crate::kdf::Password(b"pw"),
                &params,
                &mut rng(b"rsa-policy"),
            )
            .unwrap();
        assert!(
            opts.password(crate::kdf::Password(b"pw"))
                .read_pem(&pem)
                .is_err()
        );
        let encrypted = key
            .to_pkcs8_der_encrypted(
                crate::kdf::Password(b"pw"),
                &params,
                &mut rng(b"rsa-policy-der"),
            )
            .unwrap();
        let default = crate::rsa::ModulusSizes::DEFAULT;
        let read = |sizes| {
            crate::keys::PrivateKeyReadOptions::encrypted(crate::kdf::Password(b"pw"))
                .rsa_sizes(sizes)
                .read_der_as::<RsaPrivateKey>(&encrypted)
        };
        assert!(read(strict).is_err() && read(default).is_ok());
        let public = key.public_key().to_pkcs1_pem();
        let read = |sizes| crate::rsa::RsaPublicKey::from_pkcs1_pem_with_sizes(&public, sizes);
        assert!(read(strict).is_err() && read(default).is_ok());
        let defaults = PrivateKeyReadOptions::new().password(crate::kdf::Password(b"pw"));
        assert!(defaults.read_pem(&pem).is_ok());
        assert!(matches!(
            PrivateKeyReadOptions::new().read_der(&der).unwrap().key,
            AnyPrivateKey::Rsa(_)
        ));
    }

    #[test]
    fn encrypted_roundtrip_and_password_errors() {
        let mut r = rng(b"any-enc");
        let sk = EcdsaPrivateKey::try_generate(CurveId::P256, &mut r).unwrap();
        let params = pbes2::test_params(CipherChoice::Aes256Gcm);
        let pem = sk
            .to_pkcs8_pem_encrypted(crate::kdf::Password(b"swordfish"), &params, &mut r)
            .unwrap();

        // Correct password decrypts and dispatches.
        let opts = PrivateKeyReadOptions::new().password(crate::kdf::Password(b"swordfish"));
        assert!(matches!(
            opts.read_pem(&pem).unwrap().key,
            AnyPrivateKey::Ecdsa(_)
        ));
        // Missing password is reported distinctly.
        assert!(matches!(
            PrivateKeyReadOptions::new()
                .read_pem(&pem)
                .map(|loaded| loaded.key),
            Err(PrivateKeyError::PasswordRequired)
        ));
        // Wrong password fails to decrypt.
        assert!(matches!(
            PrivateKeyReadOptions::new()
                .password(crate::kdf::Password(b"wrong"))
                .read_pem(&pem)
                .map(|loaded| loaded.key),
            Err(PrivateKeyError::Decryption(
                crate::keys::pbes2::Error::Decryption
            ))
        ));
    }

    /// Each fault asks for something else of whoever has the file, and what is
    /// inside of a CBC envelope never says that its padding was right.
    #[test]
    fn a_refused_envelope_says_why() {
        use crate::der::{encode_octet_string, encode_oid, encode_sequence};
        let mut r = rng(b"refused-envelope");
        let read = |der: &[u8]| {
            PrivateKeyReadOptions::new()
                .password(crate::kdf::Password(b"p"))
                .read_der(der)
                .map(|loaded| loaded.key)
        };
        for cipher in [CipherChoice::Aes256Cbc, CipherChoice::Aes256Gcm] {
            let params = pbes2::test_params(cipher);
            // It decrypts, and there is no key in it.
            let envelope = pbes2::encrypt(
                pbes2::Plaintext(b"not a key"),
                crate::kdf::Password(b"p"),
                &params,
                &mut r,
            )
            .unwrap();
            assert!(matches!(
                read(&envelope),
                Err(PrivateKeyError::Decryption(pbes2::Error::Decryption))
            ));
        }

        // Fewer iterations than anybody should use.
        let sequence = |parts: &[Vec<u8>]| encode_sequence(&parts.concat());
        let (envelope, expected) = pbes2::weak_iteration_envelope();
        let error = read(&envelope).unwrap_err();
        let cause = core::error::Error::source(&error)
            .and_then(|cause| cause.downcast_ref::<pbes2::Error>());
        assert_eq!(cause, Some(&expected));
        assert_eq!(error, PrivateKeyError::Decryption(expected));
        let truncated = sequence(&[
            sequence(&[encode_oid(algorithm_oid::PBES2)]),
            encode_octet_string(&[]),
        ]);
        assert!(matches!(
            read(&truncated),
            Err(PrivateKeyError::Decryption(pbes2::Error::Der(
                crate::der::Error::At {
                    position: 15,
                    expected: Some(tag::SEQUENCE),
                    fault: crate::der::Fault::Truncated
                }
            )))
        ));
    }

    /// OpenSSL 3.x interop: load the
    /// plaintext and PBES2 (PBKDF2-SHA256/AES-256-CBC) P-256 keys through the
    /// generic entry point.
    #[test]
    fn openssl_interop() {
        const PLAIN: &str = "-----BEGIN PRIVATE KEY-----\n\
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgPWfLPOd/TFwWJTCr\n\
E5f4wo4KaaIPIAZWZMFAqEMjTfKhRANCAAQ2q5yE2IGZsOoMACF7A+349UNU4/bo\n\
HCwXnzad7AT3M3i/cpHzz4hQ5SamPVsiQHh79RPMIhptanrHl+IqHnZW\n\
-----END PRIVATE KEY-----\n";
        const ENC: &str = "-----BEGIN ENCRYPTED PRIVATE KEY-----\n\
MIH1MGAGCSqGSIb3DQEFDTBTMDIGCSqGSIb3DQEFDDAlBBCY+UTuXFns/MwLo3Ki\n\
xoqQAgMBhqAwDAYIKoZIhvcNAgkFADAdBglghkgBZQMEASoEED21Z94FK0DiNUk7\n\
kyKSLr4EgZBQ3Gv8EdxHAbYJW4EQErkkR2BQcDXl94uMRcxb9grTUueECvaCoOJ\n\
FN7ev05ViuIhHs4Nf8urHf8E9mS7xW18RnHM0LqbtkLBpFgOCM7v0JXWsyacSGg\n\
E2aHEj9+RUM5NRAvRB/ggKn1BUHMrJ1RRFpTJHBmL+XV9GJ8KiIeIyiCcogoils\n\
x2dqVh/sT12MnE=\n\
-----END ENCRYPTED PRIVATE KEY-----\n";
        let a = PrivateKeyReadOptions::new().read_pem(PLAIN).unwrap().key;
        let b = PrivateKeyReadOptions::new()
            .password(crate::kdf::Password(b"swordfish"))
            .read_pem(ENC)
            .unwrap()
            .key;
        // The same key as `openssl pkcs8 -topk8` writes it by itself: PBKDF2
        // with 2048 iterations, and CBC.
        const DEFAULT: &str = include_str!("../../testdata/p256_pkcs8_openssl_default.pem");
        let opts = || PrivateKeyReadOptions::new().password(crate::kdf::Password(b"swordfish"));
        let der = crate::der::pem_decode_secret(DEFAULT, crate::der::PemLabel::EncryptedPrivateKey)
            .unwrap();
        let c = opts().read_pem(DEFAULT).unwrap().key;
        let d = opts().read_der(&der).unwrap().key;
        let point = |key: &AnyPrivateKey| match key {
            AnyPrivateKey::Ecdsa(ec) => {
                assert_eq!(ec.curve(), CurveId::P256);
                ec.public_key().to_sec1()
            }
            other => panic!("expected ECDSA, got {other:?}"),
        };
        for k in [b, c, d] {
            assert_eq!(point(&k), point(&a));
        }

        // Whoever wants better files says so.
        let strict = Pbes2Limits::new(
            8,
            10_000..=10_000_000,
            crate::keys::pbes2::CipherPolicy::GcmAndCbc,
        )
        .unwrap();
        assert!(matches!(
            opts()
                .limits(strict)
                .read_der(&der)
                .map(|loaded| loaded.key),
            Err(PrivateKeyError::Decryption(pbes2::Error::Parameters(
                pbes2::ParameterError::IterationsOutOfRange {
                    iterations: 2048,
                    min: 10_000,
                    ..
                }
            )))
        ));
        let gcm_only = Pbes2Limits::DEFAULT.gcm_only();
        for (pem, expected) in [(DEFAULT, false), (PLAIN, true)] {
            let read = opts()
                .limits(gcm_only)
                .read_pem(pem)
                .map(|loaded| loaded.key);
            assert_eq!(read.is_ok(), expected);
        }
    }

    #[test]
    fn unsupported_algorithm_is_reported() {
        // PKCS#8 with a bogus privateKeyAlgorithm OID (1.2.3): version INTEGER 0,
        // algid SEQUENCE { OID 1.2.3 }, empty privateKey OCTET STRING.
        let der: &[u8] = &[
            0x30, 0x0b, // SEQUENCE (11 content bytes)
            0x02, 0x01, 0x00, // version 0
            0x30, 0x04, 0x06, 0x02, 0x2a, 0x03, // SEQUENCE { OID 1.2.3 }
            0x04, 0x00, // privateKey OCTET STRING (empty)
        ];
        assert!(matches!(
            PrivateKeyReadOptions::new()
                .read_der(der)
                .map(|loaded| loaded.key),
            Err(PrivateKeyError::UnsupportedAlgorithm)
        ));
        // A well-formed Ed25519 key is one of them.
        let ed25519 = crate::keys::pkcs8::encode(
            &crate::der::Encoded::algorithm(
                algorithm_oid::ID_ED25519,
                crate::der::Parameters::Absent,
            ),
            &SecretWriter::tlv(tag::Tag::OCTET_STRING, &[7; 32]),
        );
        assert!(matches!(
            PrivateKeyReadOptions::new()
                .read_der(&ed25519)
                .map(|loaded| loaded.key),
            Err(PrivateKeyError::UnsupportedAlgorithm)
        ));
    }

    /// RFC 5958 §2: only v1 (0) and v2 (1) exist, and v1 has no public key. A
    /// structure that is broken in this respect is refused before the
    /// algorithm is even looked at; a sound one trips on the bogus OID.
    #[test]
    fn the_version_comes_before_the_algorithm() {
        let read = |v: u8, public: &[u8]| {
            let head = [
                0x02, 0x01, v, // version
                0x30, 0x04, 0x06, 0x02, 0x2a, 0x03, // SEQUENCE { OID 1.2.3 }
                0x04, 0x00, // privateKey OCTET STRING (empty)
            ];
            let der = crate::der::encode_sequence(&[&head[..], public].concat());
            PrivateKeyReadOptions::new().read_der(&der).err()
        };
        let public = [0x81, 0x01, 0x00];
        for (v, public) in [(0, &[][..]), (1, &public), (1, &[])] {
            assert_eq!(read(v, public), Some(PrivateKeyError::UnsupportedAlgorithm));
        }
        for (v, public, cause) in [
            (0, &public[..], crate::der::Error::trailing(13)),
            (
                1,
                &public[..1],
                crate::der::Error::invalid(13, 0x81, crate::der::Fault::Truncated),
            ),
            (
                2,
                &public,
                crate::der::Error::invalid(2, tag::INTEGER, crate::der::Fault::Pkcs8Version),
            ),
            (
                0x7f,
                &[],
                crate::der::Error::invalid(2, tag::INTEGER, crate::der::Fault::Pkcs8Version),
            ),
        ] {
            assert_eq!(read(v, public), Some(PrivateKeyError::Der(cause)), "{v}");
        }
    }
}
