//! RFC 8018 §6.2 - PBES2 (Password-Based Encryption Scheme 2).
//!
//! Wraps PKCS#8 unencrypted private keys (RFC 5958 §2) with a
//! password-derived AEAD or CBC-AES envelope (RFC 5958 §3). Used by
//! every modern `openssl pkcs8` / `openssl rsa -aes256` invocation.
//!
//! The outer DER is:
//!
//! ```text
//! EncryptedPrivateKeyInfo ::= SEQUENCE {
//!     encryptionAlgorithm  AlgorithmIdentifier,  -- id-PBES2 + PBES2-params
//!     encryptedData        OCTET STRING          -- ciphertext over PKCS#8
//! }
//! ```
//!
//! [`encrypt`] and [`decrypt`] and their variants go by octets. Every type of
//! private key has `to_pkcs8_der_encrypted` and `to_pkcs8_pem_encrypted` on top
//! of them, and [`AnyPrivateKey`](crate::keys::AnyPrivateKey) reads what they write.
//!
//! # CBC envelopes and padding oracles
//!
//! The RFC 8018 `aes256-CBC-PAD` scheme carries no integrity tag, so
//! [`decrypt`] of an attacker-supplied envelope under a fixed password is
//! inherently a padding-oracle surface: the PKCS#7 padding check itself is
//! constant-time and every failure maps to the one [`Error::Decryption`]
//! variant, but "valid padding → `Ok`" versus "invalid padding → `Err`" is
//! still observable, and that single bit per query is all a
//! Vaudenay-style attack needs. Wrapping your own private keys, where the
//! only envelopes you ever open are ones you produced, is unaffected. A
//! service that must open envelopes it did not produce should accept only
//! GCM: [`Pbes2Limits::gcm_only`] refuses CBC envelopes as
//! [`Error::CbcDisabled`] before any key is derived.
//!
//! For the same reason an `Ok` from a CBC envelope proves nothing: see
//! [`CipherChoice::Aes256Cbc`].
#![deny(clippy::map_err_ignore)]

use crate::algorithm_oid;
use alloc::string::String;
use alloc::vec::Vec;

use crate::cipher::{Aead, AeadKey, AeadTag, Aes256, Cbc, Nonce96};
use crate::der::{
    AlgorithmIdentifier, PemLabel, Reader, algorithm_identifier, encode_integer,
    encode_octet_string, encode_sequence, pem_decode_secret, pem_encode,
};
use crate::hash::{Sha256, Sha512};
use crate::kdf::{Salt, pbkdf2_array};
use crate::rng::{CryptoRng, RngError};
use crate::zeroize::{SecretBytes, Zeroizing};
use core::num::NonZeroU32;

macro_rules! prfs {
    ($($hash:ident $oid:ident),+) => {
        /// PBKDF2 HMAC digest for a PBES2 envelope.
        #[derive(Copy, Clone, Debug, PartialEq, Eq)]
        pub enum Prf { $(#[doc = stringify!($hash)] $hash,)+ }
        impl Prf {
            fn oid(self) -> crate::der::Oid<'static> {
                match self { $(Self::$hash => algorithm_oid::$oid,)+ }
            }
            fn parse(oid: crate::der::Oid<'_>) -> Result<Self,Error> {
                match oid { $(algorithm_oid::$oid => Ok(Self::$hash),)+ _ => Err(Error::UnsupportedPrf) }
            }
            fn derive(self, password: &[u8], salt: &[u8], count: NonZeroU32, out: &mut [u8; KEY_LEN]) {
                match self { $(Self::$hash => pbkdf2_array::<$hash, KEY_LEN>(password, Salt(salt), count, out),)+ }
            }
        }
    };
}
prfs!(Sha256 HMAC_WITH_SHA256, Sha512 HMAC_WITH_SHA512);

const KEY_LEN: usize = crate::cipher::AeadAlgorithm::Aes256Gcm.key_len();

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ValidatedKdf {
    prf: Prf,
    iterations: NonZeroU32,
}

/// Choice of cipher for the outer envelope.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CipherChoice {
    /// AES-256 in CBC mode with PKCS#7 padding (RFC 8018 §A.4 aes256-CBC-PAD).
    /// Most interoperable with legacy tools, and without authentication: a wrong
    /// password or a changed envelope can decrypt to other octets without an
    /// error. A reader of private keys refuses what is no key, but it can take a
    /// changed file for another key.
    Aes256Cbc,
    /// AES-256 in GCM mode with 12-byte nonce + 16-byte tag (RFC 5084).
    /// Authenticated; recommended for new code.
    Aes256Gcm,
}

mod limits;
pub use limits::{Pbes2Limits, Pbes2Params};
/// Invalid reader bounds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidLimits;
impl core::fmt::Display for InvalidLimits {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("invalid PBES2 reader limits")
    }
}
impl core::error::Error for InvalidLimits {}

/// Bounds shared by the writer and reader.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParameterError {
    /// The PBKDF2 salt is outside the accepted range.
    SaltLength {
        /// Observed salt length.
        actual: usize,
        /// Minimum allowed length.
        min: usize,
        /// Maximum allowed length.
        max: usize,
    },
    /// The PBKDF2 iteration count lies outside the accepted range.
    IterationsOutOfRange {
        /// The count the envelope carries.
        iterations: u32,
        /// The smallest count accepted.
        min: u32,
        /// The largest count accepted.
        max: u32,
    },
}

impl core::fmt::Display for ParameterError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::SaltLength { actual, min, max } => write!(
                f,
                "PBKDF2 salt length {actual} outside the accepted {min}..={max}"
            ),
            Self::IterationsOutOfRange {
                iterations,
                min,
                max,
            } => write!(
                f,
                "PBES2 iteration count {iterations} outside the accepted {min}..={max}"
            ),
        }
    }
}

impl core::error::Error for ParameterError {}
impl From<ParameterError> for Error {
    fn from(e: ParameterError) -> Self {
        match e {
            ParameterError::SaltLength { actual, min, max } => {
                Self::SaltLength { actual, min, max }
            }
            ParameterError::IterationsOutOfRange {
                iterations,
                min,
                max,
            } => Self::IterationsOutOfRange {
                iterations,
                min,
                max,
            },
        }
    }
}
/// Failures while writing an encrypted key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EncryptError {
    /// Internal padding or parameter encoding failed.
    Encoding,
    /// Storage for the payload could not be reserved.
    Capacity,
    /// The generator could not supply the salt or initialization vector.
    Entropy(RngError),
    /// GCM could not encrypt the supplied plaintext.
    Encryption(crate::cipher::AeadLengthError),
}
impl core::fmt::Display for EncryptError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Entropy(_) => f.write_str("PBES2 could not obtain randomness"),
            Self::Encryption(_) => f.write_str("PBES2 encryption failed"),
            Self::Encoding => f.write_str("PBES2 encoding failed"),
            Self::Capacity => f.write_str("cannot reserve PBES2 payload storage"),
        }
    }
}
impl core::error::Error for EncryptError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Entropy(e) => Some(e),
            Self::Encryption(e) => Some(e),
            Self::Capacity | Self::Encoding => None,
        }
    }
}
/// Errors returned by [`decrypt`] and its variants.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// Storage for the payload could not be reserved.
    Capacity,
    /// The outer envelope or its parameters failed DER or PEM decoding.
    Der(crate::der::Error),
    /// A field has the wrong size or a value outside its supported range.
    BadEncoding,
    /// Unsupported encryption scheme.
    UnsupportedScheme,
    /// Unsupported pbes2 key derivation algorithm.
    UnsupportedKdf,
    /// Unsupported pbkdf2 pseudorandom function.
    UnsupportedPrf,
    /// Incompatible pbkdf2 key length.
    KeyLength,
    /// Unsupported pbes2 cipher.
    UnsupportedCipher,
    /// Unsupported gcm authentication tag length.
    TagLength,
    /// Cbc is disabled by the reader policy.
    CbcDisabled,
    /// Pbkdf2 iteration count exceeds 4294967295.
    IterationOverflow,
    /// The ciphertext has a length that it cannot have, its authentication
    /// failed, or its CBC padding is invalid. A reader of private keys also
    /// returns it if what came out is no `PrivateKeyInfo`. None of these is told
    /// from another, on purpose: see the module docs on padding oracles. Check
    /// the password, and the file for damage.
    Decryption,
    /// The PBKDF2 salt is outside the accepted range.
    SaltLength {
        /// Observed salt length.
        actual: usize,
        /// Minimum allowed length.
        min: usize,
        /// Maximum allowed length.
        max: usize,
    },
    /// The PBKDF2 iteration count lies outside the accepted range.
    IterationsOutOfRange {
        /// The count the envelope carries.
        iterations: u32,
        /// The smallest count accepted.
        min: u32,
        /// The largest count accepted.
        max: u32,
    },
}

impl From<crate::der::Error> for Error {
    fn from(cause: crate::der::Error) -> Self {
        Self::Der(cause)
    }
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Error::Der(_) => f.write_str("the encrypted private key cannot be read"),
            Error::Capacity => f.write_str("cannot reserve PBES2 payload storage"),
            Error::BadEncoding => f.write_str("malformed EncryptedPrivateKeyInfo"),
            Error::UnsupportedScheme => f.write_str("unsupported encryption scheme"),
            Error::UnsupportedKdf => f.write_str("unsupported PBES2 key derivation algorithm"),
            Error::UnsupportedPrf => f.write_str("unsupported PBKDF2 pseudorandom function"),
            Error::KeyLength => f.write_str("incompatible PBKDF2 key length"),
            Error::UnsupportedCipher => f.write_str("unsupported PBES2 cipher"),
            Error::TagLength => f.write_str("unsupported GCM authentication tag length"),
            Error::CbcDisabled => f.write_str("CBC is disabled by the reader policy"),
            Error::IterationOverflow => f.write_str("PBKDF2 iteration count exceeds 4294967295"),
            Error::Decryption => f.write_str("PBES2 decryption failed"),
            Error::SaltLength { actual, min, max } => write!(
                f,
                "PBKDF2 salt length {actual} outside the accepted {min}..={max}"
            ),
            Error::IterationsOutOfRange {
                iterations,
                min,
                max,
            } => write!(
                f,
                "PBES2 iteration count {iterations} outside the accepted {min}..={max}"
            ),
        }
    }
}

impl core::error::Error for Error
where
    Self: Send + Sync + 'static,
{
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Der(cause) => Some(cause),
            _ => None,
        }
    }
}

/// PEM label for `EncryptedPrivateKeyInfo` (RFC 7468 §11).
const PEM_LABEL: PemLabel = crate::keys::PrivateFormat::Encrypted.label();

fn payload(bytes: &[u8], extra: usize) -> Result<Zeroizing<Vec<u8>>, Capacity> {
    let mut buf = Zeroizing::new(Vec::new());
    buf.try_reserve_exact(bytes.len().checked_add(extra).ok_or(Capacity)?)
        .map_err(|_allocation| Capacity)?;
    buf.extend_from_slice(bytes);
    Ok(buf)
}
struct Capacity;
impl From<Capacity> for Error {
    fn from(_: Capacity) -> Self {
        Self::Capacity
    }
}
impl From<Capacity> for EncryptError {
    fn from(_: Capacity) -> Self {
        Self::Capacity
    }
}

/// Borrowed plaintext octets for encryption. No parsing is implied.
#[derive(Clone, Copy)]
pub struct Plaintext<'a>(pub &'a [u8]);

/// Password bytes, never printed.
#[derive(Clone, Copy)]
pub struct Password<'a>(pub &'a [u8]);

impl core::fmt::Debug for Password<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Password([redacted])")
    }
}

// ---- Public API ---------------------------------------------------------

/// Encrypts `pkcs8_der` with `password`. Generates random salt + IV.
/// Returns the DER-encoded `EncryptedPrivateKeyInfo`.
///
/// Checks the PBKDF2 parameters before drawing randomness or deriving a key:
/// at least [`Pbes2Params::MIN_ITERATIONS`], and otherwise what
/// [`Pbes2Limits::DEFAULT`] lets [`decrypt`] read.
pub fn encrypt(
    Plaintext(pkcs8_der): Plaintext<'_>,
    Password(password): Password<'_>,
    params: &Pbes2Params,
    rng: &mut impl CryptoRng,
) -> Result<Vec<u8>, EncryptError> {
    let kdf = params.kdf;

    // 1. Salt.
    let mut salt = alloc::vec![0u8; params.salt_len];
    rng.try_fill_bytes(&mut salt)
        .map_err(EncryptError::Entropy)?;

    // 2. Derive a 32-byte AES-256 key.
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    derive_key(password, &salt, &kdf, &mut key);

    // 3. Encrypt.
    let cipher = CipherParams::generate(params.cipher, rng).map_err(EncryptError::Entropy)?;
    let cipher_algid = cipher.encode();
    let ciphertext = match cipher {
        CipherParams::Aes256Gcm { nonce } => {
            let gcm = Aead::new(&AeadKey::aes_256_gcm(key));
            let mut buf = payload(pkcs8_der, AeadTag::LEN)?;
            let tag = gcm
                .seal(nonce, &[], &mut buf)
                .map_err(EncryptError::Encryption)?;
            buf.extend_from_slice(&tag.0);
            buf
        }
        CipherParams::Aes256Cbc { iv } => {
            let pad_len = Cbc::BLOCK_LEN - (pkcs8_der.len() % Cbc::BLOCK_LEN);
            let mut buf = payload(pkcs8_der, pad_len)?;
            // Between 1 and 16, so this does not fail.
            let pad = u8::try_from(pad_len).map_err(|_cause| EncryptError::Encoding)?;
            buf.extend(core::iter::repeat_n(pad, pad_len));
            let mut cbc = Cbc::new(Aes256::new(&key), &iv);
            drop(key);
            cbc.encrypt(&mut buf)
                .map_err(|_cause| EncryptError::Encoding)?;
            buf
        }
    };

    // 4. PBES2-params SEQUENCE.
    let pbes2_params =
        encode_sequence(&[encode_pbkdf2_algid(&salt, &params.kdf), cipher_algid].concat());

    // 5. Outer AlgorithmIdentifier.
    let outer_algid = algorithm_identifier(
        algorithm_oid::PBES2,
        crate::der::Parameters::element(&pbes2_params).map_err(|_cause| EncryptError::Encoding)?,
    );

    // 6. Final EncryptedPrivateKeyInfo.
    Ok(encode_sequence(
        &[outer_algid, encode_octet_string(&ciphertext)].concat(),
    ))
}

/// Decrypts the encrypted-PKCS#8 envelope with `password` under
/// [`Pbes2Limits::DEFAULT`]. Returns the octets that come out. Whether they are
/// a private key is for its reader to say.
///
/// From a CBC envelope, `Ok` says only that the padding was valid. A wrong
/// password or a changed envelope can give it too, with other octets than were
/// encrypted.
pub fn decrypt(encrypted_pkcs8_der: &[u8], password: Password<'_>) -> Result<SecretBytes, Error> {
    decrypt_with_limits(encrypted_pkcs8_der, password, &Pbes2Limits::DEFAULT)
}

/// Decrypts the encrypted-PKCS#8 envelope with `password`, accepting only
/// what `limits` allows. The salt length, iteration count and CBC policy
/// are checked before deriving a key. Empty salts and zero iterations are
/// always rejected, as are salts above [`Pbes2Params::MAX_SALT_LEN`].
///
/// As with [`decrypt`], what comes out is not looked at, and from a CBC envelope
/// `Ok` can come with a wrong password and other octets than were encrypted.
pub fn decrypt_with_limits(
    encrypted_pkcs8_der: &[u8],
    Password(password): Password<'_>,
    limits: &Pbes2Limits,
) -> Result<SecretBytes, Error> {
    open_envelope(encrypted_pkcs8_der, password, limits).map(|(plain, _)| plain)
}

fn open_envelope(
    encrypted_pkcs8_der: &[u8],
    password: &[u8],
    limits: &Pbes2Limits,
) -> Result<(SecretBytes, CipherChoice), Error> {
    // ---- EncryptedPrivateKeyInfo ----
    let mut outer = Reader::only_sequence(encrypted_pkcs8_der)?;
    let scheme = AlgorithmIdentifier::read(&mut outer)?;
    let ciphertext = outer.read_octet_string()?;
    outer.finish()?;
    if scheme.oid() != algorithm_oid::PBES2 {
        return Err(Error::UnsupportedScheme);
    }

    // ---- PBES2-params: SEQUENCE { kdf, cipher } ----
    let mut params = parameter_sequence(&scheme)?;
    let kdf = AlgorithmIdentifier::read(&mut params)?;
    let cipher = AlgorithmIdentifier::read(&mut params)?;
    params.finish()?;

    let (kdf, salt) = parse_kdf(&kdf, limits)?;
    let cipher = CipherParams::parse(&cipher)?;
    if matches!(cipher, CipherParams::Aes256Cbc { .. }) && !limits.allow_cbc {
        return Err(Error::CbcDisabled);
    }

    // ---- Cipher: decrypt ----
    // Check the envelope before paying for PBKDF2.
    #[expect(
        clippy::map_err_ignore,
        reason = "a wrong password and damaged ciphertext must look alike"
    )]
    match cipher {
        CipherParams::Aes256Gcm { nonce } => {
            if ciphertext.len() < AeadTag::LEN {
                return Err(Error::Decryption);
            }
            let split = ciphertext.len() - AeadTag::LEN;
            let (ct, tag) = ciphertext.split_at(split);
            let mut buf = payload(ct, 0)?;
            let tag = AeadTag(tag.try_into().map_err(|_| Error::Decryption)?);
            let mut key = Zeroizing::new([0u8; KEY_LEN]);
            derive_key(password, salt, &kdf, &mut key);
            let gcm = Aead::new(&AeadKey::aes_256_gcm(key));
            gcm.open(nonce, &[], &mut buf, &tag)
                .map_err(|_| Error::Decryption)?;
            Ok((SecretBytes::new(buf), CipherChoice::Aes256Gcm))
        }
        CipherParams::Aes256Cbc { iv } => {
            if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(Cbc::BLOCK_LEN) {
                return Err(Error::Decryption);
            }
            let mut buf = payload(ciphertext, 0)?;
            let mut key = Zeroizing::new([0u8; KEY_LEN]);
            derive_key(password, salt, &kdf, &mut key);
            let mut cbc = Cbc::new(Aes256::new(&key), &iv);
            drop(key);
            cbc.decrypt(&mut buf).map_err(|_| Error::Decryption)?;
            // Constant-time PKCS#7 padding validation, then strip the padding.
            let len = crate::cipher::pkcs7_unpad(&buf).ok_or(Error::Decryption)?;
            crate::zeroize::Zeroize::zeroize(&mut buf[len..]);
            buf.truncate(len);
            Ok((SecretBytes::new(buf), CipherChoice::Aes256Cbc))
        }
    }
}

/// [`decrypt_with_limits`] for a reader of private keys. What comes out has to
/// be a `PrivateKeyInfo`: CBC has no tag, and to tell a wrong structure from
/// wrong padding would say whether the padding was right.
#[expect(
    clippy::map_err_ignore,
    reason = "a wrong password and damaged ciphertext or plaintext must look alike"
)]
pub(super) fn decrypt_private_key<T>(
    encrypted_pkcs8_der: &[u8],
    password: &[u8],
    limits: &Pbes2Limits,
    import: impl FnOnce(&super::pkcs8::PrivateKeyInfo<'_>, CipherChoice) -> T,
) -> Result<T, Error> {
    let (plain, cipher) = open_envelope(encrypted_pkcs8_der, password, limits)?;
    let info = super::pkcs8::PrivateKeyInfo::parse(&plain).map_err(|_| Error::Decryption)?;
    // Import while the guard owns the plaintext. Only framing errors above
    // are indistinguishable from an incorrect password.
    Ok(import(&info, cipher))
}

/// PEM-wrapped variant of [`encrypt`] using the RFC 7468 §11
/// `ENCRYPTED PRIVATE KEY` label, with the same errors.
pub fn encrypt_pem(
    pkcs8_der: Plaintext<'_>,
    password: Password<'_>,
    params: &Pbes2Params,
    rng: &mut impl CryptoRng,
) -> Result<String, EncryptError> {
    Ok(pem_encode(
        PEM_LABEL,
        &encrypt(pkcs8_der, password, params, rng)?,
    ))
}

/// PEM-wrapped variant of [`decrypt`]. What comes out is not looked at here
/// either, and from a CBC envelope `Ok` can come with a wrong password and other
/// octets than were encrypted.
pub fn decrypt_pem(pem: &str, password: Password<'_>) -> Result<SecretBytes, Error> {
    decrypt_pem_with_limits(pem, password, &Pbes2Limits::DEFAULT)
}

/// Open one encrypted PEM block under caller-selected limits.
pub fn decrypt_pem_with_limits(
    pem: &str,
    password: Password<'_>,
    limits: &Pbes2Limits,
) -> Result<SecretBytes, Error> {
    // It can be a key in the open under the wrong label.
    let der = pem_decode_secret(pem, PEM_LABEL)?;
    decrypt_with_limits(&der, password, limits)
}

// ---- Internals ----------------------------------------------------------

mod wire;
use wire::*;
/// Derives the 32-byte AES-256 key from the password + salt using the
/// requested PBKDF2 variant, writing it into `out`.
///
/// An out-parameter rather than a returned array so the caller's buffer is
/// the only copy: returning `[u8; KEY_LEN]` by value would leave a second,
/// unwiped copy of the key wherever the compiler spilled the return slot.
fn derive_key(password: &[u8], salt: &[u8], kdf: &ValidatedKdf, out: &mut [u8; KEY_LEN]) {
    kdf.prf.derive(password, salt, kdf.iterations, out);
}

#[cfg(test)]
fn envelope(kdf_params: &[u8], cipher_algid: Vec<u8>, ciphertext: &[u8]) -> Vec<u8> {
    let kdf = algorithm_identifier(
        algorithm_oid::PBKDF2,
        crate::der::Parameters::element(kdf_params).expect("one encoded parameter"),
    );
    let params = encode_sequence(&[kdf, cipher_algid].concat());
    let algorithm = algorithm_identifier(
        algorithm_oid::PBES2,
        crate::der::Parameters::element(&params).expect("one encoded parameter"),
    );
    encode_sequence(&[algorithm, encode_octet_string(ciphertext)].concat())
}

#[cfg(test)]
pub(crate) fn test_params(cipher: CipherChoice) -> Pbes2Params {
    Pbes2Params::new(Prf::Sha256, Pbes2Params::MIN_ITERATIONS, cipher, 16).unwrap()
}

#[cfg(test)]
pub(crate) fn weak_iteration_envelope() -> (Vec<u8>, Error) {
    let limits = Pbes2Limits::DEFAULT;
    let iterations = limits.min_iterations - 1;
    let expected = Error::IterationsOutOfRange {
        iterations,
        min: limits.min_iterations,
        max: limits.max_iterations,
    };
    (iteration_envelope(iterations), expected)
}

#[cfg(test)]
fn iteration_envelope(iterations: u32) -> Vec<u8> {
    let prf = algorithm_identifier(
        algorithm_oid::HMAC_WITH_SHA256,
        crate::der::Parameters::Null,
    );
    let params = encode_sequence(
        &[
            encode_octet_string(&[0; 16]),
            encode_integer(&iterations.to_be_bytes()),
            prf,
        ]
        .concat(),
    );
    envelope(&params, encode_aes256_cbc_algid(&[0; 16]), &[0; 16])
}

#[cfg(test)]
mod tests;
