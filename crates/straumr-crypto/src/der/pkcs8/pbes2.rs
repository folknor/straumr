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
//! GCM: [`Pbes2Limits::allow_cbc`] set to `false` refuses CBC envelopes as
//! [`Error::UnsupportedAlgorithm`] before any key is derived.
//!
//! For the same reason an `Ok` from a CBC envelope proves nothing: see
//! [`CipherChoice::Aes256Cbc`].
#![deny(clippy::map_err_ignore)]

use crate::algorithm_oid;
use alloc::string::String;
use alloc::vec::Vec;

use crate::cipher::{AeadTag, Aes256, Cbc, Gcm, Nonce96};
use crate::der::{
    AlgorithmIdentifier, PemLabel, Reader, algorithm_identifier, algorithm_identifier_with,
    encode_integer, encode_octet_string, encode_sequence, pem_decode_secret, pem_encode,
};
use crate::hash::{Sha256, Sha512};
use crate::kdf::{Salt, pbkdf2};
use crate::rng::{CryptoRng, RngCore, RngError};
use crate::zeroize::{SecretBytes, Zeroizing};
use core::num::NonZeroU32;

/// PBKDF2 pseudorandom function and iteration count for the outer envelope.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum KdfChoice {
    /// PBKDF2 with HMAC-SHA-256, used by default in [`Pbes2Params`].
    Pbkdf2HmacSha256 {
        /// Iteration count fed to PBKDF2.
        iterations: u32,
    },
    /// PBKDF2 with HMAC-SHA-512. Use [`Pbes2Params::DEFAULT_ITERATIONS`]
    /// for the same work factor in iterations as the default envelope.
    Pbkdf2HmacSha512 {
        /// Iteration count fed to PBKDF2.
        iterations: u32,
    },
}

enum ValidatedKdf {
    Sha256(NonZeroU32),
    Sha512(NonZeroU32),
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

/// Caller-supplied envelope parameters.
#[derive(Clone, Debug)]
pub struct Pbes2Params {
    /// Choice of key-derivation function and its tuning parameters.
    pub kdf: KdfChoice,
    /// Choice of underlying cipher.
    pub cipher: CipherChoice,
    /// Salt length in bytes. RFC 8018 §A.2: 8-byte minimum, 16 is plenty.
    pub salt_len: usize,
}

impl Pbes2Params {
    /// Default iteration count for both PRFs. The default envelope uses
    /// HMAC-SHA-256, whose OWASP recommendation sets this count.
    pub const DEFAULT_ITERATIONS: u32 = 600_000;
    /// The smallest PBKDF2 iteration count that [`encrypt`] writes. Reading
    /// has a lower one, [`Pbes2Limits::min_iterations`]: a file that is there
    /// already gets no weaker by being read.
    pub const MIN_ITERATIONS: u32 = 10_000;
    /// The largest PBKDF2 salt length accepted; a longer salt buys nothing
    /// and only grows the envelope.
    pub const MAX_SALT_LEN: usize = 1024;
}

impl Default for Pbes2Params {
    fn default() -> Self {
        Self {
            kdf: KdfChoice::Pbkdf2HmacSha256 {
                iterations: Self::DEFAULT_ITERATIONS,
            },
            cipher: CipherChoice::Aes256Gcm,
            salt_len: 16,
        }
    }
}

/// PBKDF2 parameter limits and the cipher policy for reading envelopes.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Pbes2Limits {
    /// The smallest PBKDF2 salt length accepted, in bytes. Empty salts are always rejected.
    pub min_salt_len: usize,
    /// The smallest PBKDF2 iteration count accepted.
    pub min_iterations: u32,
    /// The largest PBKDF2 iteration count accepted. The count is
    /// attacker-controlled, so without a cap a crafted blob can demand ~2.1
    /// billion iterations of CPU work before anything is decrypted.
    pub max_iterations: u32,
    /// Whether unauthenticated `aes256-CBC-PAD` envelopes are opened (see
    /// the module docs on padding oracles).
    pub allow_cbc: bool,
}

impl Pbes2Limits {
    /// The limits of [`decrypt`]: an eight-byte salt floor, the iteration
    /// floor that RFC 8018 §4.2 recommends, which admits the 2048 that OpenSSL
    /// uses unless told otherwise, a ceiling an order of magnitude above
    /// [`Pbes2Params::DEFAULT_ITERATIONS`], and CBC allowed for
    /// interoperability. So few iterations hardly slow down whoever guesses at
    /// a password: raise the floor to insist on better files.
    ///
    /// [`encrypt`] writes nothing that these refuse.
    pub const DEFAULT: Self = Self {
        min_salt_len: 8,
        min_iterations: 1_000,
        max_iterations: 10_000_000,
        allow_cbc: true,
    };

    fn validate_salt_len(&self, salt_len: usize) -> Result<(), Error> {
        if salt_len < self.min_salt_len.max(1) {
            return Err(Error::WeakKdfParameters);
        }
        if salt_len > Pbes2Params::MAX_SALT_LEN {
            return Err(Error::ExcessiveKdfParameters);
        }
        Ok(())
    }

    fn validate_iterations(&self, iterations: u32) -> Result<NonZeroU32, Error> {
        let min = self.min_iterations.max(1);
        let max = self.max_iterations;
        NonZeroU32::new(iterations)
            .filter(|count| (min..=max).contains(&count.get()))
            .ok_or(Error::IterationsOutOfRange {
                iterations,
                min,
                max,
            })
    }
}

impl Default for Pbes2Limits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Errors returned by [`encrypt`] and [`decrypt`] and their variants. A reader
/// of private keys passes them on as its cause. One exception:
/// [`AnyPrivateKey`](crate::keys::AnyPrivateKey) has an `UnsupportedAlgorithm` of its own,
/// for the envelope as for the key in it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The generator could not supply the salt or initialization vector.
    Entropy(RngError),
    /// The outer envelope or its parameters failed DER or PEM decoding.
    Der(crate::der::Error),
    /// GCM could not encrypt the supplied plaintext.
    Encryption(crate::cipher::AeadLengthError),
    /// PBKDF2 could not derive the encryption key.
    Kdf(crate::kdf::Pbkdf2Error),
    /// A field has the wrong size or a value outside its supported range.
    BadEncoding,
    /// An algorithm that is not supported (e.g. PBES1, scrypt, AES-128-CBC,
    /// HMAC-SHA-1), one with a key or tag length that is not, or CBC where
    /// [`Pbes2Limits::allow_cbc`] excludes it.
    UnsupportedAlgorithm,
    /// The ciphertext has a length that it cannot have, its authentication
    /// failed, or its CBC padding is invalid. A reader of private keys also
    /// returns it if what came out is no `PrivateKeyInfo`. None of these is told
    /// from another, on purpose: see the module docs on padding oracles. Check
    /// the password, and the file for damage.
    Decryption,
    /// The PBKDF2 salt is shorter than the minimum accepted.
    WeakKdfParameters,
    /// The PBKDF2 salt exceeds [`Pbes2Params::MAX_SALT_LEN`], or the
    /// iteration count does not even fit into 32 bits.
    ExcessiveKdfParameters,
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
            Error::Entropy(_) => f.write_str("PBES2 could not obtain randomness"),
            Error::Der(_) => f.write_str("the encrypted private key cannot be read"),
            Error::Encryption(_) => f.write_str("PBES2 encryption failed"),
            Error::Kdf(_) => f.write_str("PBES2 key derivation failed"),
            Error::BadEncoding => f.write_str("malformed EncryptedPrivateKeyInfo"),
            Error::UnsupportedAlgorithm => f.write_str("unsupported PBES2 algorithm"),
            Error::Decryption => f.write_str("PBES2 decryption failed"),
            Error::WeakKdfParameters => f.write_str("PBES2 KDF parameters below safety floor"),
            Error::ExcessiveKdfParameters => {
                f.write_str("PBES2 KDF parameters above acceptance ceiling")
            }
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
            Self::Encryption(cause) => Some(cause),
            Self::Kdf(cause) => Some(cause),
            Self::Entropy(cause) => Some(cause),
            _ => None,
        }
    }
}

/// PEM label for `EncryptedPrivateKeyInfo` (RFC 7468 §11).
const PEM_LABEL: PemLabel = PemLabel::EncryptedPrivateKey;

// ---- Public API ---------------------------------------------------------

/// Encrypts `pkcs8_der` with `password`. Generates random salt + IV.
/// Returns the DER-encoded `EncryptedPrivateKeyInfo`.
///
/// Checks the PBKDF2 parameters before drawing randomness or deriving a key:
/// at least [`Pbes2Params::MIN_ITERATIONS`], and otherwise what
/// [`Pbes2Limits::DEFAULT`] lets [`decrypt`] read.
pub fn encrypt(
    pkcs8_der: &[u8],
    password: &[u8],
    params: &Pbes2Params,
    rng: &mut (impl RngCore + CryptoRng),
) -> Result<Vec<u8>, Error> {
    let limits = Pbes2Limits {
        min_iterations: Pbes2Params::MIN_ITERATIONS,
        ..Pbes2Limits::DEFAULT
    };
    limits.validate_salt_len(params.salt_len)?;
    let kdf = match params.kdf {
        KdfChoice::Pbkdf2HmacSha256 { iterations } => {
            ValidatedKdf::Sha256(limits.validate_iterations(iterations)?)
        }
        KdfChoice::Pbkdf2HmacSha512 { iterations } => {
            ValidatedKdf::Sha512(limits.validate_iterations(iterations)?)
        }
    };

    // 1. Salt.
    let mut salt = alloc::vec![0u8; params.salt_len];
    rng.try_fill_bytes(&mut salt).map_err(Error::Entropy)?;

    // 2. Derive a 32-byte AES-256 key.
    let mut key = Zeroizing::new([0u8; 32]);
    derive_key(password, &salt, &kdf, &mut key)?;

    // 3. Encrypt.
    let (cipher_algid, ciphertext) = match params.cipher {
        CipherChoice::Aes256Gcm => {
            let mut iv = [0u8; 12];
            rng.try_fill_bytes(&mut iv).map_err(Error::Entropy)?;
            let gcm = Gcm::new(Aes256::new(&key));
            let mut buf = Zeroizing::new(pkcs8_der.to_vec());
            let tag = gcm
                .try_encrypt(Nonce96(iv), &[], &mut buf)
                .map_err(Error::Encryption)?;
            buf.extend_from_slice(&tag.0);
            (encode_aes256_gcm_algid(&iv), buf)
        }
        CipherChoice::Aes256Cbc => {
            let mut iv = [0u8; 16];
            rng.try_fill_bytes(&mut iv).map_err(Error::Entropy)?;
            let pad_len = 16 - (pkcs8_der.len() % 16);
            let mut buf = Zeroizing::new(Vec::with_capacity(pkcs8_der.len() + pad_len));
            buf.extend_from_slice(pkcs8_der);
            // Between 1 and 16, so this does not fail.
            let Ok(pad) = u8::try_from(pad_len) else {
                return Err(Error::BadEncoding);
            };
            buf.extend(core::iter::repeat_n(pad, pad_len));
            Cbc::new(Aes256::new(&key), &iv)
                .encrypt(&mut buf)
                .map_err(|crate::cipher::InvalidLength| Error::BadEncoding)?;
            (encode_aes256_cbc_algid(&iv), buf)
        }
    };
    drop(key);

    // 4. PBES2-params SEQUENCE.
    let pbes2_params =
        encode_sequence(&[encode_pbkdf2_algid(&salt, &params.kdf), cipher_algid].concat());

    // 5. Outer AlgorithmIdentifier.
    let outer_algid = algorithm_identifier_with(algorithm_oid::PBES2, &pbes2_params);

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
pub fn decrypt(encrypted_pkcs8_der: &[u8], password: &[u8]) -> Result<SecretBytes, Error> {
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
    password: &[u8],
    limits: &Pbes2Limits,
) -> Result<SecretBytes, Error> {
    // ---- EncryptedPrivateKeyInfo ----
    let mut outer = Reader::only_sequence(encrypted_pkcs8_der)?;
    let scheme = AlgorithmIdentifier::read(&mut outer)?;
    let ciphertext = outer.read_octet_string()?;
    outer.finish()?;
    if scheme.oid() != algorithm_oid::PBES2 {
        return Err(Error::UnsupportedAlgorithm);
    }

    // ---- PBES2-params: SEQUENCE { kdf, cipher } ----
    let mut params = parameter_sequence(&scheme)?;
    let kdf = AlgorithmIdentifier::read(&mut params)?;
    let cipher = AlgorithmIdentifier::read(&mut params)?;
    params.finish()?;

    let (kdf, salt) = parse_kdf(&kdf, limits)?;
    let cipher = parse_cipher(&cipher)?;
    if matches!(cipher, CipherParams::Aes256Cbc { .. }) && !limits.allow_cbc {
        return Err(Error::UnsupportedAlgorithm);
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
            let mut buf = Zeroizing::new(ct.to_vec());
            let tag = AeadTag(tag.try_into().map_err(|_| Error::Decryption)?);
            let mut key = Zeroizing::new([0u8; 32]);
            derive_key(password, salt, &kdf, &mut key)?;
            let gcm = Gcm::new(Aes256::new(&key));
            drop(key);
            gcm.try_decrypt(nonce, &[], &mut buf, &tag)
                .map_err(|_| Error::Decryption)?;
            Ok(SecretBytes::new(buf))
        }
        CipherParams::Aes256Cbc { iv } => {
            if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(16) {
                return Err(Error::Decryption);
            }
            let mut buf = Zeroizing::new(ciphertext.to_vec());
            let mut key = Zeroizing::new([0u8; 32]);
            derive_key(password, salt, &kdf, &mut key)?;
            let mut cbc = Cbc::new(Aes256::new(&key), &iv);
            drop(key);
            cbc.decrypt(&mut buf).map_err(|_| Error::Decryption)?;
            // Constant-time PKCS#7 padding validation, then strip the padding.
            let len = crate::cipher::pkcs7_unpad(&buf).ok_or(Error::Decryption)?;
            crate::zeroize::Zeroize::zeroize(&mut buf[len..]);
            buf.truncate(len);
            Ok(SecretBytes::new(buf))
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
pub(crate) fn decrypt_private_key<T>(
    encrypted_pkcs8_der: &[u8],
    password: &[u8],
    limits: &Pbes2Limits,
    import: impl FnOnce(&super::PrivateKeyInfo<'_>) -> T,
) -> Result<T, Error> {
    let plain = decrypt_with_limits(encrypted_pkcs8_der, password, limits)?;
    let info = super::PrivateKeyInfo::parse(&plain).map_err(|_| Error::Decryption)?;
    // Import while the guard owns the plaintext. Only framing errors above
    // are indistinguishable from an incorrect password.
    Ok(import(&info))
}

/// PEM-wrapped variant of [`encrypt`] using the RFC 7468 §11
/// `ENCRYPTED PRIVATE KEY` label, with the same errors.
pub fn encrypt_pem(
    pkcs8_der: &[u8],
    password: &[u8],
    params: &Pbes2Params,
    rng: &mut (impl RngCore + CryptoRng),
) -> Result<String, Error> {
    Ok(pem_encode(
        PEM_LABEL,
        &encrypt(pkcs8_der, password, params, rng)?,
    ))
}

/// PEM-wrapped variant of [`decrypt`]. What comes out is not looked at here
/// either, and from a CBC envelope `Ok` can come with a wrong password and other
/// octets than were encrypted.
pub fn decrypt_pem(pem: &str, password: &[u8]) -> Result<SecretBytes, Error> {
    // It can be a key in the open under the wrong label.
    let der = pem_decode_secret(pem, PEM_LABEL)?;
    decrypt(&der, password)
}

// ---- Internals ----------------------------------------------------------

/// The parameters of an algorithm that has a SEQUENCE of them.
fn parameter_sequence<'a>(algorithm: &AlgorithmIdentifier<'a>) -> Result<Reader<'a>, Error> {
    Ok(algorithm.parameters().read_sequence()?)
}

/// Decodes the key derivation, returning the chosen KDF + its salt. Enforces
/// PBKDF2 + a supported PRF + the iteration-count range of `limits`.
fn parse_kdf<'a>(
    algorithm: &AlgorithmIdentifier<'a>,
    limits: &Pbes2Limits,
) -> Result<(ValidatedKdf, &'a [u8]), Error> {
    if algorithm.oid() != algorithm_oid::PBKDF2 {
        return Err(Error::UnsupportedAlgorithm);
    }

    // PBKDF2-params SEQUENCE { salt OCTET STRING, iterationCount INTEGER,
    //                         keyLength INTEGER OPTIONAL,
    //                         prf AlgorithmIdentifier DEFAULT hmacWithSHA1 }
    let mut p = parameter_sequence(algorithm)?;
    let salt = p.read_octet_string()?;
    limits.validate_salt_len(salt.len())?;
    let iter_bytes = p.read_integer_bytes()?;
    let iterations = iteration_count_to_u32(iter_bytes)?;
    let iterations = limits.validate_iterations(iterations)?;

    // Optional keyLength: skip if present (we always derive 32 bytes for
    // AES-256). If declared, sanity-check it.
    if let Some(tag) = p.peek_tag()
        && tag == crate::der::tag::INTEGER
    {
        let kl_bytes = p.read_integer_bytes()?;
        let kl = integer_to_u32(kl_bytes)?;
        if kl != 32 {
            return Err(Error::UnsupportedAlgorithm);
        }
    }

    if p.is_empty() {
        // DEFAULT hmacWithSHA1 - too weak for us.
        return Err(Error::UnsupportedAlgorithm);
    }
    let prf = AlgorithmIdentifier::read(&mut p)?;
    p.finish()?;
    let kdf = if prf.oid() == algorithm_oid::HMAC_WITH_SHA256 {
        ValidatedKdf::Sha256(iterations)
    } else if prf.oid() == algorithm_oid::HMAC_WITH_SHA512 {
        ValidatedKdf::Sha512(iterations)
    } else {
        return Err(Error::UnsupportedAlgorithm);
    };
    // The parameters of these two are NULL per RFC 8018 §B.1.2; accept absent too for
    // lenient parsing. Another PRF can have some of its own.
    prf.null_or_nothing()?;
    Ok((kdf, salt))
}

enum CipherParams {
    Aes256Gcm { nonce: Nonce96 },
    Aes256Cbc { iv: [u8; 16] },
}

/// Validates the parameters of the cipher.
fn parse_cipher(algorithm: &AlgorithmIdentifier<'_>) -> Result<CipherParams, Error> {
    let oid = algorithm.oid();
    if oid == algorithm_oid::AES256_CBC_PAD {
        let iv = algorithm.parameters().read_octet_string()?;
        let Ok(iv) = iv.try_into() else {
            return Err(Error::BadEncoding);
        };
        Ok(CipherParams::Aes256Cbc { iv })
    } else if oid == algorithm_oid::AES256_GCM {
        // GCMParameters ::= SEQUENCE { aes-nonce OCTET STRING,
        //                              aes-ICVlen INTEGER DEFAULT 12 }
        let mut gcm = parameter_sequence(algorithm)?;
        let nonce = gcm.read_octet_string()?;
        // RFC 5084 §3.2: an absent aes-ICVlen means the DEFAULT of 12, not
        // the 16 we require. Treating absence as "fine" would split a
        // 12-byte-tag envelope at the wrong offset and misreport a mere
        // unsupported parameter as a wrong password / tampered blob.
        let icv = if let Some(tag) = gcm.peek_tag()
            && tag == crate::der::tag::INTEGER
        {
            integer_to_u32(gcm.read_integer_bytes()?)?
        } else {
            12
        };
        // We only support a 16-byte tag (RFC 5084 strongly recommends 16;
        // anything else opens us to truncation attacks).
        if icv != 16 {
            return Err(Error::UnsupportedAlgorithm);
        }
        gcm.finish()?;
        let Ok(nonce) = nonce.try_into() else {
            return Err(Error::BadEncoding);
        };
        let nonce = Nonce96(nonce);
        Ok(CipherParams::Aes256Gcm { nonce })
    } else {
        Err(Error::UnsupportedAlgorithm)
    }
}

/// Reads an unsigned DER `INTEGER` body. A value too wide for `u32`
/// gives [`Error::BadEncoding`].
///
/// Used for the fields whose out-of-range value is simply a malformed
/// envelope (keyLength, GCM ICV length); the iteration count goes through
/// [`iteration_count_to_u32`] so that an absurd count is reported as a KDF
/// parameter problem instead.
fn integer_to_u32(bytes: &[u8]) -> Result<u32, Error> {
    integer_to_u32_or(bytes, Error::BadEncoding)
}

/// [`integer_to_u32`] for the PBKDF2 iteration count: a value wider than 32
/// bits is above any sane ceiling, so it is classified as
/// [`Error::ExcessiveKdfParameters`] rather than a bare encoding error.
fn iteration_count_to_u32(bytes: &[u8]) -> Result<u32, Error> {
    integer_to_u32_or(bytes, Error::ExcessiveKdfParameters)
}

fn integer_to_u32_or(bytes: &[u8], too_big: Error) -> Result<u32, Error> {
    crate::der::unsigned_u32(bytes)?.ok_or(too_big)
}

/// Derives the 32-byte AES-256 key from the password + salt using the
/// requested PBKDF2 variant, writing it into `out`.
///
/// An out-parameter rather than a returned array so the caller's buffer is
/// the only copy: returning `[u8; 32]` by value would leave a second,
/// unwiped copy of the key wherever the compiler spilled the return slot.
fn derive_key(
    password: &[u8],
    salt: &[u8],
    kdf: &ValidatedKdf,
    out: &mut [u8; 32],
) -> Result<(), Error> {
    match *kdf {
        ValidatedKdf::Sha256(iterations) => {
            pbkdf2::<Sha256>(password, Salt(salt), iterations.get(), out)
        }
        ValidatedKdf::Sha512(iterations) => {
            pbkdf2::<Sha512>(password, Salt(salt), iterations.get(), out)
        }
    }
    .map_err(Error::Kdf)
}

/// Encodes the PBKDF2 `AlgorithmIdentifier` over the chosen PRF + salt.
fn encode_pbkdf2_algid(salt: &[u8], kdf: &KdfChoice) -> Vec<u8> {
    let (iterations, prf_oid) = match *kdf {
        KdfChoice::Pbkdf2HmacSha256 { iterations } => (iterations, algorithm_oid::HMAC_WITH_SHA256),
        KdfChoice::Pbkdf2HmacSha512 { iterations } => (iterations, algorithm_oid::HMAC_WITH_SHA512),
    };
    // PRF: SEQUENCE { OID hmacWithSHAxxx, NULL parameters }.
    let prf = algorithm_identifier(prf_oid, true);
    let iter_be = iterations.to_be_bytes();
    let params =
        encode_sequence(&[encode_octet_string(salt), encode_integer(&iter_be), prf].concat());
    algorithm_identifier_with(algorithm_oid::PBKDF2, &params)
}

/// Encodes the AES-256-CBC-PAD cipher AlgorithmIdentifier.
fn encode_aes256_cbc_algid(iv: &[u8; 16]) -> Vec<u8> {
    algorithm_identifier_with(algorithm_oid::AES256_CBC_PAD, &encode_octet_string(iv))
}

/// Encodes the AES-256-GCM cipher AlgorithmIdentifier (RFC 5084).
fn encode_aes256_gcm_algid(nonce: &[u8; 12]) -> Vec<u8> {
    // GCMParameters SEQUENCE { nonce OCTET STRING, icvlen INTEGER }.
    // We always emit icvlen = 16 (omitting the field would mean DEFAULT
    // 12; explicit 16 is unambiguous and within our supported set).
    let icvlen_be = 16u32.to_be_bytes();
    let params =
        encode_sequence(&[encode_octet_string(nonce), encode_integer(&icvlen_be)].concat());
    algorithm_identifier_with(algorithm_oid::AES256_GCM, &params)
}

#[cfg(test)]
fn envelope(kdf_params: &[u8], cipher_algid: Vec<u8>, ciphertext: &[u8]) -> Vec<u8> {
    let kdf = algorithm_identifier_with(algorithm_oid::PBKDF2, kdf_params);
    let params = encode_sequence(&[kdf, cipher_algid].concat());
    let algorithm = algorithm_identifier_with(algorithm_oid::PBES2, &params);
    encode_sequence(&[algorithm, encode_octet_string(ciphertext)].concat())
}

#[cfg(test)]
pub(crate) fn test_params(cipher: CipherChoice) -> Pbes2Params {
    Pbes2Params {
        kdf: KdfChoice::Pbkdf2HmacSha256 {
            iterations: Pbes2Params::MIN_ITERATIONS,
        },
        cipher,
        ..Pbes2Params::default()
    }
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
    let prf = algorithm_identifier(algorithm_oid::HMAC_WITH_SHA256, true);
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
