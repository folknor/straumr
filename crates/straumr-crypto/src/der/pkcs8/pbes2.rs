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
use crate::kdf::pbkdf2;
use crate::rng::{CryptoRng, RngCore, RngError};
use crate::zeroize::{SecretBytes, Zeroizing};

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

    fn validate_iterations(&self, iterations: u32) -> Result<(), Error> {
        let min = self.min_iterations.max(1);
        let max = self.max_iterations;
        if !(min..=max).contains(&iterations) {
            return Err(Error::IterationsOutOfRange {
                iterations,
                min,
                max,
            });
        }
        Ok(())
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
    Encryption(crate::cipher::AeadError),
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

impl core::error::Error for Error {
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
    let iterations = match params.kdf {
        KdfChoice::Pbkdf2HmacSha256 { iterations } | KdfChoice::Pbkdf2HmacSha512 { iterations } => {
            iterations
        }
    };
    limits.validate_iterations(iterations)?;

    // 1. Salt.
    let mut salt = alloc::vec![0u8; params.salt_len];
    rng.try_fill_bytes(&mut salt).map_err(Error::Entropy)?;

    // 2. Derive a 32-byte AES-256 key.
    let mut key = Zeroizing::new([0u8; 32]);
    derive_key(password, &salt, &params.kdf, &mut key)?;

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
            let len = crate::ct::pkcs7_unpad(&buf).ok_or(Error::Decryption)?;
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
pub(crate) fn decrypt_private_key(
    encrypted_pkcs8_der: &[u8],
    password: &[u8],
    limits: &Pbes2Limits,
) -> Result<SecretBytes, Error> {
    let plain = decrypt_with_limits(encrypted_pkcs8_der, password, limits)?;
    super::PrivateKeyInfo::parse(&plain).map_err(|_| Error::Decryption)?;
    Ok(plain)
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
) -> Result<(KdfChoice, &'a [u8]), Error> {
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
    limits.validate_iterations(iterations)?;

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
        KdfChoice::Pbkdf2HmacSha256 { iterations }
    } else if prf.oid() == algorithm_oid::HMAC_WITH_SHA512 {
        KdfChoice::Pbkdf2HmacSha512 { iterations }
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
    kdf: &KdfChoice,
    out: &mut [u8; 32],
) -> Result<(), Error> {
    match *kdf {
        KdfChoice::Pbkdf2HmacSha256 { iterations } => {
            pbkdf2::<Sha256>(password, salt, iterations, out)
        }
        KdfChoice::Pbkdf2HmacSha512 { iterations } => {
            pbkdf2::<Sha512>(password, salt, iterations, out)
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
pub(crate) fn weak_iteration_envelope() -> Vec<u8> {
    let prf = algorithm_identifier(algorithm_oid::HMAC_WITH_SHA256, true);
    let params = encode_sequence(
        &[
            encode_octet_string(&[7; 16]),
            encode_integer(&999u32.to_be_bytes()),
            prf,
        ]
        .concat(),
    );
    envelope(&params, encode_aes256_cbc_algid(&[0; 16]), &[0; 16])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::Sha256;
    use crate::rng::HmacDrbg;

    /// Test RNG seeded deterministically so failures reproduce.
    fn test_rng(seed: &[u8]) -> HmacDrbg<Sha256> {
        crate::test_util::drbg(seed, b"pbes2-test")
    }

    /// Fake PKCS#8 payload. `decrypt` goes by octets and does not parse the
    /// plaintext, so any byte string round-trips.
    fn synthetic_pkcs8() -> Vec<u8> {
        let mut v = Vec::new();
        // SEQUENCE { OCTET STRING "hello PKCS#8" }
        v.extend_from_slice(&[0x30, 0x0e, 0x04, 0x0c]);
        v.extend_from_slice(b"hello PKCS#8");
        v
    }

    #[test]
    fn encrypt_reports_partial_entropy_failure() {
        struct FailsAfter(usize);
        impl CryptoRng for FailsAfter {}
        impl RngCore for FailsAfter {
            fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
                if self.0 == 0 {
                    dest[0] = 1;
                    return Err(RngError::Unavailable);
                }
                self.0 -= 1;
                dest.fill(42);
                Ok(())
            }
        }
        for cipher in [CipherChoice::Aes256Cbc, CipherChoice::Aes256Gcm] {
            let params = Pbes2Params {
                kdf: KdfChoice::Pbkdf2HmacSha256 { iterations: 10_000 },
                cipher,
                salt_len: 16,
            };
            for successes in [0, 1] {
                assert_eq!(
                    encrypt(
                        &synthetic_pkcs8(),
                        b"pass",
                        &params,
                        &mut FailsAfter(successes)
                    ),
                    Err(Error::Entropy(RngError::Unavailable))
                );
            }
        }
    }

    /// `encrypt` refuses a short salt and a zero iteration count as
    /// `WeakKdfParameters` or `IterationsOutOfRange` and leaves the RNG untouched.
    #[test]
    fn encrypt_rejects_weak_parameters_without_drawing_randomness() {
        let inner = synthetic_pkcs8();
        let short_salt = Pbes2Params {
            salt_len: 7,
            ..Pbes2Params::default()
        };
        let mut rng = test_rng(b"seed");
        assert_eq!(
            encrypt(&inner, b"pass", &short_salt, &mut rng),
            Err(Error::WeakKdfParameters)
        );
        let (min, max) = (10_000, 10_000_000);
        // Also what may be read, and what OpenSSL would write.
        for iterations in [0, 1_000, 2_048, min - 1, max + 1] {
            let params = Pbes2Params {
                kdf: KdfChoice::Pbkdf2HmacSha512 { iterations },
                ..Pbes2Params::default()
            };
            assert_eq!(
                encrypt(&inner, b"pass", &params, &mut rng),
                Err(Error::IterationsOutOfRange {
                    iterations,
                    min,
                    max,
                })
            );
        }
        // The rejected calls left the RNG stream untouched.
        let params = Pbes2Params {
            kdf: KdfChoice::Pbkdf2HmacSha256 { iterations: 10_000 },
            ..Pbes2Params::default()
        };
        let after = encrypt(&inner, b"pass", &params, &mut rng).unwrap();
        let fresh = encrypt(&inner, b"pass", &params, &mut test_rng(b"seed")).unwrap();
        assert_eq!(after, fresh);
        assert_eq!(*decrypt(&after, b"pass").unwrap(), inner);
    }

    /// Whatever can be written can be read.
    #[test]
    fn the_reader_accepts_every_count_the_writer_does() {
        const {
            assert!(Pbes2Limits::DEFAULT.min_iterations <= Pbes2Params::MIN_ITERATIONS);
            assert!(Pbes2Params::MIN_ITERATIONS <= Pbes2Params::DEFAULT_ITERATIONS);
            assert!(Pbes2Params::DEFAULT_ITERATIONS <= Pbes2Limits::DEFAULT.max_iterations);
        }
    }

    #[test]
    fn encrypt_rejects_oversized_salt() {
        let params = Pbes2Params {
            salt_len: Pbes2Params::MAX_SALT_LEN + 1,
            ..Pbes2Params::default()
        };
        assert_eq!(
            encrypt(&synthetic_pkcs8(), b"pass", &params, &mut test_rng(b"seed")),
            Err(Error::ExcessiveKdfParameters)
        );
    }

    #[test]
    fn roundtrip_aes256_gcm() {
        let mut rng = test_rng(b"gcm-roundtrip");
        let inner = synthetic_pkcs8();
        let params = Pbes2Params {
            kdf: KdfChoice::Pbkdf2HmacSha256 { iterations: 10_000 },
            cipher: CipherChoice::Aes256Gcm,
            salt_len: 16,
        };
        let blob = encrypt(&inner, b"swordfish", &params, &mut rng).unwrap();
        let out = decrypt(&blob, b"swordfish").unwrap();
        assert_eq!(*out, inner);
    }

    #[test]
    fn roundtrip_aes256_cbc() {
        let mut rng = test_rng(b"cbc-roundtrip");
        let inner = synthetic_pkcs8();
        let params = Pbes2Params {
            kdf: KdfChoice::Pbkdf2HmacSha256 { iterations: 10_000 },
            cipher: CipherChoice::Aes256Cbc,
            salt_len: 16,
        };
        let blob = encrypt(&inner, b"swordfish", &params, &mut rng).unwrap();
        let out = decrypt(&blob, b"swordfish").unwrap();
        assert_eq!(*out, inner);
    }

    #[test]
    fn roundtrip_aes256_cbc_aligned_input() {
        // Plaintext is already a multiple of 16 - exercises the
        // "append a full pad block" branch.
        let mut rng = test_rng(b"cbc-aligned");
        let inner = alloc::vec![0xaau8; 32];
        let params = Pbes2Params {
            kdf: KdfChoice::Pbkdf2HmacSha512 { iterations: 10_000 },
            cipher: CipherChoice::Aes256Cbc,
            salt_len: 16,
        };
        let blob = encrypt(&inner, b"hunter2", &params, &mut rng).unwrap();
        let out = decrypt(&blob, b"hunter2").unwrap();
        assert_eq!(*out, inner);
    }

    #[test]
    fn wrong_password_rejected_gcm() {
        let mut rng = test_rng(b"wrong-pw-gcm");
        let inner = synthetic_pkcs8();
        let params = Pbes2Params {
            kdf: KdfChoice::Pbkdf2HmacSha256 { iterations: 10_000 },
            cipher: CipherChoice::Aes256Gcm,
            salt_len: 16,
        };
        let blob = encrypt(&inner, b"correct", &params, &mut rng).unwrap();
        assert_eq!(decrypt(&blob, b"wrong").map(|_| ()), Err(Error::Decryption));
    }

    #[test]
    fn invalid_padding_rejected_cbc() {
        let mut rng = test_rng(b"wrong-pw-cbc");
        let inner = synthetic_pkcs8();
        let params = Pbes2Params {
            kdf: KdfChoice::Pbkdf2HmacSha256 { iterations: 10_000 },
            cipher: CipherChoice::Aes256Cbc,
            salt_len: 16,
        };
        let blob = encrypt(&inner, b"correct", &params, &mut rng).unwrap();
        // This password yields garbled bytes with invalid padding. Not every wrong
        // one does.
        assert_eq!(decrypt(&blob, b"wrong").map(|_| ()), Err(Error::Decryption));
    }

    /// CBC has no tag, so about one wrong password in 256 finds padding that is valid.
    /// Whoever wants a key and not octets has them parsed.
    #[test]
    fn a_wrong_password_can_open_a_cbc_envelope() {
        let inner = synthetic_pkcs8();
        let params = Pbes2Params {
            kdf: KdfChoice::Pbkdf2HmacSha256 { iterations: 10_000 },
            cipher: CipherChoice::Aes256Cbc,
            salt_len: 16,
        };
        let mut rng = test_rng(b"false-friend");
        let blob = encrypt(&inner, b"correct", &params, &mut rng).unwrap();
        // Found by trying "0", "1" and so on.
        let wrong = b"254";
        let limits = Pbes2Limits::DEFAULT;
        let pem = pem_encode(PEM_LABEL, &blob);
        for opened in [
            decrypt(&blob, wrong),
            decrypt_with_limits(&blob, wrong, &limits),
            decrypt_pem(&pem, wrong),
        ] {
            assert_ne!(*opened.unwrap(), inner);
        }
        assert_eq!(
            decrypt_private_key(&blob, wrong, &limits).map(|_| ()),
            Err(Error::Decryption)
        );
    }

    /// That what comes out is a sound key does not say that it is the one that was encrypted.
    #[test]
    fn a_changed_cbc_envelope_can_hold_another_key() {
        use crate::ec::X25519PrivateKey;
        use crate::keys::{AnyPrivateKey, PrivateKeyReadOptions};
        let key = X25519PrivateKey::from_bytes(&[42; 32]);
        for cipher in [CipherChoice::Aes256Cbc, CipherChoice::Aes256Gcm] {
            let params = Pbes2Params {
                kdf: KdfChoice::Pbkdf2HmacSha256 { iterations: 10_000 },
                cipher,
                salt_len: 16,
            };
            let mut rng = test_rng(b"another-key");
            let mut blob = key
                .to_pkcs8_der_encrypted(b"pass", &params, &mut rng)
                .unwrap();
            let read = |blob: &[u8]| {
                AnyPrivateKey::from_pkcs8_der(blob, PrivateKeyReadOptions::new().password(b"pass"))
                    .map(|key| match key {
                        AnyPrivateKey::X25519(key) => *key.as_bytes(),
                        other => panic!("{other:?}"),
                    })
            };
            assert_eq!(read(&blob), Ok([42; 32]));
            // The structure is in front of the key and as long as a block. The key has two and
            // the padding one. A change in the first block of the key garbles that and one bit
            // of the next, and the rest is as it was.
            let blocks = blob.len() - 64;
            blob[blocks + 16] ^= 1;
            let changed = read(&blob);
            if cipher == CipherChoice::Aes256Cbc {
                assert_ne!(changed.unwrap(), [42; 32]);
            } else {
                assert_eq!(
                    changed,
                    Err(crate::keys::PrivateKeyError::Decryption(Error::Decryption))
                );
            }
        }
    }

    #[test]
    fn tampered_ciphertext_rejected_gcm() {
        let mut rng = test_rng(b"tamper-ct-gcm");
        let inner = synthetic_pkcs8();
        let params = Pbes2Params {
            kdf: KdfChoice::Pbkdf2HmacSha256 { iterations: 10_000 },
            cipher: CipherChoice::Aes256Gcm,
            salt_len: 16,
        };
        let mut blob = encrypt(&inner, b"pass", &params, &mut rng).unwrap();
        // Flip a byte in the OCTET STRING payload. The OCTET STRING is the
        // last TLV in the outer SEQUENCE; the final byte is part of the
        // GCM tag, so flipping it tests the auth check directly. Flip a
        // few bytes earlier to also exercise the ciphertext path.
        let n = blob.len();
        blob[n - 20] ^= 0x01;
        assert_eq!(decrypt(&blob, b"pass").map(|_| ()), Err(Error::Decryption));
    }

    #[test]
    fn tampered_iv_rejected_gcm() {
        let mut rng = test_rng(b"tamper-iv-gcm");
        let inner = synthetic_pkcs8();
        let params = Pbes2Params {
            kdf: KdfChoice::Pbkdf2HmacSha256 { iterations: 10_000 },
            cipher: CipherChoice::Aes256Gcm,
            salt_len: 16,
        };
        let blob = encrypt(&inner, b"pass", &params, &mut rng).unwrap();
        // Re-decode the outer DER and flip a byte inside the GCM nonce
        // OCTET STRING. Easier: re-parse to locate it.
        // Quick-and-dirty: scan for the nonce OCTET STRING pattern (the
        // nonce is 12 bytes, so look for `04 0c`) inside the GCM params.
        let mut tampered = blob.clone();
        // The first `04 0c` after the AES-GCM OID identifies the nonce.
        // OID `aes256-GCM`'s last byte is 0x2e (46); search for it.
        let mut idx = 0;
        while idx + 1 < tampered.len() {
            if tampered[idx] == 0x04 && tampered[idx + 1] == 0x0c {
                // 12-byte OCTET STRING - flip the first content byte.
                tampered[idx + 2] ^= 0x01;
                break;
            }
            idx += 1;
        }
        assert_eq!(
            decrypt(&tampered, b"pass").map(|_| ()),
            Err(Error::Decryption)
        );
    }

    /// Handcraft an EncryptedPrivateKeyInfo with one PBKDF2 iteration too few
    /// and verify the floor rejects it, reporting the count. At the floor it is
    /// read, and a caller's lower floor admits the other too.
    #[test]
    fn the_iteration_floor_of_reading_is_exact() {
        let build = |iterations: u32| {
            let prf = algorithm_identifier(algorithm_oid::HMAC_WITH_SHA256, true);
            let kdf_params = encode_sequence(
                &[
                    encode_octet_string(&[0u8; 16]),
                    encode_integer(&iterations.to_be_bytes()),
                    prf,
                ]
                .concat(),
            );
            let cipher_algid = encode_aes256_cbc_algid(&[0; 16]);
            envelope(&kdf_params, cipher_algid, &[0; 16])
        };
        assert_eq!(
            decrypt(&build(1_000), b"x").map(|_| ()),
            Err(Error::Decryption)
        );
        let blob = build(999);
        assert_eq!(
            decrypt(&blob, b"x").map(|_| ()),
            Err(Error::IterationsOutOfRange {
                iterations: 999,
                min: 1_000,
                max: 10_000_000
            })
        );
        let lenient = Pbes2Limits {
            min_iterations: 1,
            ..Pbes2Limits::DEFAULT
        };
        // Past the parameter checks, the garbage ciphertext fails instead.
        assert_eq!(
            decrypt_with_limits(&blob, b"x", &lenient).map(|_| ()),
            Err(Error::Decryption)
        );
        let gcm_only = Pbes2Limits {
            allow_cbc: false,
            ..lenient
        };
        assert_eq!(
            decrypt_with_limits(&blob, b"x", &gcm_only).map(|_| ()),
            Err(Error::UnsupportedAlgorithm)
        );
    }

    /// An envelope whose PBKDF2 salt is absent (a zero-length OCTET STRING)
    /// makes the derived key a pure function of the password - one rainbow
    /// table for every such file - so it must be rejected outright, with a
    /// well-formed 16-byte salt otherwise identical envelope accepted.
    #[test]
    fn enforce_pbkdf2_salt_limits() {
        let build = |salt: &[u8]| {
            let prf = algorithm_identifier(algorithm_oid::HMAC_WITH_SHA256, true);
            let kdf_params = encode_sequence(
                &[
                    encode_octet_string(salt),
                    encode_integer(&20_000u32.to_be_bytes()),
                    prf,
                ]
                .concat(),
            );
            let cipher_algid = encode_aes256_cbc_algid(&[0; 16]);
            envelope(&kdf_params, cipher_algid, &[0; 16])
        };
        assert_eq!(
            decrypt(&build(&[]), b"x").map(|_| ()),
            Err(Error::WeakKdfParameters)
        );
        assert_eq!(
            decrypt(&build(&[0; 7]), b"x").map(|_| ()),
            Err(Error::WeakKdfParameters)
        );
        assert_eq!(
            decrypt(&build(&[0; Pbes2Params::MAX_SALT_LEN + 1]), b"x").map(|_| ()),
            Err(Error::ExcessiveKdfParameters)
        );
        let legacy = Pbes2Limits {
            min_salt_len: 7,
            ..Pbes2Limits::DEFAULT
        };
        assert_eq!(
            decrypt_with_limits(&build(&[0; 7]), b"x", &legacy).map(|_| ()),
            Err(Error::Decryption)
        );
        assert_eq!(
            decrypt(&build(&[7u8; 16]), b"x").map(|_| ()),
            Err(Error::Decryption)
        );
    }

    /// Handcraft an EncryptedPrivateKeyInfo with PBKDF2 iterations far
    /// above the ceiling (a CPU-DoS payload) and verify it is rejected
    /// before any key derivation happens.
    #[test]
    fn reject_pbkdf2_iterations_above_ceiling() {
        let salt = [0u8; 16];
        let prf = algorithm_identifier(algorithm_oid::HMAC_WITH_SHA256, true);
        let kdf_params = encode_sequence(
            &[
                encode_octet_string(&salt),
                // ~2.1 billion iterations: minutes of PBKDF2 if accepted.
                encode_integer(&2_100_000_000u32.to_be_bytes()),
                prf,
            ]
            .concat(),
        );
        let cipher_algid = encode_aes256_cbc_algid(&[0; 16]);
        let blob = envelope(&kdf_params, cipher_algid, &[0; 16]);
        assert!(matches!(
            decrypt(&blob, b"x").map(|_| ()),
            Err(Error::IterationsOutOfRange {
                iterations: 2_100_000_000,
                ..
            })
        ));

        // The boundary itself is accepted by the KDF parser (the bogus
        // ciphertext then fails as Decryption, proving we got past the
        // parameter checks) - but running 10M iterations here would be
        // slow, so only assert the just-above-ceiling rejection.
        let kdf_params = encode_sequence(
            &[
                encode_octet_string(&salt),
                encode_integer(&(Pbes2Limits::DEFAULT.max_iterations + 1).to_be_bytes()),
                algorithm_identifier(algorithm_oid::HMAC_WITH_SHA256, true),
            ]
            .concat(),
        );
        let cipher_algid = encode_aes256_cbc_algid(&[0; 16]);
        let blob = envelope(&kdf_params, cipher_algid, &[0; 16]);
        assert!(matches!(
            decrypt(&blob, b"x").map(|_| ()),
            Err(Error::IterationsOutOfRange { .. })
        ));
    }

    /// RFC 5084 §3.2: `GCMParameters.aes-ICVlen` has DEFAULT 12, so an
    /// envelope that omits it (or says 12 explicitly) carries a 12-byte
    /// tag we do not support. It must be refused as `UnsupportedAlgorithm`
    /// up front, not split at a 16-byte tag boundary and then misreported
    /// as a wrong-password `Decryption` failure. An explicit 16 is the
    /// supported form and gets past the parameter checks.
    #[test]
    fn gcm_icvlen_default_is_12_and_unsupported() {
        let build = |icvlen: Option<u32>| {
            let salt = [0u8; 16];
            let prf = algorithm_identifier(algorithm_oid::HMAC_WITH_SHA256, true);
            let kdf_params = encode_sequence(
                &[
                    encode_octet_string(&salt),
                    encode_integer(&20_000u32.to_be_bytes()),
                    prf,
                ]
                .concat(),
            );
            let nonce = [0u8; 12];
            let mut gcm_params = encode_octet_string(&nonce);
            if let Some(icv) = icvlen {
                gcm_params.extend_from_slice(&encode_integer(&icv.to_be_bytes()));
            }
            let cipher_algid =
                algorithm_identifier_with(algorithm_oid::AES256_GCM, &encode_sequence(&gcm_params));
            envelope(&kdf_params, cipher_algid, &[0; 32])
        };
        assert_eq!(
            decrypt(&build(None), b"x").map(|_| ()),
            Err(Error::UnsupportedAlgorithm),
            "absent aes-ICVlen is DEFAULT 12"
        );
        assert_eq!(
            decrypt(&build(Some(12)), b"x").map(|_| ()),
            Err(Error::UnsupportedAlgorithm),
            "explicit 12-byte ICV"
        );
        // Explicit 16 passes the parameter checks; the garbage ciphertext
        // then fails authentication instead.
        assert_eq!(
            decrypt(&build(Some(16)), b"x").map(|_| ()),
            Err(Error::Decryption)
        );
    }

    /// Handcraft an EncryptedPrivateKeyInfo with HMAC-SHA-1 PRF - we
    /// refuse it entirely. So we do one that nobody here knows, whatever parameters it has,
    /// while those of a PRF that is known are held to its rules.
    #[test]
    fn reject_unsupported_prf() {
        let salt = [0u8; 16];
        // hmacWithSHA1 OID: 1.2.840.113549.2.7
        let hmac_sha1 = crate::oid!(1, 2, 840, 113549, 2, 7);
        let number = encode_integer(&[7]);
        let foreign = algorithm_identifier_with(crate::oid!(1, 2, 3, 4), &number);
        let odd = algorithm_identifier_with(algorithm_oid::HMAC_WITH_SHA256, &number);
        let wrong_tag = crate::der::Error::UnexpectedTag {
            expected: crate::der::tag::NULL,
            found: crate::der::tag::INTEGER,
        };
        for (prf, refused) in [
            (
                algorithm_identifier(hmac_sha1, true),
                Error::UnsupportedAlgorithm,
            ),
            (foreign, Error::UnsupportedAlgorithm),
            (odd, Error::Der(wrong_tag)),
        ] {
            let kdf_params = encode_sequence(
                &[
                    encode_octet_string(&salt),
                    encode_integer(&100_000u32.to_be_bytes()),
                    prf,
                ]
                .concat(),
            );
            let cipher_algid = encode_aes256_cbc_algid(&[0; 16]);
            let blob = envelope(&kdf_params, cipher_algid, &[0; 16]);
            assert_eq!(decrypt(&blob, b"x").map(|_| ()), Err(refused));
        }
    }

    /// Outer algorithm OID != PBES2 -> UnsupportedAlgorithm.
    #[test]
    fn reject_pbes1_outer_oid() {
        // pbeWithMD5AndDES-CBC -> 1.2.840.113549.1.5.3 (PBES1)
        let pbes1 = crate::oid!(1, 2, 840, 113549, 1, 5, 3);
        let outer_algid = algorithm_identifier(pbes1, true);
        let ct = alloc::vec![0u8; 16];
        let blob = encode_sequence(&[outer_algid, encode_octet_string(&ct)].concat());
        assert_eq!(
            decrypt(&blob, b"x").map(|_| ()),
            Err(Error::UnsupportedAlgorithm)
        );
    }

    /// Inner cipher AES-128-CBC -> UnsupportedAlgorithm.
    #[test]
    fn reject_unsupported_cipher() {
        let aes128_cbc = crate::oid!(2, 16, 840, 1, 101, 3, 4, 1, 2);
        let salt = [0u8; 16];
        let prf = algorithm_identifier(algorithm_oid::HMAC_WITH_SHA256, true);
        let kdf_params = encode_sequence(
            &[
                encode_octet_string(&salt),
                encode_integer(&100_000u32.to_be_bytes()),
                prf,
            ]
            .concat(),
        );
        let iv = [0u8; 16];
        let cipher_algid = algorithm_identifier_with(aes128_cbc, &encode_octet_string(&iv));
        let blob = envelope(&kdf_params, cipher_algid, &[0; 16]);
        assert_eq!(
            decrypt(&blob, b"x").map(|_| ()),
            Err(Error::UnsupportedAlgorithm)
        );
    }

    #[test]
    fn pem_roundtrip() {
        let mut rng = test_rng(b"pem-roundtrip");
        let inner = synthetic_pkcs8();
        let params = Pbes2Params {
            kdf: KdfChoice::Pbkdf2HmacSha256 { iterations: 10_000 },
            cipher: CipherChoice::Aes256Gcm,
            salt_len: 16,
        };
        let pem = encrypt_pem(&inner, b"pass", &params, &mut rng).unwrap();
        assert!(pem.starts_with("-----BEGIN ENCRYPTED PRIVATE KEY-----\n"));
        assert!(
            pem.trim_end()
                .ends_with("-----END ENCRYPTED PRIVATE KEY-----")
        );
        let out = decrypt_pem(&pem, b"pass").unwrap();
        assert_eq!(*out, inner);
    }

    #[test]
    fn only_outer_decoding_errors_have_a_der_source() {
        use core::error::Error as _;
        let error = decrypt(&[0x30], b"x").err().unwrap();
        assert_eq!(
            error.source().unwrap().downcast_ref(),
            Some(&crate::der::Error::Truncated)
        );
        assert!(Error::BadEncoding.source().is_none());
        assert!(Error::Decryption.source().is_none());
    }

    #[test]
    fn rejects_bad_pem() {
        use crate::der::PemError;
        // Not a PEM at all.
        assert_eq!(
            decrypt_pem("not pem", b"x").map(|_| ()),
            Err(Error::Der(PemError::NoBlock.into()))
        );
        // Wrong label.
        let pem = "-----BEGIN PRIVATE KEY-----\nZm9v\n-----END PRIVATE KEY-----\n";
        let found = Some(PemLabel::PrivateKey);
        let other = PemError::OtherLabel { found };
        assert_eq!(
            decrypt_pem(pem, b"x").map(|_| ()),
            Err(Error::Der(other.into()))
        );
    }

    /// `integer_to_u32` accepts every valid DER non-negative INTEGER body
    /// across the byte-length band boundaries - in particular the
    /// leading-0x00-then-high-bit forms (`00 9C 40` = 40_000) that the old
    /// sign check wrongly rejected - and still refuses negatives,
    /// non-minimal padding, and values beyond `u32::MAX`.
    #[test]
    fn integer_to_u32_band_boundaries() {
        // 1-byte band.
        assert_eq!(integer_to_u32(&[0x00]), Ok(0));
        assert_eq!(integer_to_u32(&[0x7F]), Ok(127));
        // 128..=255: encoded with a leading 0x00 pad.
        assert_eq!(integer_to_u32(&[0x00, 0x80]), Ok(128));
        assert_eq!(integer_to_u32(&[0x00, 0xC8]), Ok(200));
        assert_eq!(integer_to_u32(&[0x00, 0xFF]), Ok(255));
        // 2-byte band.
        assert_eq!(integer_to_u32(&[0x01, 0x00]), Ok(256));
        assert_eq!(integer_to_u32(&[0x7F, 0xFF]), Ok(32_767));
        // 32_768..=65_535: leading 0x00 pad again.
        assert_eq!(integer_to_u32(&[0x00, 0x80, 0x00]), Ok(32_768));
        assert_eq!(integer_to_u32(&[0x00, 0x9C, 0x40]), Ok(40_000));
        assert_eq!(integer_to_u32(&[0x00, 0xFF, 0xFF]), Ok(65_535));
        // 3-byte band.
        assert_eq!(integer_to_u32(&[0x01, 0x00, 0x00]), Ok(65_536));
        assert_eq!(integer_to_u32(&[0x7F, 0xFF, 0xFF]), Ok(8_388_607));
        // 8_388_608..=16_777_215: leading 0x00 pad.
        assert_eq!(integer_to_u32(&[0x00, 0x80, 0x00, 0x00]), Ok(8_388_608));
        assert_eq!(integer_to_u32(&[0x00, 0xFF, 0xFF, 0xFF]), Ok(16_777_215));
        // 4-byte band.
        assert_eq!(integer_to_u32(&[0x01, 0x00, 0x00, 0x00]), Ok(16_777_216));
        assert_eq!(integer_to_u32(&[0x7F, 0xFF, 0xFF, 0xFF]), Ok(2_147_483_647));
        // >= 2^31 needs the pad byte to stay positive.
        assert_eq!(
            integer_to_u32(&[0x00, 0x80, 0x00, 0x00, 0x00]),
            Ok(2_147_483_648)
        );
        assert_eq!(
            integer_to_u32(&[0x00, 0xFF, 0xFF, 0xFF, 0xFF]),
            Ok(u32::MAX)
        );

        // Negatives are rejected (high bit of the FIRST byte set).
        assert_eq!(
            integer_to_u32(&[0x80]),
            Err(Error::Der(crate::der::Error::Malformed))
        );
        assert_eq!(
            integer_to_u32(&[0xFF, 0x7F]),
            Err(Error::Der(crate::der::Error::Malformed))
        );
        // Non-minimal zero padding is rejected.
        assert_eq!(
            integer_to_u32(&[0x00, 0x00]),
            Err(Error::Der(crate::der::Error::Malformed))
        );
        assert_eq!(
            integer_to_u32(&[0x00, 0x7F]),
            Err(Error::Der(crate::der::Error::Malformed))
        );
        assert_eq!(
            integer_to_u32(&[0x00, 0x01, 0x00]),
            Err(Error::Der(crate::der::Error::Malformed))
        );
        // Empty body is rejected.
        assert_eq!(
            integer_to_u32(&[]),
            Err(Error::Der(crate::der::Error::Malformed))
        );
        // Beyond u32::MAX: a malformed field for keyLength/ICV, but an
        // iteration count is then too high, and not too low.
        assert_eq!(
            integer_to_u32(&[0x01, 0x00, 0x00, 0x00, 0x00]),
            Err(Error::BadEncoding)
        );
        assert_eq!(
            iteration_count_to_u32(&[0x01, 0x00, 0x00, 0x00, 0x00]),
            Err(Error::ExcessiveKdfParameters)
        );
        assert_eq!(iteration_count_to_u32(&[0x00, 0x9C, 0x40]), Ok(40_000));
        assert_eq!(
            iteration_count_to_u32(&[0x80]),
            Err(Error::Der(crate::der::Error::Malformed))
        );
    }

    /// An over-wide keyLength INTEGER is a malformed envelope, not a weak
    /// KDF parameter: the error used to be `WeakKdfParameters` for every
    /// over-long INTEGER regardless of which field carried it.
    #[test]
    fn overlong_key_length_is_bad_encoding() {
        let salt = [0u8; 16];
        let prf = algorithm_identifier(algorithm_oid::HMAC_WITH_SHA256, true);
        let kdf_params = encode_sequence(
            &[
                encode_octet_string(&salt),
                encode_integer(&10_000u32.to_be_bytes()),
                // keyLength = 2^32 (five content bytes): does not fit u32.
                encode_integer(&[0x01, 0x00, 0x00, 0x00, 0x00]),
                prf,
            ]
            .concat(),
        );
        let cipher_algid = encode_aes256_cbc_algid(&[0; 16]);
        let blob = envelope(&kdf_params, cipher_algid, &[0; 16]);
        assert_eq!(decrypt(&blob, b"x").map(|_| ()), Err(Error::BadEncoding));
    }

    /// Round-trip with an iteration count whose minimal encoding carries a
    /// leading 0x00 pad (`40_000` → `00 9C 40`). The old sign check rejected
    /// this library's own output for any count in 32_768..=65_535.
    #[test]
    fn roundtrip_iterations_with_high_bit_encoding() {
        let mut rng = test_rng(b"high-bit-iter");
        let inner = synthetic_pkcs8();
        let params = Pbes2Params {
            kdf: KdfChoice::Pbkdf2HmacSha256 { iterations: 40_000 },
            cipher: CipherChoice::Aes256Gcm,
            salt_len: 16,
        };
        let blob = encrypt(&inner, b"swordfish", &params, &mut rng).unwrap();
        let out = decrypt(&blob, b"swordfish").unwrap();
        assert_eq!(*out, inner);
    }
}
