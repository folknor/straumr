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
//! See the module-level encrypt/decrypt entry points; the per-key-type
//! helpers (`to_pkcs8_*_encrypted` / `from_pkcs8_*_encrypted`) layered on
//! top live next to each key.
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
#![allow(
    clippy::cast_possible_truncation,
    reason = "limb, lane and byte arithmetic: each truncation takes the low bits on purpose"
)]
#![allow(
    clippy::cast_sign_loss,
    reason = "two's-complement reinterpretation in constant-time and carry arithmetic"
)]
use alloc::string::String;
use alloc::vec::Vec;

use crate::cipher::{AeadTag, Aes256, Cbc, Gcm, Nonce96};
use crate::der::{
    Reader, encode_integer, encode_octet_string, encode_sequence, oid_tlv, parse_oid, pem_decode,
    pem_encode,
};
use crate::hash::{Sha256, Sha512};
use crate::kdf::pbkdf2;
use crate::rng::{CryptoRng, RngCore, RngError};
use crate::zeroize::Zeroizing;

/// PBKDF2 pseudorandom function and iteration count for the outer envelope.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum KdfChoice {
    /// PBKDF2 with HMAC-SHA-256, used by default in [`Pbes2Params`].
    Pbkdf2HmacSha256 {
        /// Iteration count fed to PBKDF2.
        iterations: u32,
    },
    /// PBKDF2 with HMAC-SHA-512.
    Pbkdf2HmacSha512 {
        /// Iteration count fed to PBKDF2.
        iterations: u32,
    },
}

/// Choice of cipher for the outer envelope.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CipherChoice {
    /// AES-256 in CBC mode with PKCS#7 padding (RFC 8018 §A.4 aes256-CBC-PAD).
    /// Most interoperable with legacy tools; no built-in authentication -
    /// the PKCS#8 structural parse on decrypt is the integrity gate.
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
    /// The PBKDF2 iteration count of [`Pbes2Params::default`] (the OWASP
    /// recommendation for PBKDF2-HMAC-SHA256).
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
    /// billion iterations of CPU work before the first integrity check.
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
/// of private keys passes them on as its cause.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The generator could not supply the salt or initialization vector.
    Entropy(RngError),
    /// Outer DER didn't parse as `EncryptedPrivateKeyInfo`, or the PEM
    /// label / Base64 body was malformed.
    BadEncoding,
    /// Algorithm OID we don't recognize (e.g. PBES1, scrypt, AES-128-CBC,
    /// HMAC-SHA-1).
    UnsupportedAlgorithm,
    /// AEAD authentication failed OR CBC padding was invalid OR the
    /// derived key was somehow wrong. Returned as one variant to avoid a
    /// padding oracle. A reader of private keys also returns it if what came
    /// out is no `PrivateKeyInfo`. In short, the password is wrong or the
    /// file is damaged.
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

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Error::Entropy(_) => f.write_str("PBES2 could not obtain randomness"),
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
            Self::Entropy(cause) => Some(cause),
            _ => None,
        }
    }
}

// ---- OID constants ------------------------------------------------------

/// `id-PBES2` (RFC 8018 §A.4).
const OID_PBES2: &[u64] = &[1, 2, 840, 113549, 1, 5, 13];
/// `id-PBKDF2` (RFC 8018 §A.2).
const OID_PBKDF2: &[u64] = &[1, 2, 840, 113549, 1, 5, 12];
/// `hmacWithSHA256` (RFC 8018 §B.1.2).
const OID_HMAC_WITH_SHA256: &[u64] = &[1, 2, 840, 113549, 2, 9];
/// `hmacWithSHA512`.
const OID_HMAC_WITH_SHA512: &[u64] = &[1, 2, 840, 113549, 2, 11];
/// `aes256-CBC-PAD` (NIST aes algorithms, RFC 8018 §A.4).
const OID_AES256_CBC_PAD: &[u64] = &[2, 16, 840, 1, 101, 3, 4, 1, 42];
/// `aes256-GCM` (RFC 5084).
const OID_AES256_GCM: &[u64] = &[2, 16, 840, 1, 101, 3, 4, 1, 46];

/// PEM label for `EncryptedPrivateKeyInfo` (RFC 7468 §11).
const PEM_LABEL: &str = "ENCRYPTED PRIVATE KEY";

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
            let tag = gcm.encrypt(Nonce96(iv), &[], &mut buf);
            buf.extend_from_slice(&tag.0);
            (encode_aes256_gcm_algid(&iv), buf)
        }
        CipherChoice::Aes256Cbc => {
            let mut iv = [0u8; 16];
            rng.try_fill_bytes(&mut iv).map_err(Error::Entropy)?;
            let pad_len = 16 - (pkcs8_der.len() % 16);
            let mut buf = Zeroizing::new(Vec::with_capacity(pkcs8_der.len() + pad_len));
            buf.extend_from_slice(pkcs8_der);
            buf.extend(core::iter::repeat_n(pad_len as u8, pad_len));
            Cbc::new(Aes256::new(&key), &iv)
                .encrypt(&mut buf)
                .map_err(|_| Error::BadEncoding)?;
            (encode_aes256_cbc_algid(&iv), buf)
        }
    };
    drop(key);

    // 4. PBES2-params SEQUENCE.
    let pbes2_params =
        encode_sequence(&[encode_pbkdf2_algid(&salt, &params.kdf), cipher_algid].concat());

    // 5. Outer AlgorithmIdentifier.
    let outer_algid = encode_sequence(&[oid_tlv(OID_PBES2), pbes2_params].concat());

    // 6. Final EncryptedPrivateKeyInfo.
    Ok(encode_sequence(
        &[outer_algid, encode_octet_string(&ciphertext)].concat(),
    ))
}

/// Decrypts the encrypted-PKCS#8 envelope with `password` under
/// [`Pbes2Limits::DEFAULT`]. Returns the inner unencrypted PKCS#8 DER bytes.
pub fn decrypt(encrypted_pkcs8_der: &[u8], password: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    decrypt_with_limits(encrypted_pkcs8_der, password, &Pbes2Limits::DEFAULT)
}

/// Decrypts the encrypted-PKCS#8 envelope with `password`, accepting only
/// what `limits` allows. The salt length, iteration count and CBC policy
/// are checked before deriving a key. Empty salts and zero iterations are
/// always rejected, as are salts above [`Pbes2Params::MAX_SALT_LEN`].
pub fn decrypt_with_limits(
    encrypted_pkcs8_der: &[u8],
    password: &[u8],
    limits: &Pbes2Limits,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    // ---- Outer SEQUENCE ----
    let mut reader = Reader::new(encrypted_pkcs8_der);
    let mut outer = reader.read_sequence().map_err(|_| Error::BadEncoding)?;
    let mut algid = outer.read_sequence().map_err(|_| Error::BadEncoding)?;

    // ---- encryptionAlgorithm OID ----
    let oid = parse_oid(algid.read_oid().map_err(|_| Error::BadEncoding)?)
        .map_err(|_| Error::BadEncoding)?;
    if oid.as_slice() != OID_PBES2 {
        return Err(Error::UnsupportedAlgorithm);
    }

    // ---- PBES2-params: SEQUENCE { kdf, cipher } ----
    let mut pbes2_params = algid.read_sequence().map_err(|_| Error::BadEncoding)?;
    algid.finish().map_err(|_| Error::BadEncoding)?;

    let (kdf, salt) = parse_kdf_algid(&mut pbes2_params, limits)?;
    let cipher = parse_cipher_algid(&mut pbes2_params)?;
    if matches!(cipher, CipherParams::Aes256Cbc { .. }) && !limits.allow_cbc {
        return Err(Error::UnsupportedAlgorithm);
    }
    pbes2_params.finish().map_err(|_| Error::BadEncoding)?;

    // ---- encryptedData OCTET STRING ----
    let ciphertext = outer.read_octet_string().map_err(|_| Error::BadEncoding)?;
    outer.finish().map_err(|_| Error::BadEncoding)?;
    reader.finish().map_err(|_| Error::BadEncoding)?;

    // ---- Cipher: decrypt ----
    // Check the envelope before paying for PBKDF2.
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
            derive_key(password, &salt, &kdf, &mut key)?;
            let gcm = Gcm::new(Aes256::new(&key));
            drop(key);
            gcm.try_decrypt(nonce, &[], &mut buf, &tag)
                .map_err(|_| Error::Decryption)?;
            Ok(buf)
        }
        CipherParams::Aes256Cbc { iv } => {
            if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(16) {
                return Err(Error::Decryption);
            }
            let mut buf = Zeroizing::new(ciphertext.to_vec());
            let mut key = Zeroizing::new([0u8; 32]);
            derive_key(password, &salt, &kdf, &mut key)?;
            let mut cbc = Cbc::new(Aes256::new(&key), &iv);
            drop(key);
            cbc.decrypt(&mut buf).map_err(|_| Error::Decryption)?;
            // Constant-time PKCS#7 padding validation, then strip the padding.
            let len = crate::ct::pkcs7_unpad(&buf).ok_or(Error::Decryption)?;
            crate::zeroize::Zeroize::zeroize(&mut buf[len..]);
            buf.truncate(len);
            Ok(buf)
        }
    }
}

/// [`decrypt_with_limits`] for a reader of private keys. What comes out has to
/// be a `PrivateKeyInfo`: CBC has no tag, and to tell a wrong structure from
/// wrong padding would say whether the padding was right.
pub(crate) fn decrypt_private_key(
    encrypted_pkcs8_der: &[u8],
    password: &[u8],
    limits: &Pbes2Limits,
) -> Result<Zeroizing<Vec<u8>>, Error> {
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

/// PEM-wrapped variant of [`decrypt`].
pub fn decrypt_pem(pem: &str, password: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    let der = pem_decode(pem, PEM_LABEL).map_err(|_| Error::BadEncoding)?;
    decrypt(&der, password)
}

// ---- Internals ----------------------------------------------------------

/// Decodes a parsed KDF `AlgorithmIdentifier` from the next position of
/// `r`, returning the chosen KDF + its salt. Enforces PBKDF2 + a
/// supported PRF + the iteration-count range of `limits`.
fn parse_kdf_algid(
    r: &mut Reader<'_>,
    limits: &Pbes2Limits,
) -> Result<(KdfChoice, Vec<u8>), Error> {
    let mut kdf_seq = r.read_sequence().map_err(|_| Error::BadEncoding)?;
    let oid = parse_oid(kdf_seq.read_oid().map_err(|_| Error::BadEncoding)?)
        .map_err(|_| Error::BadEncoding)?;
    if oid.as_slice() != OID_PBKDF2 {
        return Err(Error::UnsupportedAlgorithm);
    }

    // PBKDF2-params SEQUENCE { salt OCTET STRING, iterationCount INTEGER,
    //                         keyLength INTEGER OPTIONAL,
    //                         prf AlgorithmIdentifier DEFAULT hmacWithSHA1 }
    let mut p = kdf_seq.read_sequence().map_err(|_| Error::BadEncoding)?;
    kdf_seq.finish().map_err(|_| Error::BadEncoding)?;

    let salt = p.read_octet_string().map_err(|_| Error::BadEncoding)?;
    limits.validate_salt_len(salt.len())?;
    let iter_bytes = p.read_integer_bytes().map_err(|_| Error::BadEncoding)?;
    let iterations = iteration_count_to_u32(iter_bytes)?;
    limits.validate_iterations(iterations)?;

    // Optional keyLength: skip if present (we always derive 32 bytes for
    // AES-256). If declared, sanity-check it.
    if let Some(tag) = p.peek_tag()
        && tag == crate::der::tag::INTEGER
    {
        let kl_bytes = p.read_integer_bytes().map_err(|_| Error::BadEncoding)?;
        let kl = integer_to_u32(kl_bytes)?;
        if kl != 32 {
            return Err(Error::UnsupportedAlgorithm);
        }
    }

    // PRF: SEQUENCE; if absent, default is hmacWithSHA1 (which we reject).
    let prf_kdf = if p.peek_tag().is_some() {
        let mut prf = p.read_sequence().map_err(|_| Error::BadEncoding)?;
        let prf_oid = parse_oid(prf.read_oid().map_err(|_| Error::BadEncoding)?)
            .map_err(|_| Error::BadEncoding)?;
        // PRF parameters are NULL per RFC 8018 §B.1.2; accept absent too for
        // lenient parsing.
        if !prf.is_empty() {
            prf.read_null().map_err(|_| Error::BadEncoding)?;
        }
        prf.finish().map_err(|_| Error::BadEncoding)?;
        if prf_oid.as_slice() == OID_HMAC_WITH_SHA256 {
            KdfChoice::Pbkdf2HmacSha256 { iterations }
        } else if prf_oid.as_slice() == OID_HMAC_WITH_SHA512 {
            KdfChoice::Pbkdf2HmacSha512 { iterations }
        } else {
            return Err(Error::UnsupportedAlgorithm);
        }
    } else {
        // DEFAULT hmacWithSHA1 - too weak for us.
        return Err(Error::UnsupportedAlgorithm);
    };

    p.finish().map_err(|_| Error::BadEncoding)?;
    Ok((prf_kdf, salt.to_vec()))
}

enum CipherParams {
    Aes256Gcm { nonce: Nonce96 },
    Aes256Cbc { iv: [u8; 16] },
}

/// Decodes the cipher `AlgorithmIdentifier` and validates its parameters.
fn parse_cipher_algid(r: &mut Reader<'_>) -> Result<CipherParams, Error> {
    let mut cipher_seq = r.read_sequence().map_err(|_| Error::BadEncoding)?;
    let oid = parse_oid(cipher_seq.read_oid().map_err(|_| Error::BadEncoding)?)
        .map_err(|_| Error::BadEncoding)?;

    if oid.as_slice() == OID_AES256_CBC_PAD {
        let iv = cipher_seq
            .read_octet_string()
            .map_err(|_| Error::BadEncoding)?;
        cipher_seq.finish().map_err(|_| Error::BadEncoding)?;
        let iv = iv.try_into().map_err(|_| Error::BadEncoding)?;
        Ok(CipherParams::Aes256Cbc { iv })
    } else if oid.as_slice() == OID_AES256_GCM {
        // GCMParameters ::= SEQUENCE { aes-nonce OCTET STRING,
        //                              aes-ICVlen INTEGER DEFAULT 12 }
        let mut gcm = cipher_seq.read_sequence().map_err(|_| Error::BadEncoding)?;
        cipher_seq.finish().map_err(|_| Error::BadEncoding)?;
        let nonce = gcm.read_octet_string().map_err(|_| Error::BadEncoding)?;
        // RFC 5084 §3.2: an absent aes-ICVlen means the DEFAULT of 12, not
        // the 16 we require. Treating absence as "fine" would split a
        // 12-byte-tag envelope at the wrong offset and misreport a mere
        // unsupported parameter as a wrong password / tampered blob.
        let icv = if let Some(tag) = gcm.peek_tag()
            && tag == crate::der::tag::INTEGER
        {
            integer_to_u32(gcm.read_integer_bytes().map_err(|_| Error::BadEncoding)?)?
        } else {
            12
        };
        // We only support a 16-byte tag (RFC 5084 strongly recommends 16;
        // anything else opens us to truncation attacks).
        if icv != 16 {
            return Err(Error::UnsupportedAlgorithm);
        }
        gcm.finish().map_err(|_| Error::BadEncoding)?;
        let nonce = Nonce96(nonce.try_into().map_err(|_| Error::BadEncoding)?);
        Ok(CipherParams::Aes256Gcm { nonce })
    } else {
        Err(Error::UnsupportedAlgorithm)
    }
}

/// Converts a DER `INTEGER` body to `u32`, rejecting negatives, non-minimal
/// encodings, and values that don't fit (all as [`Error::BadEncoding`]).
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
    crate::der::unsigned_u32(bytes)
        .map_err(|_| Error::BadEncoding)?
        .ok_or(too_big)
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
    // Both callers have refused a zero count already; the mapping keeps the
    // PBKDF2 error typed rather than unwrapped.
    match *kdf {
        KdfChoice::Pbkdf2HmacSha256 { iterations } => {
            pbkdf2::<Sha256>(password, salt, iterations, out)
        }
        KdfChoice::Pbkdf2HmacSha512 { iterations } => {
            pbkdf2::<Sha512>(password, salt, iterations, out)
        }
    }
    .map_err(|_| Error::WeakKdfParameters)
}

/// Encodes the PBKDF2 `AlgorithmIdentifier` over the chosen PRF + salt.
fn encode_pbkdf2_algid(salt: &[u8], kdf: &KdfChoice) -> Vec<u8> {
    let (iterations, prf_oid) = match *kdf {
        KdfChoice::Pbkdf2HmacSha256 { iterations } => (iterations, OID_HMAC_WITH_SHA256),
        KdfChoice::Pbkdf2HmacSha512 { iterations } => (iterations, OID_HMAC_WITH_SHA512),
    };
    // PRF: SEQUENCE { OID hmacWithSHAxxx, NULL parameters }.
    let prf = encode_sequence(&[oid_tlv(prf_oid), crate::der::encode_null()].concat());
    let iter_be = iterations.to_be_bytes();
    let params =
        encode_sequence(&[encode_octet_string(salt), encode_integer(&iter_be), prf].concat());
    encode_sequence(&[oid_tlv(OID_PBKDF2), params].concat())
}

/// Encodes the AES-256-CBC-PAD cipher AlgorithmIdentifier.
fn encode_aes256_cbc_algid(iv: &[u8; 16]) -> Vec<u8> {
    encode_sequence(&[oid_tlv(OID_AES256_CBC_PAD), encode_octet_string(iv)].concat())
}

/// Encodes the AES-256-GCM cipher AlgorithmIdentifier (RFC 5084).
fn encode_aes256_gcm_algid(nonce: &[u8; 12]) -> Vec<u8> {
    // GCMParameters SEQUENCE { nonce OCTET STRING, icvlen INTEGER }.
    // We always emit icvlen = 16 (omitting the field would mean DEFAULT
    // 12; explicit 16 is unambiguous and within our supported set).
    let icvlen_be = 16u32.to_be_bytes();
    let params =
        encode_sequence(&[encode_octet_string(nonce), encode_integer(&icvlen_be)].concat());
    encode_sequence(&[oid_tlv(OID_AES256_GCM), params].concat())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::Sha256;
    use crate::rng::HmacDrbg;

    /// Test RNG seeded deterministically so failures reproduce.
    fn test_rng(seed: &[u8]) -> HmacDrbg<Sha256> {
        HmacDrbg::<Sha256>::new(seed, b"pbes2-test", &[])
    }

    /// Fake PKCS#8 payload - `decrypt` doesn't actually parse the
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
            fn fill_bytes(&mut self, _: &mut [u8]) {
                panic!("encryption must use the fallible interface");
            }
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
    fn wrong_password_rejected_cbc() {
        let mut rng = test_rng(b"wrong-pw-cbc");
        let inner = synthetic_pkcs8();
        let params = Pbes2Params {
            kdf: KdfChoice::Pbkdf2HmacSha256 { iterations: 10_000 },
            cipher: CipherChoice::Aes256Cbc,
            salt_len: 16,
        };
        let blob = encrypt(&inner, b"correct", &params, &mut rng).unwrap();
        // CBC has no MAC; wrong password yields garbled bytes whose padding
        // is overwhelmingly likely to be invalid -> Decryption.
        assert_eq!(decrypt(&blob, b"wrong").map(|_| ()), Err(Error::Decryption));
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
            let prf = encode_sequence(
                &[oid_tlv(OID_HMAC_WITH_SHA256), crate::der::encode_null()].concat(),
            );
            let kdf_params = encode_sequence(
                &[
                    encode_octet_string(&[0u8; 16]),
                    encode_integer(&iterations.to_be_bytes()),
                    prf,
                ]
                .concat(),
            );
            let kdf_algid = encode_sequence(&[oid_tlv(OID_PBKDF2), kdf_params].concat());
            let iv = encode_octet_string(&[0u8; 16]);
            let cipher_algid = encode_sequence(&[oid_tlv(OID_AES256_CBC_PAD), iv].concat());
            let pbes2_params = encode_sequence(&[kdf_algid, cipher_algid].concat());
            let outer_algid = encode_sequence(&[oid_tlv(OID_PBES2), pbes2_params].concat());
            // One AES block of zeros is no ciphertext of anything.
            encode_sequence(&[outer_algid, encode_octet_string(&[0u8; 16])].concat())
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
            let prf = encode_sequence(
                &[oid_tlv(OID_HMAC_WITH_SHA256), crate::der::encode_null()].concat(),
            );
            let kdf_params = encode_sequence(
                &[
                    encode_octet_string(salt),
                    encode_integer(&20_000u32.to_be_bytes()),
                    prf,
                ]
                .concat(),
            );
            let kdf_algid = encode_sequence(&[oid_tlv(OID_PBKDF2), kdf_params].concat());
            let iv = [0u8; 16];
            let cipher_algid =
                encode_sequence(&[oid_tlv(OID_AES256_CBC_PAD), encode_octet_string(&iv)].concat());
            let pbes2_params = encode_sequence(&[kdf_algid, cipher_algid].concat());
            let outer_algid = encode_sequence(&[oid_tlv(OID_PBES2), pbes2_params].concat());
            let ct = alloc::vec![0u8; 16];
            encode_sequence(&[outer_algid, encode_octet_string(&ct)].concat())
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
        let prf =
            encode_sequence(&[oid_tlv(OID_HMAC_WITH_SHA256), crate::der::encode_null()].concat());
        let kdf_params = encode_sequence(
            &[
                encode_octet_string(&salt),
                // ~2.1 billion iterations: minutes of PBKDF2 if accepted.
                encode_integer(&2_100_000_000u32.to_be_bytes()),
                prf,
            ]
            .concat(),
        );
        let kdf_algid = encode_sequence(&[oid_tlv(OID_PBKDF2), kdf_params].concat());
        let iv = [0u8; 16];
        let cipher_algid =
            encode_sequence(&[oid_tlv(OID_AES256_CBC_PAD), encode_octet_string(&iv)].concat());
        let pbes2_params = encode_sequence(&[kdf_algid, cipher_algid].concat());
        let outer_algid = encode_sequence(&[oid_tlv(OID_PBES2), pbes2_params].concat());
        let ct = alloc::vec![0u8; 16];
        let blob = encode_sequence(&[outer_algid, encode_octet_string(&ct)].concat());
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
                encode_sequence(
                    &[oid_tlv(OID_HMAC_WITH_SHA256), crate::der::encode_null()].concat(),
                ),
            ]
            .concat(),
        );
        let kdf_algid = encode_sequence(&[oid_tlv(OID_PBKDF2), kdf_params].concat());
        let cipher_algid =
            encode_sequence(&[oid_tlv(OID_AES256_CBC_PAD), encode_octet_string(&iv)].concat());
        let pbes2_params = encode_sequence(&[kdf_algid, cipher_algid].concat());
        let outer_algid = encode_sequence(&[oid_tlv(OID_PBES2), pbes2_params].concat());
        let blob = encode_sequence(&[outer_algid, encode_octet_string(&ct)].concat());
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
            let prf = encode_sequence(
                &[oid_tlv(OID_HMAC_WITH_SHA256), crate::der::encode_null()].concat(),
            );
            let kdf_params = encode_sequence(
                &[
                    encode_octet_string(&salt),
                    encode_integer(&20_000u32.to_be_bytes()),
                    prf,
                ]
                .concat(),
            );
            let kdf_algid = encode_sequence(&[oid_tlv(OID_PBKDF2), kdf_params].concat());
            let nonce = [0u8; 12];
            let mut gcm_params = encode_octet_string(&nonce);
            if let Some(icv) = icvlen {
                gcm_params.extend_from_slice(&encode_integer(&icv.to_be_bytes()));
            }
            let cipher_algid =
                encode_sequence(&[oid_tlv(OID_AES256_GCM), encode_sequence(&gcm_params)].concat());
            let pbes2_params = encode_sequence(&[kdf_algid, cipher_algid].concat());
            let outer_algid = encode_sequence(&[oid_tlv(OID_PBES2), pbes2_params].concat());
            // 16 bytes of bogus ciphertext ‖ tag: enough to reach the AEAD.
            let ct = alloc::vec![0u8; 32];
            encode_sequence(&[outer_algid, encode_octet_string(&ct)].concat())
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
    /// refuse it entirely.
    #[test]
    fn reject_unsupported_prf() {
        let salt = [0u8; 16];
        // hmacWithSHA1 OID: 1.2.840.113549.2.7
        let hmac_sha1: &[u64] = &[1, 2, 840, 113549, 2, 7];
        let prf = encode_sequence(&[oid_tlv(hmac_sha1), crate::der::encode_null()].concat());
        let kdf_params = encode_sequence(
            &[
                encode_octet_string(&salt),
                encode_integer(&100_000u32.to_be_bytes()),
                prf,
            ]
            .concat(),
        );
        let kdf_algid = encode_sequence(&[oid_tlv(OID_PBKDF2), kdf_params].concat());
        let iv = [0u8; 16];
        let cipher_algid =
            encode_sequence(&[oid_tlv(OID_AES256_CBC_PAD), encode_octet_string(&iv)].concat());
        let pbes2_params = encode_sequence(&[kdf_algid, cipher_algid].concat());
        let outer_algid = encode_sequence(&[oid_tlv(OID_PBES2), pbes2_params].concat());
        let ct = alloc::vec![0u8; 16];
        let blob = encode_sequence(&[outer_algid, encode_octet_string(&ct)].concat());
        assert_eq!(
            decrypt(&blob, b"x").map(|_| ()),
            Err(Error::UnsupportedAlgorithm)
        );
    }

    /// Outer algorithm OID != PBES2 -> UnsupportedAlgorithm.
    #[test]
    fn reject_pbes1_outer_oid() {
        // pbeWithMD5AndDES-CBC -> 1.2.840.113549.1.5.3 (PBES1)
        let pbes1: &[u64] = &[1, 2, 840, 113549, 1, 5, 3];
        let outer_algid = encode_sequence(&[oid_tlv(pbes1), crate::der::encode_null()].concat());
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
        let aes128_cbc: &[u64] = &[2, 16, 840, 1, 101, 3, 4, 1, 2];
        let salt = [0u8; 16];
        let prf =
            encode_sequence(&[oid_tlv(OID_HMAC_WITH_SHA256), crate::der::encode_null()].concat());
        let kdf_params = encode_sequence(
            &[
                encode_octet_string(&salt),
                encode_integer(&100_000u32.to_be_bytes()),
                prf,
            ]
            .concat(),
        );
        let kdf_algid = encode_sequence(&[oid_tlv(OID_PBKDF2), kdf_params].concat());
        let iv = [0u8; 16];
        let cipher_algid =
            encode_sequence(&[oid_tlv(aes128_cbc), encode_octet_string(&iv)].concat());
        let pbes2_params = encode_sequence(&[kdf_algid, cipher_algid].concat());
        let outer_algid = encode_sequence(&[oid_tlv(OID_PBES2), pbes2_params].concat());
        let ct = alloc::vec![0u8; 16];
        let blob = encode_sequence(&[outer_algid, encode_octet_string(&ct)].concat());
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
    fn rejects_bad_pem() {
        // Not a PEM at all.
        assert_eq!(
            decrypt_pem("not pem", b"x").map(|_| ()),
            Err(Error::BadEncoding)
        );
        // Wrong label.
        let pem = "-----BEGIN PRIVATE KEY-----\nZm9v\n-----END PRIVATE KEY-----\n";
        assert_eq!(decrypt_pem(pem, b"x").map(|_| ()), Err(Error::BadEncoding));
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
        assert_eq!(integer_to_u32(&[0x80]), Err(Error::BadEncoding));
        assert_eq!(integer_to_u32(&[0xFF, 0x7F]), Err(Error::BadEncoding));
        // Non-minimal zero padding is rejected.
        assert_eq!(integer_to_u32(&[0x00, 0x00]), Err(Error::BadEncoding));
        assert_eq!(integer_to_u32(&[0x00, 0x7F]), Err(Error::BadEncoding));
        assert_eq!(integer_to_u32(&[0x00, 0x01, 0x00]), Err(Error::BadEncoding));
        // Empty body is rejected.
        assert_eq!(integer_to_u32(&[]), Err(Error::BadEncoding));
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
        assert_eq!(iteration_count_to_u32(&[0x80]), Err(Error::BadEncoding));
    }

    /// An over-wide keyLength INTEGER is a malformed envelope, not a weak
    /// KDF parameter: the error used to be `WeakKdfParameters` for every
    /// over-long INTEGER regardless of which field carried it.
    #[test]
    fn overlong_key_length_is_bad_encoding() {
        let salt = [0u8; 16];
        let prf =
            encode_sequence(&[oid_tlv(OID_HMAC_WITH_SHA256), crate::der::encode_null()].concat());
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
        let kdf_algid = encode_sequence(&[oid_tlv(OID_PBKDF2), kdf_params].concat());
        let iv = [0u8; 16];
        let cipher_algid =
            encode_sequence(&[oid_tlv(OID_AES256_CBC_PAD), encode_octet_string(&iv)].concat());
        let pbes2_params = encode_sequence(&[kdf_algid, cipher_algid].concat());
        let outer_algid = encode_sequence(&[oid_tlv(OID_PBES2), pbes2_params].concat());
        let ct = alloc::vec![0u8; 16];
        let blob = encode_sequence(&[outer_algid, encode_octet_string(&ct)].concat());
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
