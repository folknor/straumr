use super::*;
/// Caller-supplied envelope parameters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pbes2Params {
    /// Choice of key-derivation function and its tuning parameters.
    pub(super) kdf: ValidatedKdf,
    /// Choice of underlying cipher.
    pub(super) cipher: CipherChoice,
    /// Salt length in bytes. RFC 8018 §A.2: 8-byte minimum, 16 is plenty.
    pub(super) salt_len: usize,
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

impl Pbes2Params {
    /// Validate the writer profile before serializing any key or drawing entropy.
    pub fn new(
        prf: Prf,
        iterations: u32,
        cipher: CipherChoice,
        salt_len: usize,
    ) -> Result<Self, ParameterError> {
        let profile = Pbes2Limits::WRITE;
        profile.validate_salt_len(salt_len)?;
        let iterations = profile.validate_iterations(iterations)?;
        Ok(Self {
            kdf: ValidatedKdf { prf, iterations },
            cipher,
            salt_len,
        })
    }

    /// HMAC digest.
    pub const fn prf(&self) -> Prf {
        self.kdf.prf
    }
    /// PBKDF2 iteration count.
    pub const fn iterations(&self) -> u32 {
        self.kdf.iterations.get()
    }
    /// Selected cipher.
    pub const fn cipher(&self) -> CipherChoice {
        self.cipher
    }
    /// Salt bytes generated per envelope.
    pub const fn salt_len(&self) -> usize {
        self.salt_len
    }
}

impl Default for Pbes2Params {
    fn default() -> Self {
        Self::new(
            Prf::Sha256,
            Self::DEFAULT_ITERATIONS,
            CipherChoice::Aes256Gcm,
            16,
        )
        .expect("the default writer fits the write profile")
    }
}

/// Ciphers a reader accepts. GCM is always available.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CipherPolicy {
    GcmOnly,
    GcmAndCbc,
}

/// PBKDF2 parameter limits and the cipher policy for reading envelopes.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Pbes2Limits {
    /// The smallest PBKDF2 salt length accepted, in bytes. Empty salts are always rejected.
    pub(super) min_salt_len: usize,
    /// The smallest PBKDF2 iteration count accepted.
    pub(super) min_iterations: u32,
    /// The largest PBKDF2 iteration count accepted. The count is
    /// attacker-controlled, so without a cap a crafted blob can demand ~2.1
    /// billion iterations of CPU work before anything is decrypted.
    pub(super) max_iterations: u32,
    /// Whether unauthenticated `aes256-CBC-PAD` envelopes are opened (see
    /// the module docs on padding oracles).
    pub(super) ciphers: CipherPolicy,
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
        ciphers: CipherPolicy::GcmAndCbc,
    };

    /// Writer profile. Both supported ciphers may be selected explicitly.
    pub const WRITE: Self = Self {
        min_iterations: Pbes2Params::MIN_ITERATIONS,
        ..Self::DEFAULT
    };

    /// Construct inclusive bounds. Zero minima, reversed iteration ranges
    /// and salt minima above the absolute cap are configuration errors.
    pub const fn new(
        min_salt_len: usize,
        iterations: core::ops::RangeInclusive<u32>,
        ciphers: CipherPolicy,
    ) -> Result<Self, InvalidLimits> {
        let (min_iterations, max_iterations) = (*iterations.start(), *iterations.end());
        if min_salt_len == 0
            || min_salt_len > Pbes2Params::MAX_SALT_LEN
            || min_iterations == 0
            || max_iterations < min_iterations
        {
            return Err(InvalidLimits);
        }
        Ok(Self {
            min_salt_len,
            min_iterations,
            max_iterations,
            ciphers,
        })
    }
    /// Minimum salt length in bytes.
    pub const fn min_salt_len(self) -> usize {
        self.min_salt_len
    }
    /// Lower inclusive iteration bound.
    pub const fn min_iterations(self) -> u32 {
        self.min_iterations
    }
    /// Upper inclusive iteration bound.
    pub const fn max_iterations(self) -> u32 {
        self.max_iterations
    }
    /// Whether unauthenticated CBC envelopes are accepted.
    pub const fn allow_cbc(self) -> bool {
        matches!(self.ciphers, CipherPolicy::GcmAndCbc)
    }
    /// Restrict this reader to authenticated envelopes when decrypting.
    pub const fn gcm_only(self) -> Self {
        Self {
            ciphers: CipherPolicy::GcmOnly,
            ..self
        }
    }

    pub(super) fn validate_salt_len(&self, salt_len: usize) -> Result<(), ParameterError> {
        if !(self.min_salt_len..=Pbes2Params::MAX_SALT_LEN).contains(&salt_len) {
            return Err(ParameterError::SaltLength {
                actual: salt_len,
                min: self.min_salt_len,
                max: Pbes2Params::MAX_SALT_LEN,
            });
        }
        Ok(())
    }

    pub(super) fn validate_iterations(
        &self,
        iterations: u32,
    ) -> Result<NonZeroU32, ParameterError> {
        let min = self.min_iterations;
        let max = self.max_iterations;
        NonZeroU32::new(iterations)
            .filter(|count| (min..=max).contains(&count.get()))
            .ok_or(ParameterError::IterationsOutOfRange {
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
