use super::*;
/// The parameters of an algorithm that has a SEQUENCE of them.
pub(super) fn parameter_sequence<'a>(
    algorithm: &AlgorithmIdentifier<'a>,
) -> Result<Reader<'a>, Error> {
    Ok(algorithm.parameters().read_sequence()?)
}

/// Decodes the key derivation, returning the chosen KDF + its salt. Enforces
/// PBKDF2 + a supported PRF + the iteration-count range of `limits`.
pub(super) fn parse_kdf<'a>(
    algorithm: &AlgorithmIdentifier<'a>,
    limits: &Pbes2Limits,
) -> Result<(ValidatedKdf, &'a [u8]), Error> {
    if algorithm.oid() != algorithm_oid::PBKDF2 {
        return Err(Error::UnsupportedKdf);
    }

    // PBKDF2-params SEQUENCE { salt OCTET STRING, iterationCount INTEGER,
    //                         keyLength INTEGER OPTIONAL,
    //                         prf AlgorithmIdentifier DEFAULT hmacWithSHA1 }
    let mut p = parameter_sequence(algorithm)?;
    let salt = p.read_octet_string()?;
    limits.validate_salt_len(salt.len())?;
    let iter_bytes = p.read_integer_body()?;
    let iterations = iteration_count_to_u32(iter_bytes)?;
    let iterations = limits.validate_iterations(iterations)?;

    // Optional keyLength: skip if present (we always derive 32 bytes for
    // AES-256). If declared, sanity-check it.
    if let Some(tag) = p.peek_tag()
        && tag == crate::der::tag::INTEGER
    {
        let kl_bytes = p.read_integer_body()?;
        let kl = integer_to_u32(kl_bytes)?;
        if kl as usize != KEY_LEN {
            return Err(Error::KeyLength);
        }
    }

    if p.is_empty() {
        // DEFAULT hmacWithSHA1 - too weak for us.
        return Err(Error::UnsupportedPrf);
    }
    let prf = AlgorithmIdentifier::read(&mut p)?;
    p.finish()?;
    let kdf = ValidatedKdf {
        prf: Prf::parse(prf.oid())?,
        iterations,
    };
    // The parameters of these two are NULL per RFC 8018 §B.1.2; accept absent too for
    // lenient parsing. Another PRF can have some of its own.
    prf.null_or_nothing()?;
    Ok((kdf, salt))
}

pub(super) enum CipherParams {
    Aes256Gcm { nonce: Nonce96 },
    Aes256Cbc { iv: [u8; Cbc::BLOCK_LEN] },
}

impl CipherChoice {
    pub(super) fn oid(self) -> crate::der::Oid<'static> {
        match self {
            Self::Aes256Cbc => algorithm_oid::AES256_CBC_PAD,
            Self::Aes256Gcm => algorithm_oid::AES256_GCM,
        }
    }
}

impl CipherParams {
    pub(super) fn generate(
        choice: CipherChoice,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<Self, Error> {
        match choice {
            CipherChoice::Aes256Gcm => {
                let mut iv = [0u8; Nonce96::LEN];
                rng.try_fill_bytes(&mut iv).map_err(Error::Entropy)?;
                Ok(Self::Aes256Gcm { nonce: Nonce96(iv) })
            }
            CipherChoice::Aes256Cbc => {
                let mut iv = [0u8; Cbc::BLOCK_LEN];
                rng.try_fill_bytes(&mut iv).map_err(Error::Entropy)?;
                Ok(Self::Aes256Cbc { iv })
            }
        }
    }

    pub(super) fn encode(&self) -> Vec<u8> {
        match self {
            Self::Aes256Gcm { nonce } => encode_aes256_gcm_algid(&nonce.0),
            Self::Aes256Cbc { iv } => encode_aes256_cbc_algid(iv),
        }
    }

    pub(super) fn parse(algorithm: &AlgorithmIdentifier<'_>) -> Result<CipherParams, Error> {
        let oid = algorithm.oid();
        if oid == CipherChoice::Aes256Cbc.oid() {
            let iv = algorithm.parameters().read_octet_string()?;
            let Ok(iv) = iv.try_into() else {
                return Err(Error::BadEncoding);
            };
            Ok(CipherParams::Aes256Cbc { iv })
        } else if oid == CipherChoice::Aes256Gcm.oid() {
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
                integer_to_u32(gcm.read_integer_body()?)?
            } else {
                12
            };
            // We only support a 16-byte tag (RFC 5084 strongly recommends 16;
            // anything else opens us to truncation attacks).
            if icv as usize != AeadTag::LEN {
                return Err(Error::TagLength);
            }
            gcm.finish()?;
            let Ok(nonce) = nonce.try_into() else {
                return Err(Error::BadEncoding);
            };
            let nonce = Nonce96(nonce);
            Ok(CipherParams::Aes256Gcm { nonce })
        } else {
            Err(Error::UnsupportedCipher)
        }
    }
}

/// Reads an unsigned DER `INTEGER` body. A value too wide for `u32`
/// gives [`Error::BadEncoding`].
///
/// Used for the fields whose out-of-range value is simply a malformed
/// envelope (keyLength, GCM ICV length); the iteration count goes through
/// [`iteration_count_to_u32`] so that an absurd count is reported as a KDF
/// parameter problem instead.
pub(super) fn integer_to_u32(bytes: &[u8]) -> Result<u32, Error> {
    integer_to_u32_or(bytes, Error::BadEncoding)
}

/// [`integer_to_u32`] for the PBKDF2 iteration count: a value wider than 32
/// bits is above any sane ceiling, so it is classified as
/// [`Error::IterationOverflow`] rather than a bare encoding error.
pub(super) fn iteration_count_to_u32(bytes: &[u8]) -> Result<u32, Error> {
    integer_to_u32_or(bytes, Error::IterationOverflow)
}

pub(super) fn integer_to_u32_or(bytes: &[u8], too_big: Error) -> Result<u32, Error> {
    crate::der::unsigned_u32(bytes)?.ok_or(too_big)
}

/// Encodes PBKDF2 parameters with explicit PRF.
pub(super) fn encode_pbkdf2_algid(salt: &[u8], kdf: &ValidatedKdf) -> Vec<u8> {
    let iterations = kdf.iterations.get();
    let prf_oid = kdf.prf.oid();
    // PRF: SEQUENCE { OID hmacWithSHAxxx, NULL parameters }.
    let prf = algorithm_identifier(prf_oid, crate::der::Parameters::Null);
    let iter_be = iterations.to_be_bytes();
    let params =
        encode_sequence(&[encode_octet_string(salt), encode_integer(&iter_be), prf].concat());
    algorithm_identifier(
        algorithm_oid::PBKDF2,
        crate::der::Parameters::element(&params).expect("one encoded parameter"),
    )
}

/// Encodes the AES-256-CBC-PAD cipher AlgorithmIdentifier.
pub(super) fn encode_aes256_cbc_algid(iv: &[u8; Cbc::BLOCK_LEN]) -> Vec<u8> {
    algorithm_identifier(
        CipherChoice::Aes256Cbc.oid(),
        crate::der::Parameters::element(&encode_octet_string(iv)).expect("one encoded parameter"),
    )
}

/// Encodes the AES-256-GCM cipher AlgorithmIdentifier (RFC 5084).
pub(super) fn encode_aes256_gcm_algid(nonce: &[u8; Nonce96::LEN]) -> Vec<u8> {
    // GCMParameters SEQUENCE { nonce OCTET STRING, icvlen INTEGER }.
    // We always emit icvlen = 16 (omitting the field would mean DEFAULT
    // 12; explicit 16 is unambiguous and within our supported set).
    let icvlen_be = AeadTag::LEN.to_be_bytes();
    let params =
        encode_sequence(&[encode_octet_string(nonce), encode_integer(&icvlen_be)].concat());
    algorithm_identifier(
        CipherChoice::Aes256Gcm.oid(),
        crate::der::Parameters::element(&params).expect("one encoded parameter"),
    )
}
