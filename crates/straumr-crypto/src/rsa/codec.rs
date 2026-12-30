//! PKCS#1 and PKCS#8 for runtime-sized RSA keys.
use super::key::{CheckedPublicParts, CrtInput, Factors};
use super::{RsaPolicy, RsaPrivateKey, RsaPublicKey};
use crate::bignum::BoxedUint;
use alloc::vec::Vec;

use crate::der::{PemLabel, pem_decode, pem_decode_secret, pem_encode, pem_encode_secret};
use crate::{SecretBytes, SecretPem, Zeroizing};
use alloc::string::String;
const PUBLIC_LABEL: PemLabel = PemLabel::RsaPublicKey;

/// PKCS#1 DER for runtime-sized keys.
impl RsaPublicKey {
    /// Parses a PKCS#1 `RSAPublicKey` DER structure (`SEQUENCE { n, e }`)
    /// under [`RsaPolicy::DEFAULT`].
    pub fn from_pkcs1_der(der: &[u8]) -> Result<Self, super::Error> {
        Self::from_pkcs1_der_with_policy(der, &RsaPolicy::DEFAULT)
    }

    /// [`from_pkcs1_der`](Self::from_pkcs1_der) under `policy`
    /// ([`RsaPolicy::LEGACY`] reads keys down to 256 bits).
    pub fn from_pkcs1_der_with_policy(
        der: &[u8],
        policy: &RsaPolicy,
    ) -> Result<Self, super::Error> {
        let mut reader = crate::der::Reader::new(der);
        let mut seq = reader.read_sequence()?;
        let n = seq.read_unsigned_integer()?;
        let bits = n.bit_len();
        let n = n.body();
        let e = seq.read_unsigned_integer()?;
        let exponent_bits = e.bit_len();
        let e = e.body();
        seq.finish()?;
        reader.finish()?;
        super::key::check_public_sizes(bits, exponent_bits, policy)?;
        let n = BoxedUint::from_be_bytes(n);
        let e = BoxedUint::from_be_bytes(e);
        Self::try_new_with_policy(n, e, policy)
    }

    /// Encodes the key as a PKCS#1 `RSAPublicKey` DER structure.
    pub fn to_pkcs1_der(&self) -> Vec<u8> {
        use crate::der::{encode_integer, encode_sequence};
        let n = self.modulus().minimal_be_bytes();
        let e = self.exponent().minimal_be_bytes();
        encode_sequence(&[encode_integer(&n), encode_integer(&e)].concat())
    }

    /// Encodes the key as a PKCS#1 PEM document (`-----BEGIN RSA PUBLIC KEY-----`).
    pub fn to_pkcs1_pem(&self) -> String {
        pem_encode(PUBLIC_LABEL, &self.to_pkcs1_der())
    }

    /// Decodes a PKCS#1 PEM public key.
    pub fn from_pkcs1_pem(pem: &str) -> Result<Self, super::Error> {
        Self::from_pkcs1_pem_with_policy(pem, &RsaPolicy::DEFAULT)
    }

    /// [`from_pkcs1_pem`](Self::from_pkcs1_pem) under `policy`.
    pub fn from_pkcs1_pem_with_policy(pem: &str, policy: &RsaPolicy) -> Result<Self, super::Error> {
        Self::from_pkcs1_der_with_policy(&pem_decode(pem, PUBLIC_LABEL)?, policy)
    }
}

crate::keys::pkcs8::pkcs8_writers!(RsaPrivateKey);

/// PKCS#1 DER/PEM for runtime-sized private keys.
impl RsaPrivateKey {
    /// Parses a PKCS#1 `RSAPrivateKey` DER structure, retaining the modulus,
    /// public exponent, private exponent, and the prime factors (the CRT
    /// parameters `dP`/`dQ`/`qInv` - and a multi-prime key's `dᵢ`/`tᵢ` -
    /// are recomputed, so the blob's copies are
    /// not used and need not round-trip).
    ///
    /// Both RFC 8017 A.1.2 forms are accepted: `version = 0` (two-prime, no
    /// `otherPrimeInfos`) and `version = 1` (multi-prime, with a non-empty
    /// `otherPrimeInfos SEQUENCE OF { prime, exponent, coefficient }`, at
    /// most [`RsaPolicy::max_primes`] primes in total). A version that does
    /// not match the presence of `otherPrimeInfos`, or any other version, is
    /// rejected.
    ///
    /// Under [`RsaPolicy::DEFAULT`], rejects moduli outside 1024..=16384
    /// bits, degenerate public exponents (`e < 3`, even, `≥ n`, or
    /// `≥ 2^256`), a private
    /// exponent outside `[1, n)`, primes that are even or below 5, two that are the
    /// same or have a divisor in common, a product of primes `≠ n`, and a `d` that
    /// does not invert `e` in every prime field (`e·dP ≢ 1 mod p−1`, `e·dQ ≢ 1 mod q−1`, and
    /// likewise `dᵢ`) - the relation the CRT path depends on. Whether the primes are
    /// prime is not tested. Any private
    /// INTEGER whose encoding is longer than `n`'s, a prime wider than `n`,
    /// or primes whose bit lengths add up to too many for `n` are rejected
    /// before the primes are multiplied.
    pub fn from_pkcs1_der(der: &[u8]) -> Result<Self, super::Error> {
        Self::from_pkcs1_der_with_policy(der, &RsaPolicy::DEFAULT)
    }

    /// [`from_pkcs1_der`](Self::from_pkcs1_der) under `policy`. Every
    /// consistency check runs whatever the policy; only the size, exponent
    /// and prime-count bounds move.
    pub fn from_pkcs1_der_with_policy(
        der: &[u8],
        policy: &RsaPolicy,
    ) -> Result<Self, super::Error> {
        let mut reader = crate::der::Reader::new(der);
        let mut seq = reader.read_sequence()?;
        // RFC 8017 A.1.2: `version` is 0 for the two-prime structure, 1 for
        // the multi-prime form with `otherPrimeInfos`. Anything but a
        // canonical 0 or 1 is rejected.
        let multi = match seq.read_integer_body()? {
            [0] => false,
            [1] => true,
            _ => return Err(crate::der::Error::Malformed.into()),
        };
        let n_der = seq.read_unsigned_integer()?;
        let modulus_bits = n_der.bit_len();
        let n_der = n_der.body();
        let e_der = seq.read_unsigned_integer()?;
        let exponent_bits = e_der.bit_len();
        let e_der = e_der.body();
        super::key::check_public_sizes(modulus_bits, exponent_bits, policy)?;
        // Every private component is at most `n` (RFC 8017 §3.2), so its
        // minimal DER body is never longer than `n`'s. Bounding the raw
        // lengths up front keeps an oversized blob from reaching any
        // bignum arithmetic (see `validate_private_components`).
        if policy.max_primes < 2 {
            return Err(super::Error::PrimeCount {
                observed: 2,
                max: policy.max_primes,
            });
        }
        let n_len = n_der.len();
        fn bounded<'a>(
            s: &mut crate::der::Reader<'a>,
            max_len: usize,
        ) -> Result<&'a [u8], super::Error> {
            let v = s.read_unsigned_integer()?.body();
            if v.len() > max_len {
                return Err(super::Error::InvalidKey);
            }
            Ok(v)
        }
        let n = BoxedUint::from_be_bytes(n_der);
        let e = BoxedUint::from_be_bytes(e_der);
        let d = crate::bignum::SecretInt::from_be_bytes(bounded(&mut seq, n_len)?);
        let p = crate::bignum::SecretInt::from_be_bytes(bounded(&mut seq, n_len)?);
        let q = crate::bignum::SecretInt::from_be_bytes(bounded(&mut seq, n_len)?);
        let _dp = bounded(&mut seq, n_len)?;
        let _dq = bounded(&mut seq, n_len)?;
        let _qinv = bounded(&mut seq, n_len)?;
        // otherPrimeInfos: "shall be omitted if version is 0 and shall
        // contain at least one instance of OtherPrimeInfo if version is 1".
        let mut other_primes = Vec::new();
        if multi {
            let mut infos = seq.read_sequence()?;
            while !infos.is_empty() {
                if other_primes.len() + 2 >= policy.max_primes {
                    return Err(super::Error::PrimeCount {
                        observed: other_primes.len() + 3,
                        max: policy.max_primes,
                    });
                }
                let mut info = infos.read_sequence()?;
                let r = crate::bignum::SecretInt::from_be_bytes(bounded(&mut info, n_len)?);
                let _d_i = bounded(&mut info, n_len)?;
                let _t_i = bounded(&mut info, n_len)?;
                info.finish()?;
                other_primes.push(r);
            }
            if other_primes.is_empty() {
                return Err(crate::der::Error::Malformed.into());
            }
        }
        seq.finish()?;
        reader.finish()?;
        Self::assemble(
            CheckedPublicParts::new(n, e, policy)?,
            d,
            Factors {
                p,
                q,
                others: other_primes,
            },
            CrtInput::Rebuild,
        )
    }

    /// Decodes a PKCS#1 PEM private key (`-----BEGIN RSA PRIVATE KEY-----`).
    pub fn from_pkcs1_pem(pem: &str) -> Result<Self, super::Error> {
        Self::from_pkcs1_der(&pem_decode_secret(pem, PemLabel::RsaPrivateKey)?)
    }

    /// [`from_pkcs1_pem`](Self::from_pkcs1_pem) under `policy`.
    pub fn from_pkcs1_pem_with_policy(pem: &str, policy: &RsaPolicy) -> Result<Self, super::Error> {
        Self::from_pkcs1_der_with_policy(&pem_decode_secret(pem, PemLabel::RsaPrivateKey)?, policy)
    }

    /// Encodes the key as a PKCS#1 `RSAPrivateKey` DER structure with the CRT
    /// parameters `dP`, `dQ`, `qInv`: `version = 0` for a two-prime key,
    /// `version = 1` with `otherPrimeInfos` (`prime`, `exponent`,
    /// `coefficient` per extra prime) for a multi-prime one.
    pub fn to_pkcs1_der(&self) -> SecretBytes {
        use crate::der::tag;
        let crt = &self.crt;
        // Every intermediate holding secret bytes (the big-endian limbs, the
        // encoded INTEGERs, the concatenated body) is allocated at its final
        // size and wiped on drop; only the returned encoding outlives this
        // call. (`BoxedUint` temporaries wipe themselves.)
        let int = |v: &BoxedUint| {
            let mut octets = Zeroizing::new(alloc::vec![0; v.bit_len().div_ceil(8).max(1)]);
            v.write_be_bytes(&mut octets)
                .expect("width from bit length");
            crate::der::SecretWriter::integer(&octets)
        };
        let multi = !crt.others.is_empty();
        let mut parts: Vec<SecretBytes> = alloc::vec![
            crate::der::SecretWriter::integer(&[u8::from(multi)]),
            int(self.public.modulus()),
            int(self.public.exponent()),
            int(self.d.arithmetic()),
            int(crt.p.value.arithmetic()),
            int(crt.q.value.arithmetic()),
            int(crt.p.power.exponent().arithmetic()),
            int(crt.q.power.exponent().arithmetic()),
            int(crt.qinv.integer()),
        ];
        if multi {
            let mut infos: Vec<SecretBytes> = Vec::with_capacity(crt.others.len());
            for other in &crt.others {
                let fields = [
                    int(other.factor.value.arithmetic()),
                    int(other.factor.power.exponent().arithmetic()),
                    int(other.t.integer()),
                ];
                let body = crate::der::SecretWriter::concat(&[&fields[0], &fields[1], &fields[2]]);
                infos.push(crate::der::SecretWriter::tlv(tag::SEQUENCE, &body));
            }
            let refs: Vec<&[u8]> = infos.iter().map(AsRef::as_ref).collect();
            parts.push(crate::der::SecretWriter::tlv(
                tag::SEQUENCE,
                &crate::der::SecretWriter::concat(&refs),
            ));
        }
        let refs: Vec<&[u8]> = parts.iter().map(AsRef::as_ref).collect();
        crate::der::SecretWriter::tlv(tag::SEQUENCE, &crate::der::SecretWriter::concat(&refs))
    }

    /// Encodes the key as a PKCS#1 PEM document.
    pub fn to_pkcs1_pem(&self) -> SecretPem {
        pem_encode_secret(PemLabel::RsaPrivateKey, &self.to_pkcs1_der())
    }

    /// Encodes the key as an unencrypted PKCS#8 `PrivateKeyInfo` DER
    /// structure (RFC 5958 §2):
    ///
    /// ```text
    /// PrivateKeyInfo ::= SEQUENCE {
    ///     version INTEGER (0),
    ///     privateKeyAlgorithm AlgorithmIdentifier,  -- rsaEncryption + NULL
    ///     privateKey OCTET STRING                   -- the PKCS#1 DER
    /// }
    /// ```
    ///
    /// Use [Self::to_pkcs8_der_encrypted] for password-based encryption.
    pub fn to_pkcs8_der(&self) -> SecretBytes {
        let algorithm = crate::keys::Codec::Rsa.fixed();
        crate::keys::pkcs8::encode(&algorithm, &self.to_pkcs1_der())
    }

    /// Parses an unencrypted PKCS#8 `PrivateKeyInfo` DER structure (see
    /// [`keys::pkcs8`](crate::keys::pkcs8)) for an RSA private key. The
    /// algorithm has to be `rsaEncryption` with explicit `NULL` parameters.
    /// Any other, `id-RSASSA-PSS` among them, is
    /// [`Error::UnexpectedAlgorithm`](super::Error::UnexpectedAlgorithm).
    /// The inner OCTET STRING has to decode as a valid PKCS#1 `RSAPrivateKey`
    /// (two-prime or multi-prime, see [`from_pkcs1_der`](Self::from_pkcs1_der)),
    /// and a public key beside it has to be its own.
    ///
    /// Encrypted PKCS#8 (`EncryptedPrivateKeyInfo`, RFC 5958 §3) is rejected
    /// at the outer SEQUENCE - its first field is an `AlgorithmIdentifier`,
    /// not the version INTEGER.
    pub fn from_pkcs8_der(der: &[u8]) -> Result<Self, super::Error> {
        Self::from_pkcs8_der_with_policy(der, &RsaPolicy::DEFAULT)
    }

    /// [`from_pkcs8_der`](Self::from_pkcs8_der) under `policy`.
    pub fn from_pkcs8_der_with_policy(
        der: &[u8],
        policy: &RsaPolicy,
    ) -> Result<Self, super::Error> {
        let info = crate::keys::pkcs8::PrivateKeyInfo::parse(der)?;
        Self::from_pkcs8_info(&info, policy)
    }

    pub(crate) fn from_pkcs8_info(
        info: &crate::keys::pkcs8::PrivateKeyInfo<'_>,
        policy: &RsaPolicy,
    ) -> Result<Self, super::Error> {
        if crate::keys::Codec::of(info.algorithm().oid()) != Some(crate::keys::Codec::Rsa) {
            return Err(super::Error::UnexpectedAlgorithm);
        }
        crate::keys::Codec::Rsa.check_fixed(info.algorithm())?;
        let key = Self::from_pkcs1_der_with_policy(info.private_key(), policy)?;
        // DER has one encoding of a public key, so there is nothing to parse. A policy
        // would only complain of a modulus that is not that of this key.
        if info
            .public_key()
            .is_some_and(|bits| bits != key.public_key().to_pkcs1_der())
        {
            return Err(super::Error::InvalidKey);
        }
        Ok(key)
    }

    /// Parses a PKCS#8 PEM document (`-----BEGIN PRIVATE KEY-----`,
    /// RFC 7468). The legacy `RSA PRIVATE KEY` PKCS#1 label is **not**
    /// accepted here - use [`from_pkcs1_pem`](Self::from_pkcs1_pem) for
    /// that form.
    pub fn from_pkcs8_pem(pem: &str) -> Result<Self, super::Error> {
        Self::from_pkcs8_der(&pem_decode_secret(pem, PemLabel::PrivateKey)?)
    }

    /// [`from_pkcs8_pem`](Self::from_pkcs8_pem) under `policy`.
    pub fn from_pkcs8_pem_with_policy(pem: &str, policy: &RsaPolicy) -> Result<Self, super::Error> {
        Self::from_pkcs8_der_with_policy(&pem_decode_secret(pem, PemLabel::PrivateKey)?, policy)
    }

    /// Parses an `EncryptedPrivateKeyInfo` DER and decrypts it back to a
    /// PKCS#8 RSA private key. An envelope that is not opened is
    /// [`Error::Decryption`](super::Error::Decryption) with the cause. It is
    /// read under
    /// [`Pbes2Limits::DEFAULT`](crate::keys::pbes2::Pbes2Limits::DEFAULT);
    /// for other limits use [`AnyPrivateKey`](crate::keys::AnyPrivateKey).
    pub fn from_pkcs8_der_encrypted(der: &[u8], password: &[u8]) -> Result<Self, super::Error> {
        Self::from_pkcs8_der_encrypted_with_policy(der, password, &RsaPolicy::DEFAULT)
    }

    /// [`from_pkcs8_der_encrypted`](Self::from_pkcs8_der_encrypted) under `policy`.
    pub fn from_pkcs8_der_encrypted_with_policy(
        der: &[u8],
        password: &[u8],
        policy: &RsaPolicy,
    ) -> Result<Self, super::Error> {
        use crate::keys::pbes2::{Pbes2Limits, decrypt_private_key};
        decrypt_private_key(der, password, &Pbes2Limits::DEFAULT, |info, _| {
            Self::from_pkcs8_info(info, policy)
        })
        .map_err(super::Error::Decryption)?
    }
}
