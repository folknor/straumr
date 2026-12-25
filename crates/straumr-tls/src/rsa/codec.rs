//! PKCS#1 and PKCS#8 for runtime-sized RSA keys.
use super::key::{
    validate_crt_consistency, validate_private_components, validate_private_exponent,
    validate_public_params,
};
use super::{BoxedRsaPrivateKey, BoxedRsaPublicKey, RsaPolicy};
use crate::bignum::BoxedUint;
use alloc::vec::Vec;

use crate::Zeroizing;
use crate::der::{pem_decode, pem_encode};
use crate::x509::oid::RSA_ENCRYPTION;
use alloc::string::String;
const PUBLIC_LABEL: &str = "RSA PUBLIC KEY";

/// PKCS#1 DER for runtime-sized keys.
impl BoxedRsaPublicKey {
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
        let (n, bits) = seq.read_unsigned_integer_bits()?;
        let (e, exponent_bits) = seq.read_unsigned_integer_bits()?;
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
        let n = self.n.to_be_bytes(self.k);
        let e = self.e.to_be_bytes(self.e.bit_len().div_ceil(8).max(1));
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

/// PKCS#1 DER/PEM for runtime-sized private keys.
impl BoxedRsaPrivateKey {
    /// Parses a PKCS#1 `RSAPrivateKey` DER structure, retaining the modulus,
    /// public exponent, private exponent, and the prime factors (the CRT
    /// parameters `dP`/`dQ`/`qInv` - and a multi-prime key's `dᵢ`/`tᵢ` -
    /// are recomputed on the constant-time ladder, so the blob's copies are
    /// not used and need not round-trip). The primes enable base-blinding
    /// on the secret-side path.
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
    /// exponent outside `[1, n)`, primes `≤ 1` or even, repeated primes,
    /// a product of primes `≠ n`, and a `d` that does not invert `e` in
    /// every prime field (`e·dP ≢ 1 mod p−1`, `e·dQ ≢ 1 mod q−1`, and
    /// likewise `dᵢ`) - the relation the CRT path depends on. Any private
    /// INTEGER whose encoding is longer than `n`'s, a prime wider than `n`,
    /// or primes whose bit lengths cannot multiply out to `n`'s are rejected
    /// up front, before any bignum arithmetic runs on them.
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
        let multi = match seq.read_integer_bytes()? {
            [0] => false,
            [1] => true,
            _ => return Err(crate::der::Error::Malformed.into()),
        };
        let (n_der, modulus_bits) = seq.read_unsigned_integer_bits()?;
        let (e_der, exponent_bits) = seq.read_unsigned_integer_bits()?;
        super::key::check_public_sizes(modulus_bits, exponent_bits, policy)?;
        // Every private component is at most `n` (RFC 8017 §3.2), so its
        // minimal DER body is never longer than `n`'s. Bounding the raw
        // lengths up front keeps an oversized blob from reaching any
        // bignum arithmetic (see `validate_private_components`).
        if policy.max_primes < 2 {
            return Err(super::Error::PrimeCount);
        }
        let n_len = n_der.len();
        fn bounded<'a>(
            s: &mut crate::der::Reader<'a>,
            max_len: usize,
        ) -> Result<&'a [u8], super::Error> {
            let v = s.read_unsigned_integer_bytes()?;
            if v.len() > max_len {
                return Err(super::Error::InvalidKey);
            }
            Ok(v)
        }
        let n = BoxedUint::from_be_bytes(n_der);
        let e = BoxedUint::from_be_bytes(e_der);
        let d = BoxedUint::from_be_bytes(bounded(&mut seq, n_len)?);
        let p = BoxedUint::from_be_bytes(bounded(&mut seq, n_len)?);
        let q = BoxedUint::from_be_bytes(bounded(&mut seq, n_len)?);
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
                    return Err(super::Error::PrimeCount);
                }
                let mut info = infos.read_sequence()?;
                let r = BoxedUint::from_be_bytes(bounded(&mut info, n_len)?);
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
        validate_public_params(&n, &e, policy)?;
        validate_private_exponent(&n, &d)?;
        {
            let mut all: Vec<&BoxedUint> = alloc::vec![&p, &q];
            all.extend(other_primes.iter());
            validate_private_components(&n, &all)?;
            validate_crt_consistency(&e, &d, &all)?;
        }
        Ok(Self::from_components_with_other_primes(
            n,
            e,
            d,
            p,
            q,
            other_primes,
        ))
    }

    /// Decodes a PKCS#1 PEM private key (`-----BEGIN RSA PRIVATE KEY-----`).
    pub fn from_pkcs1_pem(pem: &str) -> Result<Self, super::Error> {
        Self::from_pkcs1_der(&Zeroizing::new(crate::der::pem_decode(
            pem,
            "RSA PRIVATE KEY",
        )?))
    }

    /// [`from_pkcs1_pem`](Self::from_pkcs1_pem) under `policy`.
    pub fn from_pkcs1_pem_with_policy(pem: &str, policy: &RsaPolicy) -> Result<Self, super::Error> {
        Self::from_pkcs1_der_with_policy(
            &Zeroizing::new(crate::der::pem_decode(pem, "RSA PRIVATE KEY")?),
            policy,
        )
    }

    /// Encodes the key as a PKCS#1 `RSAPrivateKey` DER structure with the CRT
    /// parameters `dP`, `dQ`, `qInv`: `version = 0` for a two-prime key,
    /// `version = 1` with `otherPrimeInfos` (`prime`, `exponent`,
    /// `coefficient` per extra prime) for a multi-prime one.
    ///
    /// # Panics
    /// Panics if the prime factors are not retained (i.e. the key was built via
    /// [`from_components`](Self::from_components)).
    ///
    /// The validating importers
    /// reject primes the CRT precomputation cannot use (even, equal, or
    /// below `5`), so every key they return re-exports a real `qInv`. Only a
    /// key assembled through the unvalidated `from_components_with_*`
    /// constructors from degenerate primes can reach the fallback that
    /// writes `qInv = 0`.
    pub fn to_pkcs1_der(&self) -> Vec<u8> {
        use crate::der::{encode_integer, tag};
        assert!(
            !self.p.is_zero() && !self.q.is_zero(),
            "to_pkcs1_der requires the prime factors"
        );
        let one = BoxedUint::from_u64(1);
        let dp = self.d.reduce(&self.p.sub(&one));
        let dq = self.d.reduce(&self.q.sub(&one));
        // Reuse the CRT precomputation's `qInv` (and the multi-prime `tᵢ`),
        // which are `q^(p−2) mod p` etc. through the constant-time
        // Montgomery ladder. A key whose primes are degenerate enough that
        // `derive_crt_boxed` refused them (even, tiny or equal) has no
        // meaningful coefficients; emit zero rather than run a
        // variable-time Euclid on the secret primes.
        let qinv = match self.crt.as_deref() {
            Some(crt) => crt.qinv.clone(),
            None => BoxedUint::zero(1),
        };
        // Every intermediate holding secret bytes (the big-endian limbs, the
        // encoded INTEGERs, the concatenated body) is allocated at its final
        // size and wiped on drop; only the returned encoding outlives this
        // call. (`BoxedUint` temporaries wipe themselves.)
        let int = |v: &BoxedUint| {
            Zeroizing::der_integer(&Zeroizing::new(
                v.to_be_bytes(v.bit_len().div_ceil(8).max(1)),
            ))
        };
        let multi = !self.other_primes.is_empty();
        let mut parts: Vec<Zeroizing<Vec<u8>>> = alloc::vec![
            encode_integer(&[u8::from(multi)]).into(),
            int(&self.public.n),
            int(&self.public.e),
            int(&self.d),
            int(&self.p),
            int(&self.q),
            int(&dp),
            int(&dq),
            int(&qinv),
        ];
        if multi {
            let mut infos: Vec<Zeroizing<Vec<u8>>> = Vec::with_capacity(self.other_primes.len());
            for (i, r) in self.other_primes.iter().enumerate() {
                let d_i = self.d.reduce(&r.sub(&one));
                let t_i = match self.crt.as_deref() {
                    Some(crt) => crt.others[i].t.clone(),
                    None => BoxedUint::zero(1),
                };
                let fields = [int(r), int(&d_i), int(&t_i)];
                let body = Zeroizing::der_concat(&[&fields[0], &fields[1], &fields[2]]);
                infos.push(Zeroizing::der_tlv(tag::SEQUENCE, &body));
            }
            let refs: Vec<&[u8]> = infos.iter().map(|v| v.as_slice()).collect();
            parts.push(Zeroizing::der_tlv(
                tag::SEQUENCE,
                &Zeroizing::der_concat(&refs),
            ));
        }
        let refs: Vec<&[u8]> = parts.iter().map(|v| v.as_slice()).collect();
        Zeroizing::der_tlv(tag::SEQUENCE, &Zeroizing::der_concat(&refs)).into_plain()
    }

    /// Encodes the key as a PKCS#1 PEM document.
    pub fn to_pkcs1_pem(&self) -> alloc::string::String {
        crate::der::pem_encode("RSA PRIVATE KEY", &Zeroizing::new(self.to_pkcs1_der()))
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
    ///
    /// # Panics
    /// Panics if the prime factors are absent, as for [Self::to_pkcs1_der].
    pub fn to_pkcs8_der(&self) -> Vec<u8> {
        use crate::der::{encode_integer, encode_null, encode_sequence, oid_tlv, tag};
        let algid = encode_sequence(&[oid_tlv(RSA_ENCRYPTION), encode_null()].concat());
        let pkcs1 = Zeroizing::new(self.to_pkcs1_der());
        let key = Zeroizing::der_tlv(tag::OCTET_STRING, &pkcs1);
        let body = Zeroizing::der_concat(&[&encode_integer(&[0]), &algid, &key]);
        Zeroizing::der_tlv(tag::SEQUENCE, &body).into_plain()
    }

    /// Encodes the key as a PKCS#8 PEM document
    /// (`-----BEGIN PRIVATE KEY-----`, RFC 7468). Distinct from the legacy
    /// `RSA PRIVATE KEY` label which carries a bare PKCS#1 body.
    pub fn to_pkcs8_pem(&self) -> alloc::string::String {
        crate::der::pem_encode("PRIVATE KEY", &Zeroizing::new(self.to_pkcs8_der()))
    }

    /// Parses an unencrypted PKCS#8 `PrivateKeyInfo` DER structure for an
    /// RSA private key. Checks v1 or v2 with matching RSAPublicKey, that the algorithm is
    /// `rsaEncryption` with explicit `NULL` parameters, and the inner OCTET
    /// STRING decodes as a valid PKCS#1 `RSAPrivateKey` (two-prime or
    /// multi-prime, see [`from_pkcs1_der`](Self::from_pkcs1_der)).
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
        let info = crate::der::pkcs8::PrivateKeyInfo::parse(der)?;
        Self::from_pkcs8_info(&info, policy)
    }

    pub(crate) fn from_pkcs8_info(
        info: &crate::der::pkcs8::PrivateKeyInfo<'_>,
        policy: &RsaPolicy,
    ) -> Result<Self, super::Error> {
        use crate::der::Error;
        // RSA imports follow RFC 5958 §2 strictly. Existing EC formats
        // additionally accept a v2 envelope with no public key.
        if info.alg_oid != RSA_ENCRYPTION
            || info.alg_params != Some(&[crate::der::tag::NULL, 0][..])
            || info.v2 != info.public_key.is_some()
        {
            return Err(Error::Malformed.into());
        }
        let key = Self::from_pkcs1_der_with_policy(info.private_key, policy)?;
        if info
            .public_key
            .is_some_and(|bits| bits != key.public_key().to_pkcs1_der())
        {
            return Err(Error::Malformed.into());
        }
        Ok(key)
    }

    /// Parses a PKCS#8 PEM document (`-----BEGIN PRIVATE KEY-----`,
    /// RFC 7468). The legacy `RSA PRIVATE KEY` PKCS#1 label is **not**
    /// accepted here - use [`from_pkcs1_pem`](Self::from_pkcs1_pem) for
    /// that form.
    pub fn from_pkcs8_pem(pem: &str) -> Result<Self, super::Error> {
        Self::from_pkcs8_der(&Zeroizing::new(crate::der::pem_decode(pem, "PRIVATE KEY")?))
    }

    /// [`from_pkcs8_pem`](Self::from_pkcs8_pem) under `policy`.
    pub fn from_pkcs8_pem_with_policy(pem: &str, policy: &RsaPolicy) -> Result<Self, super::Error> {
        Self::from_pkcs8_der_with_policy(
            &Zeroizing::new(crate::der::pem_decode(pem, "PRIVATE KEY")?),
            policy,
        )
    }

    /// Encrypts the PKCS#8 encoding under PBES2 (RFC 5958 §3 + RFC 8018
    /// §6.2) with caller-supplied parameters, returning the DER-encoded
    /// `EncryptedPrivateKeyInfo`. Errors as [`crate::der::pkcs8::pbes2::encrypt`].
    pub fn to_pkcs8_der_encrypted(
        &self,
        password: &[u8],
        params: &crate::der::pkcs8::pbes2::Pbes2Params,
        rng: &mut (impl crate::rng::RngCore + crate::rng::CryptoRng),
    ) -> Result<Vec<u8>, crate::der::pkcs8::pbes2::Error> {
        crate::der::pkcs8::pbes2::encrypt(
            &Zeroizing::new(self.to_pkcs8_der()),
            password,
            params,
            rng,
        )
    }

    /// PEM-wrapped variant of [`Self::to_pkcs8_der_encrypted`]
    /// (`-----BEGIN ENCRYPTED PRIVATE KEY-----`, RFC 7468 §11).
    pub fn to_pkcs8_pem_encrypted(
        &self,
        password: &[u8],
        params: &crate::der::pkcs8::pbes2::Pbes2Params,
        rng: &mut (impl crate::rng::RngCore + crate::rng::CryptoRng),
    ) -> Result<alloc::string::String, crate::der::pkcs8::pbes2::Error> {
        crate::der::pkcs8::pbes2::encrypt_pem(
            &Zeroizing::new(self.to_pkcs8_der()),
            password,
            params,
            rng,
        )
    }

    /// Parses an `EncryptedPrivateKeyInfo` DER and decrypts it back to a
    /// PKCS#8 RSA private key. An envelope that is not opened is
    /// [`Error::Decryption`](super::Error::Decryption) with the cause. It is
    /// read under
    /// [`Pbes2Limits::DEFAULT`](crate::der::pkcs8::pbes2::Pbes2Limits::DEFAULT);
    /// for other limits use [`AnyPrivateKey`](crate::x509::AnyPrivateKey).
    pub fn from_pkcs8_der_encrypted(der: &[u8], password: &[u8]) -> Result<Self, super::Error> {
        Self::from_pkcs8_der_encrypted_with_policy(der, password, &RsaPolicy::DEFAULT)
    }

    /// [`from_pkcs8_der_encrypted`](Self::from_pkcs8_der_encrypted) under `policy`.
    pub fn from_pkcs8_der_encrypted_with_policy(
        der: &[u8],
        password: &[u8],
        policy: &RsaPolicy,
    ) -> Result<Self, super::Error> {
        use crate::der::pkcs8::pbes2::{Pbes2Limits, decrypt_private_key};
        let inner = decrypt_private_key(der, password, &Pbes2Limits::DEFAULT)
            .map_err(super::Error::Decryption)?;
        Self::from_pkcs8_der_with_policy(&inner, policy)
    }
}
