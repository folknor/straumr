//! PKCS#1 for runtime-sized RSA keys.
use super::key::Factors;
use super::{ModulusSizes, RsaPrivateKey, RsaPublicKey};
use crate::bignum::BoxedUint;
use alloc::vec::Vec;

use crate::SecretBytes;
use straumr_base::wipe::Zeroizing;

/// PKCS#1 DER for runtime-sized keys.
impl RsaPublicKey {
    /// Parses a PKCS#1 `RSAPublicKey` DER structure (`SEQUENCE { n, e }`)
    /// with [`ModulusSizes::DEFAULT`].
    pub fn from_pkcs1_der(der: &[u8]) -> Result<Self, super::Error> {
        Self::from_pkcs1_der_with_sizes(der, ModulusSizes::DEFAULT)
    }

    /// [`from_pkcs1_der`](Self::from_pkcs1_der) with a modulus among `sizes`
    /// ([`ModulusSizes::SUPPORTED`] reads keys down to 256 bits).
    pub fn from_pkcs1_der_with_sizes(
        der: &[u8],
        sizes: ModulusSizes,
    ) -> Result<Self, super::Error> {
        Self::read_pkcs1(crate::der::Reader::key(der), sizes)
    }

    pub(crate) fn read_pkcs1(
        mut reader: crate::der::Reader<'_>,
        sizes: ModulusSizes,
    ) -> Result<Self, super::Error> {
        let mut seq = reader.read_sequence()?;
        let n = seq.read_unsigned_integer()?;
        let bits = n.bit_len();
        let n = n.body();
        let e = seq.read_unsigned_integer()?;
        let exponent_bits = e.bit_len();
        let e = e.body();
        seq.finish()?;
        reader.finish()?;
        super::key::check_public_sizes(bits, exponent_bits, sizes)?;
        let n = BoxedUint::from_be_bytes(n);
        let e = BoxedUint::from_be_bytes(e);
        Self::try_new_with_sizes(n, e, sizes)
    }

    /// Encodes the key as a PKCS#1 `RSAPublicKey` DER structure.
    pub fn to_pkcs1_der(&self) -> Vec<u8> {
        use crate::der::{encode_integer, encode_sequence};
        let n = self.modulus().minimal_be_bytes();
        let e = self.exponent().minimal_be_bytes();
        encode_sequence(&[encode_integer(&n), encode_integer(&e)].concat())
    }
}
/// PKCS#1 DER for runtime-sized private keys.
impl RsaPrivateKey {
    /// Parses a PKCS#1 `RSAPrivateKey` DER structure, retaining the modulus,
    /// public exponent, private exponent, and the prime factors (the CRT
    /// parameters `dP`/`dQ`/`qInv` - and a multi-prime key's `dᵢ`/`tᵢ` -
    /// are recomputed and must match).
    ///
    /// Both RFC 8017 A.1.2 forms are accepted: `version = 0` (two-prime, no
    /// `otherPrimeInfos`) and `version = 1` (multi-prime, with a non-empty
    /// `otherPrimeInfos SEQUENCE OF { prime, exponent, coefficient }`, at
    /// most eight primes in total). A version that does
    /// not match the presence of `otherPrimeInfos`, or any other version, is
    /// rejected.
    ///
    /// Rejects moduli outside [`ModulusSizes::DEFAULT`], degenerate public exponents (`e < 3`, even, `≥ n`, or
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
        Self::from_pkcs1_der_with_sizes(der, ModulusSizes::DEFAULT)
    }

    /// [`from_pkcs1_der`](Self::from_pkcs1_der) with a modulus among `sizes`. Every
    /// other check is the same.
    pub fn from_pkcs1_der_with_sizes(
        der: &[u8],
        sizes: ModulusSizes,
    ) -> Result<Self, super::Error> {
        Self::read_pkcs1(crate::der::Reader::key(der), sizes)
    }

    pub(crate) fn read_pkcs1(
        mut reader: crate::der::Reader<'_>,
        sizes: ModulusSizes,
    ) -> Result<Self, super::Error> {
        let mut seq = reader.read_sequence()?;
        // RFC 8017 A.1.2: `version` is 0 for the two-prime structure, 1 for
        // the multi-prime form with `otherPrimeInfos`. Anything but a
        // canonical 0 or 1 is rejected.
        let version = seq.position();
        let multi = match seq.read_unsigned_integer()?.body() {
            [0] => false,
            [1] => true,
            _ => {
                return Err(crate::der::Error::invalid(
                    version,
                    crate::der::tag::INTEGER,
                    crate::der::Fault::Contents,
                )
                .into());
            }
        };
        let n_der = seq.read_unsigned_integer()?;
        let modulus_bits = n_der.bit_len();
        let n_der = n_der.body();
        let e_der = seq.read_unsigned_integer()?;
        let exponent_bits = e_der.bit_len();
        let e_der = e_der.body();
        super::key::check_public_sizes(modulus_bits, exponent_bits, sizes)?;
        // Every private component is at most `n` (RFC 8017 §3.2), so its
        // minimal DER body is never longer than `n`'s. Bounding the raw
        // lengths up front keeps an oversized blob from reaching any
        // bignum arithmetic (see `validate_private_components`).
        let n_len = n_der.len();
        fn bounded<'a>(
            s: &mut crate::der::Reader<'a>,
            max_len: usize,
        ) -> Result<&'a [u8], super::Error> {
            let v = s.read_unsigned_integer()?.body();
            if v.len() > max_len {
                return Err(super::Error::InvalidKey(super::KeyFault::ComponentWidth));
            }
            Ok(v)
        }
        let n = BoxedUint::from_be_bytes(n_der);
        let e = BoxedUint::from_be_bytes(e_der);
        let d = crate::bignum::SecretInt::from_be_bytes(bounded(&mut seq, n_len)?);
        let p = crate::bignum::SecretInt::from_be_bytes(bounded(&mut seq, n_len)?);
        let q = crate::bignum::SecretInt::from_be_bytes(bounded(&mut seq, n_len)?);

        let secret = |reader: &mut crate::der::Reader<'_>| {
            bounded(reader, n_len).map(crate::bignum::SecretInt::from_be_bytes)
        };
        let mut crt = super::SuppliedCrt {
            dp: secret(&mut seq)?,
            dq: secret(&mut seq)?,
            qinv: secret(&mut seq)?,
            others: Vec::new(),
        };
        // otherPrimeInfos: "shall be omitted if version is 0 and shall
        // contain at least one instance of OtherPrimeInfo if version is 1".
        let mut other_primes = Vec::new();
        if multi {
            let position = seq.position();
            let mut infos = seq.read_sequence()?;
            while !infos.is_empty() {
                super::work::check_prime_count(other_primes.len() + 3)?;
                let mut info = infos.read_sequence()?;
                let r = crate::bignum::SecretInt::from_be_bytes(bounded(&mut info, n_len)?);
                crt.others.push(super::ExtraCrt {
                    exponent: secret(&mut info)?,
                    coefficient: secret(&mut info)?,
                });
                info.finish()?;
                other_primes.push(r);
            }
            if other_primes.is_empty() {
                return Err(crate::der::Error::invalid(
                    position,
                    crate::der::tag::SEQUENCE,
                    crate::der::Fault::Contents,
                )
                .into());
            }
        }
        seq.finish()?;
        reader.finish()?;
        Self::from_crt_components(
            super::PrivateComponents {
                n,
                e,
                d,
                factors: Factors {
                    p,
                    q,
                    others: other_primes,
                },
            },
            crt,
            sizes,
        )
    }
    /// Encodes the key as a PKCS#1 `RSAPrivateKey` DER structure with the CRT
    /// parameters `dP`, `dQ`, `qInv`: `version = 0` for a two-prime key,
    /// `version = 1` with `otherPrimeInfos` (`prime`, `exponent`,
    /// `coefficient` per extra prime) for a multi-prime one.
    pub fn to_pkcs1_der(&self) -> SecretBytes {
        self.pkcs1_element().into_bytes()
    }
    pub(crate) fn pkcs1_element(&self) -> crate::der::SecretElement {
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
        let mut parts: Vec<crate::der::SecretElement> = alloc::vec![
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
            let mut infos: Vec<crate::der::SecretElement> = Vec::with_capacity(crt.others.len());
            for other in &crt.others {
                let fields = [
                    int(other.factor.value.arithmetic()),
                    int(other.factor.power.exponent().arithmetic()),
                    int(other.t.integer()),
                ];
                infos.push(crate::der::SecretWriter::sequence(
                    &fields.each_ref().map(Into::into),
                ));
            }
            let refs: Vec<_> = infos.iter().map(Into::into).collect();
            parts.push(crate::der::SecretWriter::sequence(&refs));
        }
        let refs: Vec<_> = parts.iter().map(Into::into).collect();
        crate::der::SecretWriter::sequence(&refs)
    }
}
