//! ML-KEM-768 (FIPS 203).
//!
//! This is an allocation-free implementation: keys, ciphertexts and
//! all intermediate state live on the stack as fixed-size arrays.
//! Randomness is supplied through the [`RngCore`] trait;
//! deterministic constructors (`from_seeds`, `encapsulate_deterministic`)
//! expose the FIPS 203 internal functions for known-answer testing.
//!
//! Decapsulation never branches on secret data: the Fujisaki-Okamoto
//! re-encryption check and the implicit-rejection fallback both run in
//! constant time (see the `kem` submodule).
//!
//! # Test-vector coverage
//!
//! Unit tests cover ML-KEM-768 with NIST ACVP keyGen and encapDecap vectors from
//! the ACVP-Server corpus (`testdata/mlkem768_{keygen,encap,decap}.kat`,
//! a trimmed slice of the multi-megabyte upstream set). These are
//! complemented by deterministic constructors (`from_seeds`,
//! `encapsulate_deterministic`) and OpenSSL 3.5 byte-compatibility fixtures,
//! making the algorithm testable against external implementations.
#![allow(
    clippy::cast_possible_truncation,
    reason = "limb, lane and byte arithmetic: each truncation takes the low bits on purpose"
)]

pub(crate) mod indcpa;
pub(crate) mod kem;
pub(crate) mod poly;

// ML-KEM-768 parameters and their derived wire sizes. Keeping the set
// concrete allows fixed stack arrays on stable Rust.
struct MlKem768;

impl MlKem768 {
    const K: usize = 3;
    const ETA1: usize = 2;
    const ETA2: usize = 2;
    const DU: usize = 10;
    const DV: usize = 4;
    const PKE_SECRET_BYTES: usize = indcpa::POLYBYTES * Self::K;
    const ENCAPS_KEY_BYTES: usize = Self::PKE_SECRET_BYTES + 32;
    const DECAPS_KEY_BYTES: usize = Self::PKE_SECRET_BYTES + Self::ENCAPS_KEY_BYTES + 64;
    const U_POLY_BYTES: usize = 32 * Self::DU;
    const V_POLY_BYTES: usize = 32 * Self::DV;
    const CIPHERTEXT_BYTES: usize = Self::U_POLY_BYTES * Self::K + Self::V_POLY_BYTES;
}

/// Returned by the per-variant `EncapsKey::from_bytes_validated` constructor
/// when the supplied encapsulation-key bytes contain off-modulus coefficients
/// (FIPS 203 §7.2 "Encapsulation key check" failure).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EncapsKeyCheckError;

impl core::fmt::Display for EncapsKeyCheckError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ML-KEM encapsulation key has off-modulus coefficients (FIPS 203 §7.2)")
    }
}

impl core::error::Error for EncapsKeyCheckError {}

use crate::rng::RngCore;

/// Size in bytes of an ML-KEM-768 encapsulation key (kept for back-compat).
pub const ENCAPS_KEY_BYTES: usize = MlKem768::ENCAPS_KEY_BYTES;
/// Size in bytes of an ML-KEM-768 decapsulation key (kept for back-compat).
pub const DECAPS_KEY_BYTES: usize = MlKem768::DECAPS_KEY_BYTES;
/// Size in bytes of an ML-KEM-768 ciphertext (kept for back-compat).
pub const CIPHERTEXT_BYTES: usize = MlKem768::CIPHERTEXT_BYTES;
/// Size in bytes of a shared secret (same across all ML-KEM sets).
pub const SHARED_SECRET_BYTES: usize = 32;

/// An ML-KEM-768 encapsulation (public) key.
#[derive(Clone, Copy)]
// Field 1 caches `H(ek)` (FIPS 203 Algorithm 17, line 1), a pure
// function of field 0, so encapsulation does not rehash the whole key
// every time. Equality and `Debug` look at the encoding only.
pub struct MlKem768EncapsKey([u8; ENCAPS_KEY_BYTES], [u8; 32]);

impl PartialEq for MlKem768EncapsKey {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}

impl Eq for MlKem768EncapsKey {}

impl core::fmt::Debug for MlKem768EncapsKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_tuple(stringify!(MlKem768EncapsKey))
            .field(&self.0)
            .finish()
    }
}

/// An ML-KEM-768 decapsulation (secret) key.
#[derive(Clone)]
pub struct MlKem768DecapsKey([u8; DECAPS_KEY_BYTES]);

/// An ML-KEM-768 ciphertext.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct MlKem768Ciphertext([u8; CIPHERTEXT_BYTES]);

impl MlKem768DecapsKey {
    /// Encapsulation-key size in bytes.
    #[cfg(test)]
    pub const ENCAPS_KEY_BYTES: usize = ENCAPS_KEY_BYTES;
    /// Decapsulation-key size in bytes.
    #[cfg(test)]
    pub const DECAPS_KEY_BYTES: usize = DECAPS_KEY_BYTES;
    /// Ciphertext size in bytes.
    #[cfg(test)]
    pub const CIPHERTEXT_BYTES: usize = CIPHERTEXT_BYTES;

    /// Generates a fresh key pair from `rng` (32 bytes each of `d` and `z`).
    ///
    /// `rng` SHOULD be a cryptographically secure CSPRNG (see
    /// [`CryptoRng`](crate::rng::CryptoRng)). The bound is left at
    /// [`RngCore`] only so the TLS handshake layers can
    /// thread a single shared RNG type through hybrid key-share
    /// generation; production callers should pass `OsRng` or an
    /// HMAC-DRBG seeded from one.
    #[cfg(test)]
    pub fn generate<R: RngCore>(rng: &mut R) -> (MlKem768DecapsKey, MlKem768EncapsKey) {
        let mut d = [0u8; 32];
        let mut z = [0u8; 32];
        rng.fill_bytes(&mut d);
        rng.fill_bytes(&mut z);
        let pair = Self::from_seeds(&d, &z);
        crate::zeroize::Zeroize::zeroize(&mut d);
        crate::zeroize::Zeroize::zeroize(&mut z);
        pair
    }

    /// Deterministically derives a key pair from `(d, z)`
    /// (ML-KEM.KeyGen_internal). Intended for testing.
    pub fn from_seeds(d: &[u8; 32], z: &[u8; 32]) -> (MlKem768DecapsKey, MlKem768EncapsKey) {
        let mut ek = [0u8; ENCAPS_KEY_BYTES];
        let mut dk = [0u8; DECAPS_KEY_BYTES];
        kem::keygen(d, z, &mut ek, &mut dk);
        // keygen just wrote H(ek) into dk, right after ek.
        let pke_dk = MlKem768::PKE_SECRET_BYTES;
        let mut hek = [0u8; 32];
        hek.copy_from_slice(&dk[pke_dk + ENCAPS_KEY_BYTES..pke_dk + ENCAPS_KEY_BYTES + 32]);
        (MlKem768DecapsKey(dk), MlKem768EncapsKey(ek, hek))
    }

    /// The matching encapsulation key.
    pub fn encapsulation_key(&self) -> MlKem768EncapsKey {
        let pke_dk = MlKem768::PKE_SECRET_BYTES;
        let mut ek = [0u8; ENCAPS_KEY_BYTES];
        ek.copy_from_slice(&self.0[pke_dk..pke_dk + ENCAPS_KEY_BYTES]);
        // Hashed afresh rather than copied from dk: an expanded dk
        // imported with `from_bytes` is not checked for H(ek).
        MlKem768EncapsKey::from_array(ek)
    }

    /// Decapsulates `ct`, returning the 32-byte shared secret. On an
    /// invalid ciphertext this returns a pseudo-random value (implicit
    /// rejection), not an error - the difference is unobservable to
    /// the sender.
    pub fn decapsulate(&self, ct: &MlKem768Ciphertext) -> [u8; SHARED_SECRET_BYTES] {
        kem::decaps(&self.0, &ct.0)
    }

    /// Restores a decapsulation key from its byte encoding.
    /// **No validation.** Use
    /// [`from_bytes_validated`](Self::from_bytes_validated) when
    /// the bytes come from an untrusted source.
    #[cfg(test)]
    pub fn from_bytes(bytes: [u8; DECAPS_KEY_BYTES]) -> Self {
        MlKem768DecapsKey(bytes)
    }

    /// FIPS 203 §7.3 "Decapsulation key check": confirms that the
    /// SHA3-256 hash of the embedded encapsulation key matches
    /// the H(ek) field stored at offset `pke_dk + ek_size` of the
    /// decapsulation key, and (§7.2, applied to the embedded key)
    /// that every 12-bit coefficient of its t̂ vector is below q.
    /// This guards against a corrupted / adversarially-modified key
    /// file that would otherwise produce wrong shared secrets at
    /// decapsulation time, and keeps the key handed out by
    /// [`encapsulation_key`](Self::encapsulation_key) one that the
    /// encapsulation key type's own `from_bytes_validated` would
    /// itself accept.
    #[cfg(test)]
    pub fn from_bytes_validated(
        bytes: [u8; DECAPS_KEY_BYTES],
    ) -> Result<Self, crate::mlkem::EncapsKeyCheckError> {
        use crate::hash::Digest;
        let pke_dk = MlKem768::PKE_SECRET_BYTES;
        let ek_start = pke_dk;
        let ek_end = ek_start + ENCAPS_KEY_BYTES;
        // H(ek) is the 32-byte SHA3-256 hash placed right after
        // the embedded encapsulation key, per FIPS 203 §7.3.
        let h_start = ek_end;
        let h_end = h_start + 32;
        // Defensive: a malformed bytes slice short of these
        // bounds is structurally impossible (the array length is
        // fixed at DECAPS_KEY_BYTES), but assert anyway so a future
        // size mistake fails loudly rather than silently passing.
        assert!(h_end <= DECAPS_KEY_BYTES);
        let mut hasher = crate::hash::Sha3_256::new();
        let ek = &bytes[ek_start..ek_end];
        hasher.update(ek);
        let h = hasher.finalize();
        if h.as_ref() != &bytes[h_start..h_end] {
            return Err(crate::mlkem::EncapsKeyCheckError);
        }
        // §7.2 modulus check on the embedded ek's polynomial vector
        // (the first `384 * k` bytes of the ek; the trailing `rho`
        // seed is opaque). A consistent H(ek) only proves the two
        // fields match, not that the ek is well-formed.
        MlKem768EncapsKey::check_modulus(ek)?;
        Ok(MlKem768DecapsKey(bytes))
    }

    /// The byte encoding.
    #[cfg(test)]
    pub fn to_bytes(&self) -> [u8; DECAPS_KEY_BYTES] {
        self.0
    }
}

// FIPS 203 §3.3 mandates that decapsulation-key material be
// zeroed before deallocation. `crate::zeroize::Zeroize` overwrites
// the bytes with volatile stores plus a compiler fence, which the
// optimizer may not eliminate as dead stores.
impl Drop for MlKem768DecapsKey {
    fn drop(&mut self) {
        crate::zeroize::Zeroize::zeroize(&mut self.0);
    }
}

impl MlKem768EncapsKey {
    /// Encapsulation-key size in bytes.
    #[cfg(test)]
    pub const BYTES: usize = ENCAPS_KEY_BYTES;

    /// Encapsulates to a fresh shared secret, returning `(ciphertext, secret)`.
    ///
    /// `rng` SHOULD be a cryptographically secure CSPRNG (see
    /// [`CryptoRng`](crate::rng::CryptoRng)) - the shared secret
    /// derives from `m`, so a predictable `rng` directly compromises
    /// the secret. The bound is left at [`RngCore`] only so the TLS
    /// handshake layers can thread a single shared RNG type;
    /// production callers should pass `OsRng` or an HMAC-DRBG seeded
    /// from one.
    #[cfg(test)]
    pub fn encapsulate<R: RngCore>(
        &self,
        rng: &mut R,
    ) -> (MlKem768Ciphertext, [u8; SHARED_SECRET_BYTES]) {
        self.try_encapsulate(rng)
            .expect("encapsulation entropy failed")
    }

    /// Encapsulates or reports the entropy source's error.
    pub fn try_encapsulate<R: RngCore>(
        &self,
        rng: &mut R,
    ) -> Result<(MlKem768Ciphertext, [u8; SHARED_SECRET_BYTES]), crate::rng::RngError> {
        let mut m = crate::zeroize::Zeroizing::new([0; 32]);
        rng.try_fill_bytes(&mut m[..])?;
        Ok(self.encapsulate_deterministic(&m))
    }

    /// Encapsulates with an explicit message `m` (ML-KEM.Encaps_internal).
    /// Intended for testing.
    pub fn encapsulate_deterministic(
        &self,
        m: &[u8; 32],
    ) -> (MlKem768Ciphertext, [u8; SHARED_SECRET_BYTES]) {
        let mut ct = [0u8; CIPHERTEXT_BYTES];
        let ss = kem::encaps(&self.0, &self.1, m, &mut ct);
        (MlKem768Ciphertext(ct), ss)
    }

    /// Restores an encapsulation key from its byte encoding.
    ///
    /// **No validation.** Use [`from_bytes_validated`](Self::from_bytes_validated)
    /// when the bytes come from an untrusted source - FIPS 203 §7.2
    /// requires verifying that every 12-bit coefficient is in `[0, q)`
    /// (re-encoding round-trip), otherwise an attacker can supply
    /// off-modulus EKs as an oracle into the encapsulator's noise.
    #[cfg(test)]
    pub fn from_bytes(bytes: [u8; ENCAPS_KEY_BYTES]) -> Self {
        MlKem768EncapsKey::from_array(bytes)
    }

    fn from_array(ek: [u8; ENCAPS_KEY_BYTES]) -> Self {
        let hek = crate::hash::sha3_256(&ek);
        MlKem768EncapsKey(ek, hek)
    }

    /// FIPS 203 §7.2 "Encapsulation key check": confirms
    /// `ByteEncode₁₂(ByteDecode₁₂(t)) == t` - i.e. every 12-bit
    /// coefficient of the polynomial-vector portion of the EK is in
    /// `[0, q)` (the trailing 32-byte `rho` is opaque and not
    /// checked). Returns the validated key on success.
    pub fn from_bytes_validated(
        bytes: [u8; ENCAPS_KEY_BYTES],
    ) -> Result<Self, crate::mlkem::EncapsKeyCheckError> {
        Self::check_modulus(&bytes)?;
        Ok(MlKem768EncapsKey::from_array(bytes))
    }

    fn check_modulus(bytes: &[u8]) -> Result<(), EncapsKeyCheckError> {
        for chunk in bytes[..MlKem768::PKE_SECRET_BYTES].chunks_exact(indcpa::POLYBYTES) {
            if !crate::mlkem::poly::is_canonical(chunk) {
                return Err(crate::mlkem::EncapsKeyCheckError);
            }
        }
        Ok(())
    }

    /// The byte encoding.
    pub fn to_bytes(self) -> [u8; ENCAPS_KEY_BYTES] {
        self.0
    }
}

impl MlKem768Ciphertext {
    /// Restores a ciphertext from its byte encoding.
    pub fn from_bytes(bytes: [u8; CIPHERTEXT_BYTES]) -> Self {
        MlKem768Ciphertext(bytes)
    }

    /// The byte encoding.
    pub fn to_bytes(self) -> [u8; CIPHERTEXT_BYTES] {
        self.0
    }
}

// ML-KEM itself is allocator-free; the KAT fixtures here are variable-length
// hex strings decoded into `Vec`s, so the tests need a heap.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::Sha256;
    use crate::rng::HmacDrbg;
    use alloc::vec::Vec;

    fn unhex(s: &str) -> Vec<u8> {
        crate::test_util::from_hex_vec(s)
    }

    // NIST ACVP FIPS 203 known-answer tests for ML-KEM (keyGen, deterministic
    // encapsulation, decapsulation). Vectors are a bounded subset (at most the
    // first 20 records per file) extracted from the NIST ACVP-Server corpus at
    // gen-val/json-files/ML-KEM-{keyGen,encapDecap}-FIPS203/internalProjection.json.
    macro_rules! acvp_mlkem_tests {
        ($kg:ident, $en:ident, $de:ident,
         $dk_ty:ty, $ek_ty:ty, $ct_ty:ty,
         $kgf:expr, $enf:expr, $def:expr) => {
            // keyGen: d z ek dk
            #[test]
            fn $kg() {
                for line in include_str!($kgf).lines() {
                    let mut it = line.split_whitespace();
                    let d: [u8; 32] = unhex(it.next().unwrap()).try_into().unwrap();
                    let z: [u8; 32] = unhex(it.next().unwrap()).try_into().unwrap();
                    let ek_exp = unhex(it.next().unwrap());
                    let dk_exp = unhex(it.next().unwrap());
                    let (dk, ek) = <$dk_ty>::from_seeds(&d, &z);
                    assert_eq!(ek.to_bytes()[..], ek_exp[..], "ek");
                    assert_eq!(dk.to_bytes()[..], dk_exp[..], "dk");
                }
            }

            // encap (AFT): ek m c k
            #[test]
            fn $en() {
                for line in include_str!($enf).lines() {
                    let mut it = line.split_whitespace();
                    let ek_bytes = unhex(it.next().unwrap());
                    let m: [u8; 32] = unhex(it.next().unwrap()).try_into().unwrap();
                    let c_exp = unhex(it.next().unwrap());
                    let k_exp = unhex(it.next().unwrap());
                    let ek = <$ek_ty>::from_bytes(ek_bytes.try_into().unwrap());
                    let (ct, k) = ek.encapsulate_deterministic(&m);
                    assert_eq!(ct.to_bytes()[..], c_exp[..], "ciphertext");
                    assert_eq!(k[..], k_exp[..], "shared secret");
                }
            }

            // decap (VAL): dk c k
            #[test]
            fn $de() {
                for line in include_str!($def).lines() {
                    let mut it = line.split_whitespace();
                    let dk_bytes = unhex(it.next().unwrap());
                    let ct_bytes = unhex(it.next().unwrap());
                    let k_exp = unhex(it.next().unwrap());
                    let dk = <$dk_ty>::from_bytes(dk_bytes.try_into().unwrap());
                    let k = dk.decapsulate(&<$ct_ty>::from_bytes(ct_bytes.try_into().unwrap()));
                    assert_eq!(k[..], k_exp[..], "shared secret");
                }
            }
        };
    }

    acvp_mlkem_tests!(
        acvp_mlkem768_keygen,
        acvp_mlkem768_encap,
        acvp_mlkem768_decap,
        MlKem768DecapsKey,
        MlKem768EncapsKey,
        MlKem768Ciphertext,
        "../../testdata/mlkem768_keygen.kat",
        "../../testdata/mlkem768_encap.kat",
        "../../testdata/mlkem768_decap.kat"
    );

    // ACVP FIPS 203 `encapsulationKeyCheck` / `decapsulationKeyCheck` vectors
    // (gen-val/json-files/ML-KEM-encapDecap-FIPS203/internalProjection.json):
    // the §7.2 modulus check on `ek` ("noisy linear system values too large",
    // i.e. a 12-bit coefficient ≥ q) and the §7.3 hash check on `dk`
    // ("modified H"). Lines are `<key-hex> <1|0>` for pass / fail. Every ek
    // vector of the group is kept; the dk vectors are a 2 + 2 subset.
    macro_rules! acvp_mlkem_keycheck_tests {
        ($name:ident, $dk_ty:ty, $ek_ty:ty, $ekf:expr, $dkf:expr) => {
            #[test]
            fn $name() {
                let mut seen = (0usize, 0usize);
                for line in include_str!($ekf).lines() {
                    let mut it = line.split_whitespace();
                    let ek: [u8; <$ek_ty>::BYTES] = unhex(it.next().unwrap()).try_into().unwrap();
                    let want = it.next().unwrap() == "1";
                    assert_eq!(<$ek_ty>::from_bytes_validated(ek).is_ok(), want, "ek check");
                    seen.0 += 1;
                }
                for line in include_str!($dkf).lines() {
                    let mut it = line.split_whitespace();
                    let dk: [u8; <$dk_ty>::DECAPS_KEY_BYTES] =
                        unhex(it.next().unwrap()).try_into().unwrap();
                    let want = it.next().unwrap() == "1";
                    assert_eq!(<$dk_ty>::from_bytes_validated(dk).is_ok(), want, "dk check");
                    seen.1 += 1;
                }
                assert_eq!(seen, (10, 4), "every fixture line must run");
            }
        };
    }

    acvp_mlkem_keycheck_tests!(
        acvp_mlkem768_keycheck,
        MlKem768DecapsKey,
        MlKem768EncapsKey,
        "../../testdata/mlkem768_ekcheck.kat",
        "../../testdata/mlkem768_dkcheck.kat"
    );

    /// The implicit-rejection secret `K̄ = J(z ‖ c)` against an independent
    /// implementation: OpenSSL 3.6 decapsulating three tampered copies of the
    /// fixture ciphertext under the `d = z = 0³²` key. The ACVP decap vectors
    /// above are a trimmed slice, so this pins the reject path (the `z`
    /// offset in `dk`, the SHAKE-256 framing of `z ‖ c`, and the constant-time
    /// select) to a value nothing in this crate produced.
    #[test]
    fn implicit_rejection_matches_openssl_768() {
        use crate::test_util::{from_hex, from_hex_vec};
        let (dk, _ek) = MlKem768DecapsKey::from_seeds(&[0u8; 32], &[0u8; 32]);
        let ct: [u8; CIPHERTEXT_BYTES] =
            from_hex_vec(include_str!("../../testdata/mlkem768_openssl_ct.hex"))
                .try_into()
                .unwrap();
        for (idx, mask, want) in [
            (
                0usize,
                0x01u8,
                "6cc6dea2d438a0bfcaeae72be6dab56b7ea30be846851e26b1ee0fb97010e931",
            ),
            (
                CIPHERTEXT_BYTES - 1,
                0x80,
                "fd02d401994e30e2b1ddabc4c411c4172ed8aec33bf9c1f379bcfec2b36659eb",
            ),
            (
                500,
                0x10,
                "69e1e5f2a24594b1bb55e13cbb6d787a062f8c5532cf0f69f5c0a6d060e947d3",
            ),
        ] {
            let mut bad = ct;
            bad[idx] ^= mask;
            assert_eq!(
                dk.decapsulate(&MlKem768Ciphertext::from_bytes(bad)),
                from_hex::<32>(want),
                "tampered byte {idx}"
            );
        }
    }

    #[test]
    fn fips203_sizes() {
        // FIPS 203 §8.
        assert_eq!(
            (
                MlKem768DecapsKey::ENCAPS_KEY_BYTES,
                MlKem768DecapsKey::DECAPS_KEY_BYTES,
                MlKem768DecapsKey::CIPHERTEXT_BYTES,
            ),
            (1184, 2400, 1088)
        );
    }

    #[test]
    fn roundtrip_768() {
        let mut rng = HmacDrbg::<Sha256>::new(b"mlkem-768", b"nonce", &[]);
        let (dk, ek) = MlKem768DecapsKey::generate(&mut rng);
        let (ct, ss_a) = ek.encapsulate(&mut rng);
        let ss_b = dk.decapsulate(&ct);
        assert_eq!(ss_a, ss_b);
    }

    /// ML-KEM-768 byte-compat with OpenSSL 3.5 (deterministic keygen with
    /// `d = z = 0³²`). The refactor must produce identical bytes.
    #[test]
    fn openssl_interop_768_unchanged_after_refactor() {
        use crate::test_util::{from_hex, from_hex_vec};
        let (dk, ek) = MlKem768DecapsKey::from_seeds(&[0u8; 32], &[0u8; 32]);

        let e = ek.to_bytes();
        assert_eq!(e[..16], from_hex::<16>("254a797885c63b1440aa389c65340ef3"));
        assert_eq!(
            e[e.len() - 32..],
            from_hex::<32>("6d3ae406763c50457d1481402aafc7e23f43f9d1d7c0af7060ac1daa9ecb0e67")
        );

        let ct_bytes = from_hex_vec(include_str!("../../testdata/mlkem768_openssl_ct.hex"));
        let mut ct = [0u8; MlKem768DecapsKey::CIPHERTEXT_BYTES];
        ct.copy_from_slice(&ct_bytes);
        let ss = dk.decapsulate(&MlKem768Ciphertext::from_bytes(ct));
        assert_eq!(
            ss,
            from_hex::<32>("2b59302b878ffc5eae9e4f5d4ddc8a73cea97ef10af90d7945b331d288683066")
        );
    }

    /// FIPS 203 §7.3 - the decapsulation key embeds `H(ek)` so a future
    /// decap can short-circuit a key that's been corrupted on disk. The
    /// trusted-input fast path `from_bytes` accepts anything; the strict
    /// path `from_bytes_validated` rejects a byte-flipped key.
    #[test]
    fn decaps_key_from_bytes_validated_catches_corruption() {
        let mut rng = HmacDrbg::<Sha256>::new(b"validated", b"nonce", &[]);
        let (dk, _) = MlKem768DecapsKey::generate(&mut rng);
        let good = dk.to_bytes();
        assert!(MlKem768DecapsKey::from_bytes_validated(good).is_ok());
        let mut bad = good;
        // Flip a byte inside the H(ek) digest field. Offset:
        // pke_dk = 384 * 3 = 1152, ek_size = 1184, H starts at 2336,
        // 32 bytes long.
        bad[2338] ^= 1;
        // Trusted-input fast path: no check.
        let _trusted = MlKem768DecapsKey::from_bytes(bad);
        // Strict path: must reject.
        assert!(MlKem768DecapsKey::from_bytes_validated(bad).is_err());
    }

    /// FIPS 203 §7.2 applied to the embedded encapsulation key: a
    /// decapsulation key whose ek carries an off-modulus coefficient must be
    /// rejected by `from_bytes_validated` even when its H(ek) field is
    /// consistent with the (malformed) ek.
    #[test]
    fn decaps_key_from_bytes_validated_checks_embedded_ek_modulus() {
        use crate::hash::Digest;
        let mut rng = HmacDrbg::<Sha256>::new(b"dk-modulus", b"nonce", &[]);

        let (dk, _) = MlKem768DecapsKey::generate(&mut rng);
        let mut bad = dk.to_bytes();
        let pke_dk = MlKem768::PKE_SECRET_BYTES;
        // Force the first 12-bit coefficient of the embedded ek to
        // 0xFFF = 4095 ≥ q = 3329, then fix up the stored H(ek) so
        // the §7.3 hash check alone would pass.
        bad[pke_dk] = 0xff;
        bad[pke_dk + 1] |= 0x0f;
        let mut h = crate::hash::Sha3_256::new();
        h.update(&bad[pke_dk..pke_dk + ENCAPS_KEY_BYTES]);
        let h = h.finalize();
        bad[pke_dk + ENCAPS_KEY_BYTES..pke_dk + ENCAPS_KEY_BYTES + 32].copy_from_slice(h.as_ref());
        assert!(
            MlKem768DecapsKey::from_bytes_validated(bad).is_err(),
            "off-modulus embedded ek must be rejected"
        );
        // Sanity: the untouched key still validates.
        assert!(MlKem768DecapsKey::from_bytes_validated(dk.to_bytes()).is_ok());
    }
}
