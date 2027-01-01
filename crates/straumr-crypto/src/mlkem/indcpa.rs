//! K-PKE - the IND-CPA public-key scheme underlying ML-KEM (FIPS 203 §5).
//!
//! The ML-KEM parameter set determines the lengths of the key and
//! ciphertext slices and the fixed-size stack buffers.
//!
//! Operations are constant time in the secret key and message; the only
//! data-dependent branching is the rejection sampling of the public matrix
//! `Â`, which depends solely on the public seed `ρ`.
#![allow(
    clippy::cast_possible_truncation,
    reason = "limb, lane and byte arithmetic: each truncation takes the low bits on purpose"
)]
#![allow(
    clippy::cast_possible_wrap,
    reason = "two's-complement reinterpretation in constant-time and carry arithmetic"
)]

use super::Params;
#[cfg(test)]
use super::poly::N;
use super::poly::{self, Ntt, POLYBYTES, Poly, Product};
use super::sampling::{Orientation, fill_noise, gen_matrix};
use straumr_base::wipe::Zeroizing;

/// Forward NTT on every component of a module vector.
fn vec_ntt<const K: usize>(input: &[Poly; K]) -> Zeroizing<[Ntt; K]> {
    let mut transformed = Zeroizing::new([Ntt::zero(); K]);
    for (dst, p) in transformed.iter_mut().zip(input) {
        *dst = p.ntt();
    }
    transformed
}

/// Accumulated pointwise product `Σ a[i] ∘ b[i]`, Barrett-reduced.
/// One input has been NTT-reduced (|x| ≤ 1664), the other is at most
/// 3328 even for imported secret coefficients. Montgomery reduction
/// bounds each product by 1665 + 3328·1664/65536 < 1750, including
/// the second multiplication by a centered twiddle. At most eight
/// such terms per coefficient (two per component) fit in an i16.
fn basemul_acc<const K: usize>(a: &[Ntt; K], b: &[Ntt; K]) -> Product {
    let mut r = poly::poly_basemul(&a[0], &b[0]);
    for i in 1..K {
        let t = poly::poly_basemul(&a[i], &b[i]);
        r.add(&t);
    }
    r.reduce();
    r
}

#[expect(
    clippy::chunks_exact_to_as_chunks,
    reason = "U_POLY_BYTES depends on generic DU and cannot be a const argument on stable Rust"
)]
impl<const K: usize, const DU: usize, const DV: usize> Params<K, DU, DV> {
    /// K-PKE.KeyGen (FIPS 203 Algorithm 13). Writes `ek_PKE` to `ek` and
    /// `dk_PKE` to `dk`; sizes must be `POLYBYTES·K + 32` and `POLYBYTES·K`.
    pub(super) fn pke_keygen(d: &[u8; 32], ek: &mut [u8], dk: &mut [u8]) {
        assert_eq!(ek.len(), Self::ENCAPS_KEY_BYTES);
        assert_eq!(dk.len(), Self::VECTOR_BYTES);

        // (ρ, σ) ← G(d ‖ k). The input is a copy of the seed `d`, which alone
        // gives the whole key.
        let mut se = Zeroizing::new([[Poly::zero(); K]; 2]);
        let mut rho = {
            let mut input = Zeroizing::new([0u8; 33]);
            input[..32].copy_from_slice(d);
            input[32] = K as u8;
            let g = <crate::hash::Sha3_512 as crate::hash::Digest>::digest_secret(&input[..]);
            let (rho, sigma) = g.split_first_chunk::<32>().unwrap();
            fill_noise(sigma.try_into().unwrap(), se.as_flattened_mut(), None);
            *rho
        };
        // ρ is public: it is serialized into `ek` (FIPS 203 Algorithm 13), so
        // the rejection sampling of Â from it may branch on it.
        crate::ct::declassify_mut(&mut rho);
        let a = gen_matrix::<K>(&rho, Orientation::Normal);
        let [s, e] = &mut *se;
        let s = vec_ntt(s);
        let e = vec_ntt(e);

        // t̂ = Â ∘ ŝ + ê.
        let mut t = [Ntt::zero(); K];
        for i in 0..K {
            t[i] = basemul_acc(&a[i], &s).into_ntt();
            t[i].add(&e[i]);
            t[i].reduce();
        }

        // Serialize straight into the expanded key, including the secret ŝ.
        ek[Self::RHO].copy_from_slice(&rho);
        let public = &mut ek[Self::PUBLIC_VECTOR];
        for (p, dst) in t.iter().zip(public.as_chunks_mut::<POLYBYTES>().0) {
            poly::encode(p, dst);
        }
        crate::ct::declassify_mut(public);
        for (p, dst) in s.iter().zip(dk.as_chunks_mut::<POLYBYTES>().0) {
            poly::encode(p, dst);
        }
    }

    /// K-PKE.Encrypt (FIPS 203 Algorithm 14). Writes the ciphertext into `ct`.
    pub(super) fn encrypt(ek: &[u8], m: &[u8; 32], coins: &[u8; 32], ct: &mut [u8]) {
        assert_eq!(ek.len(), Self::ENCAPS_KEY_BYTES);
        assert_eq!(ct.len(), Self::CIPHERTEXT_BYTES);

        let mut t = [Ntt::zero(); K];
        for (p, bytes) in t
            .iter_mut()
            .zip(ek[Self::PUBLIC_VECTOR].as_chunks::<POLYBYTES>().0)
        {
            *p = poly::from_bytes(bytes);
        }
        let mut rho = [0u8; 32];
        rho.copy_from_slice(&ek[Self::RHO]);

        let mu = Zeroizing::new(poly::from_msg(m));
        let at = gen_matrix::<K>(&rho, Orientation::Transposed);

        let mut noise = Zeroizing::new([[Poly::zero(); K]; 2]);
        let mut epp = Zeroizing::new(Poly::zero());
        fill_noise(coins, noise.as_flattened_mut(), Some(&mut epp));
        let [sp, ep] = &mut *noise;
        let sp = vec_ntt(sp);

        // u = NTT⁻¹(Âᵀ ∘ r̂) + e₁.
        let mut u = Zeroizing::new([Poly::zero(); K]);
        for i in 0..K {
            u[i] = basemul_acc(&at[i], &sp).inv_ntt();
        }
        for i in 0..K {
            u[i].add(&ep[i]);
            u[i].reduce();
        }

        // v = NTT⁻¹(t̂ᵀ ∘ r̂) + e₂ + μ.
        let mut v = Zeroizing::new(basemul_acc(&t, &sp).inv_ntt());
        v.add(&epp);
        v.add(&mu);
        v.reduce();

        for (p, dst) in u
            .iter()
            .zip(ct[Self::U].chunks_exact_mut(Self::U_POLY_BYTES))
        {
            poly::compress::<DU>(p, dst);
        }
        poly::compress::<DV>(&v, &mut ct[Self::V]);
    }

    /// K-PKE.Decrypt (FIPS 203 Algorithm 15). Returns the recovered message.
    pub(super) fn decrypt(dk: &[u8], ct: &[u8]) -> [u8; 32] {
        assert_eq!(dk.len(), Self::VECTOR_BYTES);
        assert_eq!(ct.len(), Self::CIPHERTEXT_BYTES);

        let mut u = Zeroizing::new([Poly::zero(); K]);
        for (p, bytes) in u
            .iter_mut()
            .zip(ct[Self::U].chunks_exact(Self::U_POLY_BYTES))
        {
            poly::decompress::<DU>(bytes, p);
        }
        let mut v = Poly::zero();
        poly::decompress::<DV>(&ct[Self::V], &mut v);

        let mut s = Zeroizing::new([Ntt::zero(); K]);
        for (p, bytes) in s.iter_mut().zip(dk.as_chunks::<POLYBYTES>().0) {
            *p = poly::from_bytes(bytes);
        }

        let u = vec_ntt(&u);
        let w = Zeroizing::new(basemul_acc(&s, &u).inv_ntt());

        let mut m_poly = Zeroizing::new(Poly::zero());
        m_poly.sub(&v, &w);
        m_poly.reduce();
        poly::to_msg(&m_poly)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use super::super::{MlKem768, MlKem1024};
    use crate::cpu::observed::at_every_level;
    use crate::hash::batches::tests::expect_both_widths;
    use crate::hash::{ExtendableOutput, Shake128, XofReader, shake256};

    /// One matrix entry from a sponge of its own.
    fn gen_matrix_entry(seed: &[u8; 32], x: u8, y: u8, out: &mut Ntt) {
        let mut xof = Shake128::new();
        xof.update(seed);
        xof.update(&[x, y]);
        let mut reader = xof.finalize_xof();
        let mut filled = 0;
        while filled < N {
            let mut candidates = [0; 3];
            reader.read(&mut candidates);
            filled += poly::rej_uniform(&mut out.c[filled..], &candidates);
        }
    }

    /// One noise polynomial from a sponge of its own.
    fn getnoise(seed: &[u8; 32], nonce: u8) -> Poly {
        let mut input = [nonce; 33];
        input[..32].copy_from_slice(seed);
        let mut bytes = [0; 128];
        shake256(&input, &mut bytes);
        poly::cbd2(&bytes)
    }

    // Neither fixture adds error polynomials or compresses coefficients.
    // Both products must therefore agree exactly modulo q.
    fn cancels(v: &Poly, w: &Poly) -> bool {
        let mut diff = Poly::zero();
        diff.sub(v, w);
        diff.reduce();
        diff.c == [0; N]
    }

    #[test]
    fn cancellation_rejects_unit_residuals() {
        let zero = Poly::zero();
        let mut other = Poly::zero();
        for residual in [-1, 1] {
            other.c[N - 1] = residual;
            assert!(!cancels(&zero, &other));
        }
        other.c[N - 1] = poly::Q;
        assert!(cancels(&zero, &other));
    }

    #[test]
    fn minimal_cancellation() {
        // 1×1 "matrix": t = A·s, b = A·sp. Then t·sp − s·b = 0 exactly.
        let mut a = Poly::zero();
        let mut s = Poly::zero();
        let mut sp = Poly::zero();
        for k in 0..N {
            a.c[k] = ((k * 3 + 1) % poly::Q as usize) as i16;
            s.c[k] = ((k % 5) as i16) - 2;
            sp.c[k] = (((k + 2) % 5) as i16) - 2;
        }
        let (na, ns, nsp) = (a.ntt(), s.ntt(), sp.ntt());
        let mut t = poly::poly_basemul(&na, &ns);
        t.reduce();
        let t = t.into_ntt();
        let mut b = poly::poly_basemul(&na, &nsp).inv_ntt();
        b.reduce();
        let v = poly::poly_basemul(&t, &nsp).inv_ntt();
        let w = poly::poly_basemul(&ns, &b.ntt()).inv_ntt();
        assert!(cancels(&v, &w), "1x1 cancellation failed");
    }

    #[test]
    fn noiseless_cancellation_is_exact() {
        at_every_level("noiseless_cancellation_is_exact", || {
            check_cancellation::<3>();
            check_cancellation::<4>();
        });
    }

    fn check_cancellation<const K: usize>() {
        let rho = [5u8; 32];
        let a = gen_matrix::<K>(&rho, Orientation::Normal);
        let at = gen_matrix::<K>(&rho, Orientation::Transposed);

        let mut s = [Poly::zero(); K];
        let mut sp = [Poly::zero(); K];
        for i in 0..K {
            for k in 0..N {
                s[i].c[k] = (((i + k) % 5) as i16) - 2;
                sp[i].c[k] = (((i + k + 2) % 5) as i16) - 2;
            }
        }
        let s = vec_ntt(&s);
        let sp = vec_ntt(&sp);
        let t = core::array::from_fn(|i| basemul_acc::<K>(&a[i], &s).into_ntt());
        let v = basemul_acc::<K>(&t, &sp).inv_ntt();
        let b = core::array::from_fn(|i| {
            let mut b = basemul_acc::<K>(&at[i], &sp).inv_ntt();
            b.reduce();
            b.ntt()
        });
        let w = basemul_acc::<K>(&s, &b).inv_ntt();
        assert!(cancels(&v, &w), "rank {K} cancellation failed");
    }

    /// The batched `gen_matrix` must be byte-identical to
    /// the per-entry scalar oracle.
    #[test]
    fn gen_matrix_matches_scalar_oracle() {
        let ran = at_every_level(
            "ML-KEM-768 matrix",
            gen_matrix_matches_scalar_oracle_rank::<3>,
        );
        expect_both_widths(&ran);
        let ran = at_every_level(
            "ML-KEM-1024 matrix",
            gen_matrix_matches_scalar_oracle_rank::<4>,
        );
        expect_both_widths(&ran);
    }

    fn gen_matrix_matches_scalar_oracle_rank<const K: usize>() {
        let seed = [0xa7u8; 32];
        for transposed in [false, true] {
            let a = gen_matrix::<K>(
                &seed,
                if transposed {
                    Orientation::Transposed
                } else {
                    Orientation::Normal
                },
            );
            for (i, row) in a.iter().enumerate() {
                for (j, entry) in row.iter().enumerate() {
                    let (x, y) = if transposed {
                        (i as u8, j as u8)
                    } else {
                        (j as u8, i as u8)
                    };
                    let mut expect = Ntt::zero();
                    gen_matrix_entry(&seed, x, y, &mut expect);
                    assert_eq!(entry.c, expect.c, "entry ({i},{j}) t={transposed}");
                }
            }
        }
    }

    #[test]
    fn matrix_transpose_consistency() {
        at_every_level("matrix_transpose_consistency", || {
            matrix_transpose_consistency_rank::<3>();
            matrix_transpose_consistency_rank::<4>();
        });
    }

    fn matrix_transpose_consistency_rank<const K: usize>() {
        let seed = [3u8; 32];
        let a = gen_matrix::<K>(&seed, Orientation::Normal);
        let at = gen_matrix::<K>(&seed, Orientation::Transposed);
        for i in 0..K {
            for j in 0..K {
                assert_eq!(a[i][j].c, at[j][i].c, "a[{i}][{j}] != at[{j}][{i}]");
            }
        }
    }

    #[test]
    fn kpke_roundtrip() {
        macro_rules! roundtrip {
            ($set:ident) => {{
                let d = [7; 32];
                let m = [0x42; 32];
                let mut ek = [0; $set::ENCAPS_KEY_BYTES];
                let mut dk = [0; $set::VECTOR_BYTES];
                $set::pke_keygen(&d, &mut ek, &mut dk);
                let mut ct = [0; $set::CIPHERTEXT_BYTES];
                $set::encrypt(&ek, &m, &[0x11; 32], &mut ct);
                assert_eq!($set::decrypt(&dk, &ct), m);
            }};
        }
        at_every_level("kpke", || {
            roundtrip!(MlKem768);
            roundtrip!(MlKem1024);
        });
    }

    #[test]
    fn noise_matches_scalar() {
        let ran = at_every_level("ML-KEM noise", || {
            for vectors in [6, 8] {
                for with_last in [false, true] {
                    let seed = [0x39; 32];
                    let mut out = [Poly::zero(); 8];
                    let mut last = Poly::zero();
                    fill_noise(&seed, &mut out[..vectors], with_last.then_some(&mut last));
                    for (i, p) in out[..vectors].iter().enumerate() {
                        assert_eq!(p.c, getnoise(&seed, i as u8).c);
                    }
                    if with_last {
                        assert_eq!(last.c, getnoise(&seed, vectors as u8).c);
                    }
                }
            }
        });
        expect_both_widths(&ran);
    }
}
