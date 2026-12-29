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
use super::poly::{self, N, POLYBYTES, Poly};
use crate::Zeroizing;
#[cfg(target_arch = "x86_64")]
use crate::hash::keccak_x4::{self, KeccakXn, LANES, LANES8, MAX_RATE, Permute};
use crate::hash::{ExtendableOutput, Shake128, XofReader, shake256};

/// SHAKE128 rate, the matrix-XOF squeeze block (divisible by 3).
const XOF_BLOCK: usize = Shake128::BLOCK_LEN;

/// Rejection-samples one matrix entry from `SHAKE128(seed ‖ x ‖ y)`.
fn gen_matrix_entry(seed: &[u8; 32], x: u8, y: u8, out: &mut Poly) {
    let mut xof = Shake128::new();
    xof.update(seed);
    xof.update(&[x, y]);
    let mut reader = xof.finalize_xof();
    let mut ctr = 0;
    let mut block = [0u8; XOF_BLOCK];
    while ctr < N {
        reader.read(&mut block);
        ctr += poly::rej_uniform(&mut out.c[ctr..], &block);
    }
}

/// Fills `L` matrix entries at a time from the `L`-way Keccak kernel, starting
/// at `done`, and returns the new `done`. Generic over the lane count so one
/// body serves both the AVX2 (4) and AVX-512 (8) kernels.
#[cfg(target_arch = "x86_64")]
fn gen_matrix_batched<P: Permute<L>, const K: usize, const L: usize>(
    kernel: P,
    seed: &[u8; 32],
    transposed: bool,
    a: &mut [[Poly; K]; K],
    mut done: usize,
) -> usize {
    while done + L <= K * K {
        let mut msgs = [[0u8; 34]; L];
        for (l, msg) in msgs.iter_mut().enumerate() {
            let (i, j) = ((done + l) / K, (done + l) % K);
            msg[..32].copy_from_slice(seed);
            let (x, y) = if transposed {
                (i as u8, j as u8)
            } else {
                (j as u8, i as u8)
            };
            msg[32] = x;
            msg[33] = y;
        }
        let msgs_ref: [&[u8]; L] = core::array::from_fn(|l| &msgs[l][..]);
        let mut xof = KeccakXn::shake128(kernel, msgs_ref);
        let mut blocks = [[0u8; MAX_RATE]; L];
        let mut ctrs = [0usize; L];
        while ctrs.iter().any(|&c| c < N) {
            xof.squeeze_blocks(&mut blocks);
            for (l, ctr) in ctrs.iter_mut().enumerate() {
                if *ctr < N {
                    let (i, j) = ((done + l) / K, (done + l) % K);
                    *ctr += poly::rej_uniform(&mut a[i][j].c[*ctr..], &blocks[l][..XOF_BLOCK]);
                }
            }
        }
        done += L;
    }
    done
}

/// Generates the public matrix `Â` (or its transpose) by rejection sampling a
/// SHAKE128 stream per entry. `Â[i][j]` absorbs `ρ ‖ j ‖ i` (or `ρ ‖ i ‖ j`
/// when transposed), matching the FIPS 203 / pq-crystals ordering.
///
/// On x86_64 the K² independent streams are squeezed through the widest
/// available Keccak kernel - eight at a time on AVX-512, then four on AVX2,
/// then a scalar remainder (byte-identical output). The seed and the
/// rejection-sampling control flow are public (`ρ` is serialized into `ek`).
fn gen_matrix<const K: usize>(seed: &[u8; 32], transposed: bool) -> [[Poly; K]; K] {
    let mut a = [[Poly::zero(); K]; K];
    let mut done = 0;

    #[cfg(target_arch = "x86_64")]
    {
        // Widest kernel first, then the narrower one mops up what is left; the
        // scalar loop below takes the final `K² mod L` entries.
        let (eight, four) = keccak_x4::kernels();
        if let Some(kernel) = eight {
            done = gen_matrix_batched::<_, K, LANES8>(kernel, seed, transposed, &mut a, done);
        }
        if let Some(kernel) = four {
            done = gen_matrix_batched::<_, K, LANES>(kernel, seed, transposed, &mut a, done);
        }
    }

    // Scalar path: all entries when no batched kernel is available, or the
    // remainder after the batched groups.
    while done < K * K {
        let (i, j) = (done / K, done % K);
        let (x, y) = if transposed {
            (i as u8, j as u8)
        } else {
            (j as u8, i as u8)
        };
        gen_matrix_entry(seed, x, y, &mut a[i][j]);
        done += 1;
    }
    a
}

// Both parameter sets use η₁ = η₂ = 2. The required 128 bytes fit in
// one SHAKE256 rate block (136 bytes).
fn getnoise(seed: &[u8; 32], nonce: u8) -> Poly {
    let mut input = Zeroizing::new([0; 33]);
    input[..32].copy_from_slice(seed);
    input[32] = nonce;
    let mut buf = Zeroizing::new([0; 128]);
    shake256(&input[..], &mut buf[..]);
    poly::cbd2(&buf)
}

#[cfg(target_arch = "x86_64")]
fn getnoise_xn<P: Permute<L>, const L: usize>(
    kernel: P,
    seed: &[u8; 32],
    base: u8,
    out: &mut [Poly; L],
) {
    let mut msgs = Zeroizing::new([[0; 33]; L]);
    for (l, msg) in msgs.iter_mut().enumerate() {
        msg[..32].copy_from_slice(seed);
        msg[32] = base + l as u8;
    }
    let refs: [&[u8]; L] = core::array::from_fn(|l| &msgs[l][..]);
    let mut xof = KeccakXn::shake256(kernel, refs);
    let mut blocks = Zeroizing::new([[0; MAX_RATE]; L]);
    xof.squeeze_blocks(&mut blocks);
    for (p, block) in out.iter_mut().zip(blocks.iter()) {
        *p = poly::cbd2(block.first_chunk().unwrap());
    }
}

/// Both key generation and encryption start with 2K consecutive PRF streams.
/// Encryption also needs one final scalar stream, with nonce 2K.
fn fill_noise(seed: &[u8; 32], out: &mut [Poly]) {
    let mut idx = 0;
    #[cfg(target_arch = "x86_64")]
    {
        let (eight, four) = keccak_x4::kernels();
        if let Some(kernel) = eight {
            while let Some(batch) = out[idx..].first_chunk_mut::<LANES8>() {
                getnoise_xn(kernel, seed, idx as u8, batch);
                idx += LANES8;
            }
        }
        if let Some(kernel) = four {
            while let Some(batch) = out[idx..].first_chunk_mut::<LANES>() {
                getnoise_xn(kernel, seed, idx as u8, batch);
                idx += LANES;
            }
        }
    }
    while idx < out.len() {
        out[idx] = getnoise(seed, idx as u8);
        idx += 1;
    }
}

/// Forward NTT on every component of a module vector.
fn vec_ntt<const K: usize>(v: &mut [Poly; K]) {
    for p in v.iter_mut() {
        p.ntt();
    }
}

/// Inverse NTT on every component of a module vector.
fn vec_inv_ntt<const K: usize>(v: &mut [Poly; K]) {
    for p in v.iter_mut() {
        p.inv_ntt();
    }
}

/// Accumulated pointwise product `Σ a[i] ∘ b[i]`, Barrett-reduced.
/// One input has been NTT-reduced (|x| ≤ 1664), the other is at most
/// 3328 even for imported secret coefficients. Montgomery reduction
/// bounds each product by 1665 + 3328·1664/65536 < 1750, including
/// the second multiplication by a centered twiddle. At most eight
/// such terms per coefficient (two per component) fit in an i16.
fn basemul_acc<const K: usize>(a: &[Poly; K], b: &[Poly; K]) -> Poly {
    let mut r = poly::poly_basemul(&a[0], &b[0]);
    for i in 1..K {
        let t = poly::poly_basemul(&a[i], &b[i]);
        r.add(&t);
    }
    r.reduce();
    r
}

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
            let g = Zeroizing::new(crate::hash::sha3_512(&input[..]));
            let (rho, sigma) = g.split_first_chunk::<32>().unwrap();
            fill_noise(sigma.try_into().unwrap(), se.as_flattened_mut());
            *rho
        };
        // ρ is public: it is serialized into `ek` (FIPS 203 Algorithm 13), so
        // the rejection sampling of Â from it may branch on it.
        crate::ct::declassify_mut(&mut rho);
        let a = gen_matrix::<K>(&rho, false);
        let [s, e] = &mut *se;
        vec_ntt(s);
        vec_ntt(e);

        // t̂ = Â ∘ ŝ + ê.
        let mut t = [Poly::zero(); K];
        for i in 0..K {
            t[i] = basemul_acc(&a[i], s);
            t[i].to_mont();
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

        let mut t = [Poly::zero(); K];
        for (p, bytes) in t
            .iter_mut()
            .zip(ek[Self::PUBLIC_VECTOR].as_chunks::<POLYBYTES>().0)
        {
            *p = poly::from_bytes(bytes);
        }
        let mut rho = [0u8; 32];
        rho.copy_from_slice(&ek[Self::RHO]);

        let mu = Zeroizing::new(poly::from_msg(m));
        let at = gen_matrix::<K>(&rho, true);

        let mut noise = Zeroizing::new([[Poly::zero(); K]; 2]);
        fill_noise(coins, noise.as_flattened_mut());
        let [sp, ep] = &mut *noise;
        let epp = Zeroizing::new(getnoise(coins, (2 * K) as u8));
        vec_ntt(sp);

        // u = NTT⁻¹(Âᵀ ∘ r̂) + e₁.
        let mut u = Zeroizing::new([Poly::zero(); K]);
        for i in 0..K {
            u[i] = basemul_acc(&at[i], sp);
        }
        vec_inv_ntt(&mut u);
        for i in 0..K {
            u[i].add(&ep[i]);
            u[i].reduce();
        }

        // v = NTT⁻¹(t̂ᵀ ∘ r̂) + e₂ + μ.
        let mut v = Zeroizing::new(basemul_acc(&t, sp));
        v.inv_ntt();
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

        let mut s = Zeroizing::new([Poly::zero(); K]);
        for (p, bytes) in s.iter_mut().zip(dk.as_chunks::<POLYBYTES>().0) {
            *p = poly::from_bytes(bytes);
        }

        vec_ntt(&mut u);
        let mut w = Zeroizing::new(basemul_acc(&s, &u));
        w.inv_ntt();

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
    use crate::cpu::levels::at_every_level;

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
        let (mut na, mut ns, mut nsp) = (a, s, sp);
        na.ntt();
        ns.ntt();
        nsp.ntt();

        let mut t = poly::poly_basemul(&na, &ns);
        t.reduce();
        t.to_mont();
        let mut b = poly::poly_basemul(&na, &nsp);
        b.inv_ntt();
        b.reduce();
        b.ntt();

        let mut v = poly::poly_basemul(&t, &nsp);
        v.inv_ntt();
        let mut w = poly::poly_basemul(&ns, &b);
        w.inv_ntt();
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
        let a = gen_matrix::<K>(&rho, false);
        let at = gen_matrix::<K>(&rho, true);

        let mut s = [Poly::zero(); K];
        let mut sp = [Poly::zero(); K];
        for i in 0..K {
            for k in 0..N {
                s[i].c[k] = (((i + k) % 5) as i16) - 2;
                sp[i].c[k] = (((i + k + 2) % 5) as i16) - 2;
            }
            s[i].ntt();
            sp[i].ntt();
        }

        let mut t = [Poly::zero(); K];
        for i in 0..K {
            t[i] = basemul_acc::<K>(&a[i], &s);
            t[i].to_mont();
        }
        let mut v = basemul_acc::<K>(&t, &sp);
        v.inv_ntt();

        let mut b = [Poly::zero(); K];
        for i in 0..K {
            b[i] = basemul_acc::<K>(&at[i], &sp);
            b[i].inv_ntt();
            b[i].reduce();
            b[i].ntt();
        }
        let mut w = basemul_acc::<K>(&s, &b);
        w.inv_ntt();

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
        expect_keccak(&ran);
        let ran = at_every_level(
            "ML-KEM-1024 matrix",
            gen_matrix_matches_scalar_oracle_rank::<4>,
        );
        expect_keccak(&ran);
    }

    fn gen_matrix_matches_scalar_oracle_rank<const K: usize>() {
        let seed = [0xa7u8; 32];
        for transposed in [false, true] {
            let a = gen_matrix::<K>(&seed, transposed);
            for (i, row) in a.iter().enumerate() {
                for (j, entry) in row.iter().enumerate() {
                    let (x, y) = if transposed {
                        (i as u8, j as u8)
                    } else {
                        (j as u8, i as u8)
                    };
                    let mut expect = Poly::zero();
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
        let a = gen_matrix::<K>(&seed, false);
        let at = gen_matrix::<K>(&seed, true);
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
            for count in [6, 8] {
                let seed = [0x39; 32];
                let mut out = [Poly::zero(); 8];
                fill_noise(&seed, &mut out[..count]);
                for (i, p) in out[..count].iter().enumerate() {
                    assert_eq!(p.c, getnoise(&seed, i as u8).c);
                }
            }
        });
        expect_keccak(&ran);
    }

    fn expect_keccak(ran: &crate::cpu::levels::Coverage) {
        #[cfg(target_arch = "x86_64")]
        ran.expect("haswell", "keccak_x4::avx2::keccak_p_x4")
            .expect("avx512f-only", "keccak_x4::avx512::keccak_p_x8");
        #[cfg(not(target_arch = "x86_64"))]
        let _ = ran;
    }
}
