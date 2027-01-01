//! FIPS 204 signing and verification. Based on purecrypto's sign_internal
//! and verify_internal, with prepared keys and a single rejection decision.
use super::*;
use crate::ct::{barrier::opaque, declassify, declassify_mut};

// 821 attempts per the July 2026 proposed correction to Appendix C.
// At L=7 the largest nonce consumed is 5746.
const ATTEMPTS: u16 = 821;
/// The step of the nonce from one attempt to the next.
fn columns(l: usize) -> u16 {
    u16::try_from(l).expect("at most seven columns")
}
fn retry<T>(
    l: usize,
    mut attempt: impl FnMut(u16) -> Result<Option<T>, SignError>,
) -> Result<T, SignError> {
    let l = columns(l);
    for i in 0..ATTEMPTS {
        if let Some(result) = attempt(i * l)? {
            return Ok(result);
        }
    }
    Err(SignError::Search(Search::Candidate))
}

impl MlDsaPrivateKey {
    /// Signs a message using pure ML-DSA with empty context. Always hedged. The
    /// signature is not verified before it is returned.
    /// Returns the entropy error or [`SignError::Search`] on
    /// candidate or challenge sampler exhaustion.
    pub fn try_sign<R: CryptoRng>(
        &self,
        rng: &mut R,
        msg: &[u8],
    ) -> Result<MlDsaSignature, SignError> {
        let mut rnd = Zeroizing::new([0; 32]);
        rng.try_fill_bytes(&mut rnd[..])
            .map_err(SignError::Entropy)?;
        let mu = self
            .public_key()
            .representative(&[], msg)
            .expect("empty context");
        self.sign_mu(&mu, &rnd)
    }

    pub(super) fn sign_mu(
        &self,
        Representative(mu): &Representative,
        rnd: &[u8; 32],
    ) -> Result<MlDsaSignature, SignError> {
        let key = &self.0;
        let set = key.public.set;
        let p = set.params();
        let mut seed = MaskSeed(Zeroizing::new([0; 64]));
        shake(&[&key.expanded[p.expanded().key], rnd, mu], &mut seed.0[..]);

        // Allocate once. Each attempt overwrites the entire candidate.
        let mut z = vector(p.l, Poly::zero);
        let mut y_hat = vector(p.l, Ntt::zero);
        let mut w = vector(p.k, Poly::zero);
        let mut hints = vector(p.k, Poly::zero);
        let mut acc = Zeroizing::new(Acc::zero());
        let mut tmp = Zeroizing::new(Poly::zero());
        let mut c = Zeroizing::new(Ntt::zero());
        let mut bytes = Zeroizing::new([0; W1_MAX_BYTES]);
        let packed = &mut bytes[..p.w_bytes()];
        let mut commitment = Zeroizing::new([0; 64]);
        let digest = &mut commitment[..p.commitment];

        retry(p.l, |nonce| {
            // z holds y until the challenge is ready.
            sample::masks(p, &seed, nonce, &mut z);
            for (dest, src) in y_hat.iter_mut().zip(z.iter()) {
                dest.transform(src);
            }
            let mut h = Shake256::new();
            h.update(mu);
            for (row, v) in key.matrix.chunks_exact(p.l).zip(w.iter_mut()) {
                acc.row(row, &y_hat);
                acc.invert(v);
                for j in 0..N {
                    tmp.0[j] = p.high(canonical(v.0[j]));
                }
                tmp.pack_w1(packed, p);
                h.update(packed);
            }
            h.finalize_into(digest);
            sample::challenge(digest, p.tau, &mut tmp)
                .map_err(|_| SignError::Search(Search::Challenge))?;
            c.transform(&tmp);

            let mut bad = 0u64;
            for (v, s) in z.iter_mut().zip(key.s1.iter()) {
                acc.add(&c, s);
                acc.invert(&mut tmp);
                // |cs1| <= tau*eta. Centered addition cannot wrap mod q.
                for j in 0..N {
                    v.0[j] += tmp.0[j];
                    bad |= u64::from(v.0[j].abs() >= p.response_limit());
                }
            }
            let mut weight = 0i32;
            for i in 0..p.k {
                acc.add(&c, &key.s2[i]);
                acc.invert(&mut tmp);
                for j in 0..N {
                    let r = canonical(w[i].0[j] - tmp.0[j]);
                    w[i].0[j] = r;
                    let (_, low) = p.decompose(r);
                    bad |= u64::from(low.abs() >= p.gamma2.value() - p.beta());
                }
                acc.add(&c, &key.t0[i]);
                acc.invert(&mut tmp);
                for j in 0..N {
                    let ct = tmp.0[j];
                    bad |= u64::from(ct.abs() >= p.gamma2.value());
                    let r = w[i].0[j];
                    let hint = i32::from(p.high(r) != p.high(canonical(r + ct)));
                    hints[i].0[j] = hint;
                    weight += hint;
                }
            }
            let limit = i32::try_from(p.omega).expect("the largest hint limit is 80");
            bad |= u64::from(weight > limit);
            let rejected = declassify(opaque(bad) != 0);
            #[cfg(all(test, target_os = "linux", target_arch = "x86_64"))]
            memcheck::candidate(rejected, digest, &z, &hints);
            if rejected {
                return Ok(None);
            }

            // Only accepted hint positions may control stores. No candidate
            // bytes are copied to unguarded storage before this point.
            declassify_mut(digest);
            declassify_mut(&mut z[..]);
            declassify_mut(&mut hints[..]);
            let mut sig = vec![0; set.signature_len()];
            let fields = p.signature();
            sig[fields.commitment].copy_from_slice(digest);
            let encoded = &mut sig[fields.response];
            for (v, out) in z.iter().zip(encoded.chunks_exact_mut(p.z_bytes())) {
                v.pack_z(out, p);
            }
            packed::pack_hints(p, &mut sig, &hints);
            Ok(Some(MlDsaSignature { set, bytes: sig }))
        })
    }
}

/// Entries of the matrix that a verification has at a time, if the key keeps none. They
/// are 8 KiB, and enough streams at once for every kernel, also where a row has fewer.
const MATRIX_SLAB: usize = 8;

impl MlDsaPublicKey {
    /// Verifies a pure ML-DSA signature with the empty context. One of another parameter set
    /// than that of this key is wrong, whatever else there is to it.
    pub fn verify(&self, msg: &[u8], sig: &MlDsaSignature) -> Result<(), VerificationFailed> {
        let mu = self.representative(&[], msg).expect("empty context");
        self.verify_mu(&mu, sig)
    }

    pub(super) fn verify_mu(
        &self,
        Representative(mu): &Representative,
        sig: &MlDsaSignature,
    ) -> Result<(), VerificationFailed> {
        // Before anything of it is read by the layout of this set.
        if sig.set != self.set {
            return Err(VerificationFailed);
        }
        let p = self.set.params();
        let fields = p.signature();
        let digest = &sig.bytes[fields.commitment];
        let encoded = &sig.bytes[fields.response];
        let mut hint_rows = packed::hint_rows(p, &sig.bytes);
        let mut hints = Poly::zero();
        let mut z = Vec::with_capacity(p.l);
        let mut tmp = Poly::zero();
        for bytes in encoded.chunks_exact(p.z_bytes()) {
            tmp.unpack_z(bytes, p);
            if tmp.0.iter().any(|x| x.abs() >= p.response_limit()) {
                return Err(VerificationFailed);
            }
            let mut v = Ntt::zero();
            v.transform(&tmp);
            z.push(v);
        }
        sample::challenge(digest, p.tau, &mut tmp).map_err(|_| VerificationFailed)?;
        let mut c = Ntt::zero();
        c.transform(&tmp);
        let public = p.public();
        let rho = &self.bytes[public.rho];
        let t1 = &self.bytes[public.t1];
        let mut h = Shake256::new();
        h.update(mu);
        let mut high = Ntt::zero();
        let mut acc = Acc::zero();
        let mut bytes = [0; W1_MAX_BYTES];
        let packed = &mut bytes[..p.w_bytes()];
        let rows = t1.as_chunks::<T1_BYTES>().0;
        let count = p.k * p.l;
        let mut scratch = Vec::new();
        // Kept only if the signature is right. Nobody has to wait for an expansion of another
        // thread, and a wrong signature leaves nothing behind.
        let mut expanded = None;
        let whole = match &self.matrix {
            Some(kept) => Some(match kept.get() {
                Some(matrix) => matrix,
                None => &*expanded.insert(sample::matrix(rho, p)),
            }),
            None => {
                scratch.resize_with(MATRIX_SLAB, Ntt::zero);
                None
            }
        };
        for first in (0..count).step_by(MATRIX_SLAB) {
            let end = count.min(first + MATRIX_SLAB);
            let slab = if let Some(matrix) = whole {
                &matrix[first..end]
            } else {
                let slab = &mut scratch[..end - first];
                sample::matrix_entries(rho, p, first, slab);
                &*slab
            };
            // A row can begin in one slab and end in the next.
            for (at, entry) in (first..).zip(slab) {
                let (i, column) = (at / p.l, at % p.l);
                acc.add(entry, &z[column]);
                if column + 1 < p.l {
                    continue;
                }
                // Offset zero unpacks -t1. Its magnitude after shifting is
                // at most 1023 * 8192 = q-1, within the forward NTT bound.
                tmp.unpack_negated_t1(&rows[i]);
                for x in &mut tmp.0 {
                    *x <<= ROUND_BITS;
                }
                high.transform(&tmp);
                acc.add(&c, &high);
                acc.invert(&mut tmp);
                hints.set_hints(
                    hint_rows
                        .next()
                        .expect("a row of hints for each of the key"),
                );
                for j in 0..N {
                    tmp.0[j] = p.use_hint(canonical(tmp.0[j]), hints.0[j]);
                }
                tmp.pack_w1(packed, p);
                h.update(packed);
            }
        }
        let mut check = [0; 64];
        h.finalize_into(&mut check[..p.commitment]);
        if digest.ct_eq(&check[..p.commitment]).declassify() {
            if let (Some(kept), Some(matrix)) = (&self.matrix, expanded) {
                // Another thread can have been first, with the same matrix.
                drop(kept.set(matrix));
            }
            Ok(())
        } else {
            Err(VerificationFailed)
        }
    }
}

#[test]
fn last_attempt() {
    for l in [4u16, 5, 7] {
        for accept in [true, false] {
            let mut calls = 0;
            let result = retry(usize::from(l), |nonce| {
                assert_eq!(nonce, calls * l);
                calls += 1;
                Ok((accept && calls == 821).then_some(nonce))
            });
            assert_eq!(calls, 821);
            assert_eq!(
                result,
                if accept {
                    Ok(820 * l)
                } else {
                    Err(SignError::Search(Search::Candidate))
                }
            );
        }
    }
}
