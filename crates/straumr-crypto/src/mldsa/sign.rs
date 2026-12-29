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
    mut attempt: impl FnMut(u16) -> Result<Option<T>, RngError>,
) -> Result<T, RngError> {
    let l = columns(l);
    for i in 0..ATTEMPTS {
        if let Some(result) = attempt(i * l)? {
            return Ok(result);
        }
    }
    Err(RngError::RetryLimitExceeded)
}

impl PrivateKey {
    /// Signs a message using pure ML-DSA with empty context. Always hedged. The
    /// signature is not verified before it is returned.
    /// Returns the entropy error or [RngError::RetryLimitExceeded] on
    /// candidate or challenge sampler exhaustion.
    pub fn try_sign<R: RngCore + CryptoRng>(
        &self,
        rng: &mut R,
        msg: &[u8],
    ) -> Result<Vec<u8>, RngError> {
        let mut rnd = Zeroizing::new([0; 32]);
        rng.try_fill_bytes(&mut rnd[..])?;
        let mu = self
            .public_key()
            .representative(&[], msg)
            .expect("empty context");
        self.sign_mu(&mu, &rnd)
    }

    pub(super) fn sign_mu(&self, mu: &[u8; 64], rnd: &[u8; 32]) -> Result<Vec<u8>, RngError> {
        let key = &self.0;
        let set = key.public.set;
        let p = set.params();
        let mut seed = Zeroizing::new([0; 64]);
        shake(&[&key.expanded[32..64], rnd, mu], &mut seed[..]);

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
            if sample::challenge(digest, p.tau, &mut tmp) {
                return Err(RngError::RetryLimitExceeded);
            }
            c.transform(&tmp);

            let mut bad = 0u64;
            for (v, s) in z.iter_mut().zip(key.s1.iter()) {
                acc.add(&c, s);
                acc.invert(&mut tmp);
                // |cs1| <= tau*eta. Centered addition cannot wrap mod q.
                for j in 0..N {
                    v.0[j] += tmp.0[j];
                    bad |= u64::from(v.0[j].abs() >= p.gamma1() - p.beta());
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
            let (prefix, rest) = sig.split_at_mut(p.commitment);
            prefix.copy_from_slice(digest);
            let (encoded, h) = rest.split_at_mut(p.l * p.z_bytes());
            for (v, out) in z.iter().zip(encoded.chunks_exact_mut(p.z_bytes())) {
                v.pack_z(out, p);
            }
            let mut count = 0;
            for (i, v) in hints.iter().enumerate() {
                for (j, &hint) in v.0.iter().enumerate() {
                    if hint != 0 {
                        h[count] = u8::try_from(j).expect("256 coefficients per polynomial");
                        count += 1;
                    }
                }
                h[p.omega + i] = u8::try_from(count).expect("at most 80 accepted hints");
            }
            Ok(Some(sig))
        })
    }
}

// FIPS 204 HintBitUnpack. Counts are cumulative. Only positions within
// the same polynomial have to increase. Unused slots must all be zero.
fn hints(p: Params, input: &[u8]) -> Result<Vec<Poly>, Error> {
    let (positions, ends) = input.split_at(p.omega);
    let mut out = Vec::with_capacity(p.k);
    let mut start = 0;
    for &end in ends {
        let end = usize::from(end);
        let row = positions.get(start..end).ok_or(Error::MalformedSignature)?;
        if row.windows(2).any(|w| w[0] >= w[1]) {
            return Err(Error::MalformedSignature);
        }
        let mut v = Poly::zero();
        for &j in row {
            v.0[usize::from(j)] = 1;
        }
        out.push(v);
        start = end;
    }
    if positions[start..].iter().any(|&v| v != 0) {
        return Err(Error::MalformedSignature);
    }
    Ok(out)
}

impl PublicKey {
    /// Verifies a pure ML-DSA signature with the empty context.
    pub fn verify(&self, msg: &[u8], sig: &[u8]) -> Result<(), Error> {
        let mu = self.representative(&[], msg).expect("empty context");
        self.verify_mu(&mu, sig)
    }

    pub(super) fn verify_mu(&self, mu: &[u8; 64], sig: &[u8]) -> Result<(), Error> {
        if sig.len() != self.set.signature_len() {
            return Err(Error::MalformedSignature);
        }
        let p = self.set.params();
        let (digest, rest) = sig.split_at(p.commitment);
        let (encoded, h) = rest.split_at(p.l * p.z_bytes());
        let hints = hints(p, h)?;
        let mut z = Vec::with_capacity(p.l);
        let mut tmp = Poly::zero();
        for bytes in encoded.chunks_exact(p.z_bytes()) {
            tmp.unpack_z(bytes, p);
            if tmp.0.iter().any(|x| x.abs() >= p.gamma1() - p.beta()) {
                return Err(Error::Verification);
            }
            let mut v = Ntt::zero();
            v.transform(&tmp);
            z.push(v);
        }
        if sample::challenge(digest, p.tau, &mut tmp) {
            return Err(Error::Verification);
        }
        let mut c = Ntt::zero();
        c.transform(&tmp);
        let (rho, t1) = self.bytes.split_at(32);
        let mut h = Shake256::new();
        h.update(mu);
        let mut entry = Ntt::zero();
        let mut acc = Acc::zero();
        let mut bytes = [0; W1_MAX_BYTES];
        let packed = &mut bytes[..p.w_bytes()];
        for (i, row) in t1.as_chunks::<T1_BYTES>().0.iter().enumerate() {
            for (j, v) in z.iter().enumerate() {
                sample::matrix(rho, i, j, &mut entry);
                acc.add(&entry, v);
            }
            // Offset zero unpacks -t1. Its magnitude after shifting is
            // at most 1023 * 8192 = q-1, within the forward NTT bound.
            tmp.unpack_negated_t1(row);
            for x in &mut tmp.0 {
                *x <<= ROUND_BITS;
            }
            entry.transform(&tmp);
            acc.add(&c, &entry);
            acc.invert(&mut tmp);
            for j in 0..N {
                tmp.0[j] = p.use_hint(canonical(tmp.0[j]), hints[i].0[j]);
            }
            tmp.pack_w1(packed, p);
            h.update(packed);
        }
        let mut check = [0; 64];
        h.finalize_into(&mut check[..p.commitment]);
        if digest.ct_eq(&check[..p.commitment]).declassify() {
            Ok(())
        } else {
            Err(Error::Verification)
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
                    Err(RngError::RetryLimitExceeded)
                }
            );
        }
    }
}
