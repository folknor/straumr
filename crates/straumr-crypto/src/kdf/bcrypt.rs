//! OpenBSD bcrypt_pbkdf for local OpenSSH key files.
mod pi;
use super::{Password, Salt};
use crate::hash::{Digest, Sha512};
use core::num::NonZeroU32;
use straumr_base::wipe::Zeroizing;

/// Derive the combined key and IV in one call. Output length affects the
/// interleaving, so separate calls for the two fields give the wrong result.
/// Reject empty passwords, empty salts and salts over 1 MiB. Bound untrusted round counts before
/// calling. Blowfish uses secret-indexed S-boxes, so this local file
/// operation is unsuitable where cache timing is observable.
pub fn bcrypt_pbkdf<const N: usize>(
    Password(password): Password<'_>,
    Salt(salt): Salt<'_>,
    rounds: NonZeroU32,
) -> Option<Zeroizing<[u8; N]>> {
    const {
        assert!(N > 0 && N <= 1024);
    }
    if password.is_empty() || salt.is_empty() || salt.len() > 1 << 20 {
        return None;
    }
    let mut out = Zeroizing::new([0; N]);
    let mut pass = Zeroizing::new([0; 64]);
    let mut h = Sha512::new();
    h.update(password);
    h.finalize_into(&mut pass);
    let stride = N.div_ceil(32);
    for column in 0..stride {
        let mut h = Sha512::new();
        h.update(salt);
        h.update(
            &u32::try_from(column + 1)
                .expect("at most 32 columns")
                .to_be_bytes(),
        );
        let mut digest = Zeroizing::new([0; 64]);
        let mut block = Zeroizing::new([0; 32]);
        for _ in 0..rounds.get() {
            h.finalize_into(&mut digest);
            hash(&pass, &digest, &mut block);
            for (dst, byte) in out[column..].iter_mut().step_by(stride).zip(block.iter()) {
                *dst ^= byte;
            }
            h = Sha512::new();
            h.update(&*block);
        }
    }
    Some(out)
}

// 18 P words, then four S-boxes. Every expansion replaces the entire
// schedule in order, using each newly written pair for the next encryption.
fn encrypt(state: &[u32; 1042], pair: &mut [u32; 2]) {
    let [mut l, mut r] = *pair;
    for p in &state[..16] {
        l ^= p;
        let [a, b, c, d] = l.to_be_bytes().map(usize::from);
        let sum = state[18 + a].wrapping_add(state[274 + b]);
        r ^= (sum ^ state[530 + c]).wrapping_add(state[786 + d]);
        core::mem::swap(&mut l, &mut r);
    }
    *pair = [r ^ state[17], l ^ state[16]];
}

fn expand(state: &mut [u32; 1042], key: &[u8; 64], salt: &[u8; 64]) {
    let words = key.as_chunks::<4>().0;
    for (p, word) in state[..18].iter_mut().zip(words.iter().cycle()) {
        *p ^= u32::from_be_bytes(*word);
    }
    let mut pair = Zeroizing::new([0; 2]);
    let mut mix = salt.as_chunks::<4>().0.iter().cycle();
    for i in (0..1042).step_by(2) {
        for word in pair.iter_mut() {
            *word ^= u32::from_be_bytes(*mix.next().expect("16 words cycling"));
        }
        encrypt(state, &mut pair);
        state[i..i + 2].copy_from_slice(&*pair);
    }
}

fn hash(pass: &[u8; 64], salt: &[u8; 64], out: &mut [u8; 32]) {
    let mut state = Zeroizing::new(pi::INITIAL);
    expand(&mut state, pass, salt);
    for _ in 0..64 {
        expand(&mut state, salt, &[0; 64]);
        expand(&mut state, pass, &[0; 64]);
    }
    let text = b"OxychromaticBlowfishSwatDynamite";
    for (src, dst) in text
        .as_chunks::<8>()
        .0
        .iter()
        .zip(out.as_chunks_mut::<8>().0)
    {
        let mut pair = Zeroizing::new([0; 2]);
        for (word, bytes) in pair.iter_mut().zip(src.as_chunks::<4>().0) {
            *word = u32::from_be_bytes(*bytes);
        }
        for _ in 0..64 {
            encrypt(&state, &mut pair);
        }
        for (word, bytes) in pair.iter().zip(dst.as_chunks_mut::<4>().0) {
            *bytes = word.to_le_bytes();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn interleaved_key_and_iv() {
        // Independently calculated with Python bcrypt.kdf, desired_key_bytes=48.
        let rounds = NonZeroU32::new(4).unwrap();
        let derive = |p, s| bcrypt_pbkdf::<48>(Password(p), Salt(s), rounds);
        assert!(derive(b"", b"salt").is_none());
        assert!(derive(b"password", b"").is_none());
        assert_eq!(
            *derive(b"password", b"salt").unwrap(),
            straumr_test_base::from_hex(
                "5ba4bfc60c7ac272931458407f4c1c4936ea356c55125c5a279b791d65bf9842d49d7e1b572a9052715ebfa9421e7e94"
            )
        );
    }
}
