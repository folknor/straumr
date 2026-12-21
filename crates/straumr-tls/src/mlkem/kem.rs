//! ML-KEM key encapsulation (FIPS 203 §6) - the Fujisaki-Okamoto wrapper
//! around K-PKE, including the constant-time implicit rejection in
//! decapsulation for ML-KEM-768.

use super::{MlKem768, indcpa};
use crate::ct::{ConditionallySelectable, ConstantTimeEq};
use crate::hash::{ExtendableOutput, Shake256, XofReader, sha3_256, sha3_512};
use crate::zeroize::Zeroize;

/// ML-KEM.KeyGen_internal (FIPS 203 Algorithm 16).
pub(crate) fn keygen(d: &[u8; 32], z: &[u8; 32], ek: &mut [u8], dk: &mut [u8]) {
    debug_assert_eq!(ek.len(), MlKem768::ENCAPS_KEY_BYTES);
    debug_assert_eq!(dk.len(), MlKem768::DECAPS_KEY_BYTES);

    let pke_dk = MlKem768::PKE_SECRET_BYTES;
    let pke_ek = MlKem768::ENCAPS_KEY_BYTES;

    // K-PKE keygen writes ek (full ek_bytes) and dk_pke (first POLYBYTES·K of dk).
    indcpa::keygen(d, ek, &mut dk[..pke_dk]);

    // dk = dk_pke ‖ ek ‖ H(ek) ‖ z
    dk[pke_dk..pke_dk + pke_ek].copy_from_slice(ek);
    dk[pke_dk + pke_ek..pke_dk + pke_ek + 32].copy_from_slice(&sha3_256(ek));
    let total = dk.len();
    dk[total - 32..].copy_from_slice(z);
}

/// ML-KEM.Encaps_internal (FIPS 203 Algorithm 17). Writes the ciphertext to
/// `ct` and returns the 32-byte shared secret. `hek` is `H(ek)`, which the
/// encapsulation-key types compute once at construction.
pub(crate) fn encaps(ek: &[u8], hek: &[u8; 32], m: &[u8; 32], ct: &mut [u8]) -> [u8; 32] {
    debug_assert_eq!(ek.len(), MlKem768::ENCAPS_KEY_BYTES);
    debug_assert_eq!(ct.len(), MlKem768::CIPHERTEXT_BYTES);

    let mut g_in = [0u8; 64];
    g_in[..32].copy_from_slice(m);
    g_in[32..].copy_from_slice(hek);
    let mut g = sha3_512(&g_in);
    let mut shared = [0u8; 32];
    shared.copy_from_slice(&g[..32]);
    let mut r = [0u8; 32];
    r.copy_from_slice(&g[32..]);

    indcpa::encrypt(ek, m, &r, ct);

    // Wipe the transient secrets (the G input containing `m`, the G output
    // containing both the shared secret and the coins, and the coins copy)
    // before they drop - same hygiene as `decaps`. `shared` is the caller's
    // return value.
    Zeroize::zeroize(&mut g_in);
    Zeroize::zeroize(&mut g);
    Zeroize::zeroize(&mut r);
    shared
}

/// ML-KEM.Decaps_internal (FIPS 203 Algorithm 18). The chosen shared secret is
/// selected in constant time: the re-encryption check never branches on secret
/// data, and the implicit-rejection value replaces `K'` via a masked copy.
pub(crate) fn decaps(dk: &[u8], ct: &[u8]) -> [u8; 32] {
    debug_assert_eq!(dk.len(), MlKem768::DECAPS_KEY_BYTES);
    debug_assert_eq!(ct.len(), MlKem768::CIPHERTEXT_BYTES);

    let pke_dk = MlKem768::PKE_SECRET_BYTES;
    let pke_ek = MlKem768::ENCAPS_KEY_BYTES;

    let dk_pke = &dk[..pke_dk];
    let ek = &dk[pke_dk..pke_dk + pke_ek];
    let hek = &dk[pke_dk + pke_ek..pke_dk + pke_ek + 32];
    let z = &dk[dk.len() - 32..];

    let mut m_prime = indcpa::decrypt(dk_pke, ct);

    let mut g_in = [0u8; 64];
    g_in[..32].copy_from_slice(&m_prime);
    g_in[32..].copy_from_slice(hek);
    let mut g = sha3_512(&g_in);
    let mut k_prime = [0u8; 32];
    k_prime.copy_from_slice(&g[..32]);
    let mut r_prime = [0u8; 32];
    r_prime.copy_from_slice(&g[32..]);

    // K̄ ← J(z ‖ c) via SHAKE256 over the two slices.
    let mut k_bar = [0u8; 32];
    let mut shake = Shake256::new();
    shake.update(z);
    shake.update(ct);
    shake.finalize_xof().read(&mut k_bar);

    // Re-encrypt and compare in constant time; keep K' iff the ciphertext
    // matches.
    let mut ct_cmp = [0u8; MlKem768::CIPHERTEXT_BYTES];
    indcpa::encrypt(ek, &m_prime, &r_prime, &mut ct_cmp);

    let matches = ct.ct_eq(ct_cmp.as_slice());
    let mut out = k_bar;
    out.conditional_assign(&k_prime, matches);

    // Wipe the transient secrets (the decrypted message, the G output, the
    // key/coins derived from it, the implicit-rejection secret K̄ - `out`
    // already holds its own copy - and the re-encryption buffer, which on the
    // reject path is a deterministic function of the secret m') before they
    // drop.
    Zeroize::zeroize(&mut m_prime);
    Zeroize::zeroize(&mut g_in);
    Zeroize::zeroize(&mut g);
    Zeroize::zeroize(&mut k_prime);
    Zeroize::zeroize(&mut r_prime);
    Zeroize::zeroize(&mut k_bar);
    Zeroize::zeroize(&mut ct_cmp);
    out
}
