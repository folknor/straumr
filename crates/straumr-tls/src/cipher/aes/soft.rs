//! Table-free portable AES.
use super::{Schedule, gf::sub_words};
use crate::zeroize::Zeroize;

// The state is one little-endian `u128` per block (byte `4·col + row` at bits
// `8·(4·col + row)`), so ShiftRows, MixColumns and AddRoundKey are a handful of
// whole-state shifts, masks and XORs. SubBytes goes through the bitsliced
// S-box in `gf`, two blocks per evaluation when a batch allows it.

/// Bytes of row 0 (state bytes 0, 4, 8, 12); row `r` is this shifted by `8r`.
const ROW0: u128 = 0x0000_00ff_0000_00ff_0000_00ff_0000_00ff;
/// The low bit of every byte lane.
const LSB: u128 = 0x0101_0101_0101_0101_0101_0101_0101_0101;
/// The low bit of every 32-bit column.
const EVERY_COLUMN: u128 = 0x0000_0001_0000_0001_0000_0001_0000_0001;

/// Loads round key `i` as a state word.
#[inline(always)]
fn round_key(rk: &impl Schedule, i: usize) -> u128 {
    u128::from_le_bytes(rk.keys()[i])
}

/// SubBytes (`inv == false`) or InvSubBytes on one or two states.
#[inline(always)]
pub(super) fn sub_layer(s: &mut [u128], inv: bool) {
    debug_assert!(s.len() <= 2);
    let mut w = [0u64; 4];
    for (pair, &x) in w.chunks_exact_mut(2).zip(s.iter()) {
        pair[0] = x as u64;
        pair[1] = (x >> 64) as u64;
    }
    sub_words(&mut w, inv);
    for (pair, x) in w.chunks_exact(2).zip(s.iter_mut()) {
        *x = pair[0] as u128 | (pair[1] as u128) << 64;
    }
    // `sub_words` is never inlined, so this copy is in memory. What the last
    // round leaves in it gives the last round key to whoever knows the
    // ciphertext block, and in the key schedule it is a schedule word.
    w.zeroize();
}

/// ShiftRows: row `r` moves left by `r` columns, i.e. byte `4c + r` takes
/// byte `4(c + r) + r`, which is a rotation of the whole state by `32r` bits.
#[inline(always)]
fn shift_rows(s: u128) -> u128 {
    (s & ROW0)
        | (s.rotate_right(32) & ROW0 << 8)
        | (s.rotate_right(64) & ROW0 << 16)
        | (s.rotate_right(96) & ROW0 << 24)
}

/// Inverse of [`shift_rows`].
#[inline(always)]
pub(super) fn inv_shift_rows(s: u128) -> u128 {
    (s & ROW0)
        | (s.rotate_left(32) & ROW0 << 8)
        | (s.rotate_left(64) & ROW0 << 16)
        | (s.rotate_left(96) & ROW0 << 24)
}

/// `xtime` (multiplication by `x` mod `0x11b`) on every byte lane. The
/// reduction is a shift-XOR of each lane's carried-out top bit: branch-free
/// and multiplier-free.
#[inline(always)]
fn xtime(x: u128) -> u128 {
    let hi = (x >> 7) & LSB;
    ((x & (LSB * 0x7f)) << 1) ^ hi ^ (hi << 1) ^ (hi << 3) ^ (hi << 4)
}

/// Rotates every column by `k` bytes: byte `r` of each column takes byte
/// `r + k` of the same column.
#[inline(always)]
fn rot_columns<const K: u32>(s: u128) -> u128 {
    // The low `32 - 8k` bits of every column: the right shift fills them from
    // the same column, the left shift fills the rest.
    let low = ((u32::MAX >> (8 * K)) as u128) * EVERY_COLUMN;
    ((s >> (8 * K)) & low) | ((s << (32 - 8 * K)) & !low)
}

/// MixColumns: `out_r = 2·a_r ⊕ 3·a_{r+1} ⊕ a_{r+2} ⊕ a_{r+3}`
/// `= 2·(a_r ⊕ a_{r+1}) ⊕ a_{r+1} ⊕ (a_{r+2} ⊕ a_{r+3})` in every column.
#[inline(always)]
fn mix_columns(s: u128) -> u128 {
    let r1 = rot_columns::<1>(s);
    let t = s ^ r1;
    xtime(t) ^ r1 ^ rot_columns::<2>(t)
}

/// InvMixColumns = MixColumns ∘ (`a_r ⊕= 4·(a_r ⊕ a_{r+2})`), the
/// factorisation of the inverse matrix from *The Design of Rijndael*.
#[inline(always)]
pub(super) fn inv_mix_columns(s: u128) -> u128 {
    mix_columns(s ^ xtime(xtime(s ^ rot_columns::<2>(s))))
}

/// Encrypts one or two states with the expanded round keys. SubBytes is
/// a byte-wise map and ShiftRows a byte permutation, so they commute; the
/// S-box layer runs first so both states share one bitsliced evaluation.
fn encrypt_n<S: Schedule>(rk: &S, s: &mut [u128]) {
    let k = round_key(rk, 0);
    s.iter_mut().for_each(|x| *x ^= k);
    for round in 1..S::NR {
        sub_layer(s, false);
        let k = round_key(rk, round);
        s.iter_mut()
            .for_each(|x| *x = mix_columns(shift_rows(*x)) ^ k);
    }
    sub_layer(s, false);
    let k = round_key(rk, S::NR);
    s.iter_mut().for_each(|x| *x = shift_rows(*x) ^ k);
}

/// Decrypts one or two states (FIPS-197 inverse cipher).
fn decrypt_n<S: Schedule>(rk: &S, s: &mut [u128]) {
    let k = round_key(rk, S::NR);
    s.iter_mut().for_each(|x| *x ^= k);
    for round in (1..S::NR).rev() {
        sub_layer(s, true);
        let k = round_key(rk, round);
        s.iter_mut()
            .for_each(|x| *x = inv_mix_columns(inv_shift_rows(*x) ^ k));
    }
    sub_layer(s, true);
    let k = round_key(rk, 0);
    s.iter_mut().for_each(|x| *x = inv_shift_rows(*x) ^ k);
}

/// Encrypts one block using the expanded round keys.
pub(super) fn encrypt<S: Schedule>(rk: &S, block: &mut [u8; 16]) {
    let mut s = [u128::from_le_bytes(*block)];
    encrypt_n(rk, &mut s);
    *block = s[0].to_le_bytes();
    s.zeroize();
}

/// Decrypts one block using the expanded round keys.
pub(super) fn decrypt<S: Schedule>(rk: &S, block: &mut [u8; 16]) {
    let mut s = [u128::from_le_bytes(*block)];
    decrypt_n(rk, &mut s);
    *block = s[0].to_le_bytes();
    s.zeroize();
}

/// Applies the software cipher to every 16-byte block of `blocks`, two at a
/// time (one bitsliced S-box evaluation covers both), then the odd one.
pub(super) fn crypt_blocks<S: Schedule, const INV: bool>(rk: &S, blocks: &mut [u8]) {
    let mut pairs = blocks.chunks_exact_mut(32);
    for pair in &mut pairs {
        let (a, b) = pair.split_at_mut(16);
        let mut s = [
            u128::from_le_bytes((&*a).try_into().expect("16-byte block")),
            u128::from_le_bytes((&*b).try_into().expect("16-byte block")),
        ];
        if INV {
            decrypt_n(rk, &mut s);
        } else {
            encrypt_n(rk, &mut s);
        }
        a.copy_from_slice(&s[0].to_le_bytes());
        b.copy_from_slice(&s[1].to_le_bytes());
        // Raw keystream when the caller is a CTR mode, plaintext when it is
        // CBC decryption.
        s.zeroize();
    }
    for block in pairs.into_remainder().chunks_exact_mut(16) {
        let b: &mut [u8; 16] = block.try_into().expect("16-byte chunk");
        if INV {
            decrypt(rk, b);
        } else {
            encrypt(rk, b);
        }
    }
}

#[cfg(test)]
/// Table-free constant-time AES round: `MixColumns(ShiftRows(SubBytes(state)))`
/// ⊕ `round_key`, the AESENC primitive (the software arm of [`super::AesRounds::round`]).
pub(super) fn aes_round_soft(state: [u8; 16], round_key: [u8; 16]) -> [u8; 16] {
    let mut s = [u128::from_le_bytes(state)];
    sub_layer(&mut s, false);
    (mix_columns(shift_rows(s[0])) ^ u128::from_le_bytes(round_key)).to_le_bytes()
}
