use super::{BlockCounter, ChaCha20, Nonce96, Zeroizing};
/// The ChaCha20 quarter-round on four words of the state (RFC 8439 §2.1).
#[inline]
fn quarter_round(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(7);
}

impl ChaCha20 {
    /// Generates the 64-byte keystream block for `(nonce, counter)`.
    ///
    /// Both matrices are wiped, since the key is in the one and can be computed from the
    /// other. The block is as good as the key for the bytes it covers, and the caller's to wipe.
    pub(super) fn block(&self, nonce: Nonce96, counter: BlockCounter) -> [u8; 64] {
        let initial = Zeroizing::new(self.state(nonce, counter));
        let mut s = Zeroizing::new(*initial);
        // 20 rounds = 10 double-rounds (column rounds then diagonal rounds).
        for _ in 0..10 {
            quarter_round(&mut s, 0, 4, 8, 12);
            quarter_round(&mut s, 1, 5, 9, 13);
            quarter_round(&mut s, 2, 6, 10, 14);
            quarter_round(&mut s, 3, 7, 11, 15);
            quarter_round(&mut s, 0, 5, 10, 15);
            quarter_round(&mut s, 1, 6, 11, 12);
            quarter_round(&mut s, 2, 7, 8, 13);
            quarter_round(&mut s, 3, 4, 9, 14);
        }

        let mut out = [0u8; 64];
        for (i, chunk) in out.as_chunks_mut::<4>().0.iter_mut().enumerate() {
            let word = s[i].wrapping_add(initial[i]);
            *chunk = word.to_le_bytes();
        }
        out
    }
}
