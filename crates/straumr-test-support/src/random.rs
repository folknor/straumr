//! Streams of numbers that are the same in every run, for test inputs that no one has to write
//! out. None of them is random to anybody who knows the seed.

pub fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// The state must not be zero, which it would stay.
pub fn xorshift(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
}

/// xorshift64*. The multiplication scrambles the result, not the next state.
pub fn xorshift64_star(state: &mut u64) -> u64 {
    *state ^= *state >> 12;
    *state ^= *state << 25;
    *state ^= *state >> 27;
    state.wrapping_mul(0x2545_F491_4F6C_DD1D)
}

pub fn fill(seed: u64, out: &mut [u8]) {
    let mut x = seed | 1;
    for b in out {
        *b = xorshift64_star(&mut x).to_be_bytes()[0];
    }
}

#[test]
fn starred_stream_and_its_high_bytes() {
    let mut state = 1;
    let words = [
        0x47e4_ce4b_896c_dd1d,
        0xabcf_a6a8_e079_651d,
        0xb9d1_0d8f_eb73_1f57,
    ];
    for word in words {
        assert_eq!(xorshift64_star(&mut state), word);
    }
    let mut bytes = [0; 3];
    fill(0, &mut bytes);
    assert_eq!(bytes, [0x47, 0xab, 0xb9]);
}

pub fn lcg(state: &mut u64) -> u64 {
    *state = state
        .wrapping_mul(6364136223846793005)
        .wrapping_add(1442695040888963407);
    *state ^ (*state >> 29)
}
