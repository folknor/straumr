// Adapted from compress-lib under MIT. See NOTICE.
//! Huffman code construction for the encoder: length-limited code lengths
//! from symbol frequencies, and canonical codes from lengths.

#![allow(
    clippy::cast_possible_truncation,
    reason = "DEFLATE Huffman symbol indices and code lengths fit their table widths"
)]

pub(crate) const MAX_SYMBOLS: usize = 288;

pub(crate) fn lengths(freq: &[u32], limit: u32, lens: &mut [u8]) {
    let n_all = freq.len();
    lens[..n_all].fill(0);

    // Used symbols, sorted by (frequency, symbol).
    let mut order = [0u16; MAX_SYMBOLS];
    let mut n = 0;
    for (s, &f) in freq.iter().enumerate() {
        if f != 0 {
            order[n] = s as u16;
            n += 1;
        }
    }
    let order = &mut order[..n];
    order.sort_unstable_by_key(|&s| (freq[s as usize], s));
    match n {
        0 => return,
        1 => {
            lens[order[0] as usize] = 1;
            return;
        }
        _ => {}
    }

    // Huffman's algorithm with two queues: sorted leaves, and internal
    // nodes, which are created in non-decreasing weight order.
    let mut weight = [0u64; MAX_SYMBOLS];
    let mut leaf_parent = [0u16; MAX_SYMBOLS];
    let mut node_parent = [0u16; MAX_SYMBOLS];
    let (mut leaf, mut front, mut back) = (0usize, 0usize, 0usize);
    let pick =
        |leaf: &mut usize, front: &mut usize, back: usize, weight: &[u64]| -> (bool, usize) {
            let take_leaf = *leaf < n
                && (*front >= back || u64::from(freq[order[*leaf] as usize]) <= weight[*front]);
            if take_leaf {
                *leaf += 1;
                (true, *leaf - 1)
            } else {
                *front += 1;
                (false, *front - 1)
            }
        };
    for _ in 0..n - 1 {
        let mut w = 0;
        for _ in 0..2 {
            let (is_leaf, i) = pick(&mut leaf, &mut front, back, &weight);
            if is_leaf {
                w += u64::from(freq[order[i] as usize]);
                leaf_parent[i] = back as u16;
            } else {
                w += weight[i];
                node_parent[i] = back as u16;
            }
        }
        weight[back] = w;
        back += 1;
    }
    // Depths: the root is the last node created.
    let mut depth = [0u32; MAX_SYMBOLS];
    for j in (0..back - 1).rev() {
        depth[j] = depth[node_parent[j] as usize] + 1;
    }
    let mut len = [0u32; MAX_SYMBOLS];
    for i in 0..n {
        len[i] = (depth[leaf_parent[i] as usize] + 1).min(limit);
    }

    // Repair the Kraft sum after clamping: lengthen the rarest symbols until
    // the code is not over-full, then shorten the longest until it is
    // complete. `len` is in `order`, so index 0 is the rarest.
    let full = 1u64 << limit;
    let mut kraft: u64 = len[..n].iter().map(|&l| 1u64 << (limit - l)).sum();
    while kraft > full {
        for l in &mut len[..n] {
            if *l < limit {
                kraft -= 1u64 << (limit - *l - 1);
                *l += 1;
                if kraft <= full {
                    break;
                }
            }
        }
    }
    while kraft < full {
        // The longest code, most frequent among ties (the latest in order).
        let mut best = 0;
        for i in 0..n {
            if len[i] >= len[best] {
                best = i;
            }
        }
        kraft += 1u64 << (limit - len[best]);
        len[best] -= 1;
    }
    for i in 0..n {
        lens[order[i] as usize] = len[i] as u8;
    }
}

pub(crate) fn codes(lens: &[u8], codes: &mut [u16]) {
    let mut count = [0u16; 16];
    for &l in lens {
        count[l as usize] += 1;
    }
    count[0] = 0;
    let mut next = [0u16; 16];
    let mut code = 0u16;
    for bits in 1..16 {
        code = (code + count[bits - 1]) << 1;
        next[bits] = code;
    }
    for (s, &l) in lens.iter().enumerate() {
        if l != 0 {
            let c = next[l as usize];
            next[l as usize] += 1;
            codes[s] = c.reverse_bits() >> (16 - l);
        } else {
            codes[s] = 0;
        }
    }
}
