use proptest::prelude::*;

pub const CASES: u32 = 8192;

pub fn trim_trailing_ows(mut v: &[u8]) -> &[u8] {
    while let [rest @ .., b' ' | b'\t'] = v {
        v = rest;
    }
    v
}

#[derive(Clone, Debug)]
pub enum Op {
    Insert(usize, u8),
    Replace(usize, u8),
    Remove(usize),
}

pub fn op(interesting: &'static [u8]) -> impl Strategy<Value = Op> {
    let byte = prop_oneof![
        3 => proptest::sample::select(interesting),
        1 => any::<u8>(),
    ];
    prop_oneof![
        (any::<usize>(), byte.clone()).prop_map(|(p, b)| Op::Insert(p, b)),
        (any::<usize>(), byte).prop_map(|(p, b)| Op::Replace(p, b)),
        any::<usize>().prop_map(Op::Remove),
    ]
}

pub fn mutate(seed: &[u8], ops: &[Op]) -> Vec<u8> {
    let mut v = seed.to_vec();
    for op in ops {
        match *op {
            Op::Insert(p, b) => v.insert(p % (v.len() + 1), b),
            Op::Replace(p, b) if !v.is_empty() => {
                let i = p % v.len();
                v[i] = b;
            }
            Op::Remove(p) if !v.is_empty() => {
                let _ = v.remove(p % v.len());
            }
            _ => {}
        }
    }
    v
}

/// Every single-byte mutation of every seed: each interesting byte inserted
/// and substituted at each position, and each byte removed.
pub fn single_mutations(seeds: &[&[u8]], interesting: &[u8]) -> Vec<Vec<u8>> {
    let mut all = Vec::new();
    for seed in seeds {
        for pos in 0..=seed.len() {
            for &b in interesting {
                all.push(mutate(seed, &[Op::Insert(pos, b)]));
                if pos < seed.len() {
                    all.push(mutate(seed, &[Op::Replace(pos, b)]));
                }
            }
            if pos < seed.len() {
                all.push(mutate(seed, &[Op::Remove(pos)]));
            }
        }
    }
    all
}
#[test]
fn fixed_edits_wrap_and_skip_empty_inputs() {
    use Op::*;
    assert_eq!(
        mutate(b"ab", &[Insert(5, b'c'), Replace(4, b'x'), Remove(3)]),
        b"xc"
    );
    assert_eq!(mutate(b"", &[Remove(0), Replace(0, 1), Insert(9, 2)]), [2]);
}
