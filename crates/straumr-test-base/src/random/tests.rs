use super::*;

#[test]
fn consecutive_seeds_give_distinct_blocks() {
    let mut blocks = std::collections::BTreeSet::new();
    for seed in 0..512 {
        let mut block = [0; 16];
        Stream::seeded(seed).fill(&mut block);
        assert!(blocks.insert(block), "seed {seed}");
    }
}

#[test]
fn zero_seed_and_stream_position() {
    let mut stream = Stream::seeded(0);
    assert_eq!(stream.word(), 0xe220_a839_7b1d_cdaf);
    let mut bytes = [0; 2];
    stream.fill(&mut bytes);
    assert_eq!(bytes, [0x6e, 0x06]);
    assert_eq!(stream.index(1), 0);
}
