//! Compatibility vectors carried forward from the original handshake helpers.
use base64_022::{Engine, engine::general_purpose::STANDARD};
use proptest::prelude::*;
use sha1::{Digest, Sha1};

fn sha1(bytes: &[u8]) -> [u8; 20] {
    Sha1::digest(bytes).into()
}

fn encode(input: &[u8]) -> String {
    let mut bytes = vec![0; base64_022::encoded_len(input.len(), true).unwrap()];
    let len = STANDARD.encode_slice(input, &mut bytes).unwrap();
    bytes.truncate(len);
    String::from_utf8(bytes).unwrap()
}

fn decode(input: &str) -> Option<Vec<u8>> {
    let mut bytes = vec![0; input.len()];
    let len = STANDARD.decode_slice(input, &mut bytes).ok()?;
    bytes.truncate(len);
    Some(bytes)
}

#[test]
fn test_base64_rfc4648_vectors_match() {
    // RFC 4648 section 10.
    for (plain, coded) in [
        ("", ""),
        ("f", "Zg=="),
        ("fo", "Zm8="),
        ("foo", "Zm9v"),
        ("foob", "Zm9vYg=="),
        ("fooba", "Zm9vYmE="),
        ("foobar", "Zm9vYmFy"),
    ] {
        assert_eq!(encode(plain.as_bytes()), coded);
        assert_eq!(decode(coded).as_deref(), Some(plain.as_bytes()));
    }
}

#[test]
fn test_base64_decode_noncanonical_refused() {
    for bad in [
        "Zg", "Zg=", "Zg===", "Zh==", "Zm9=", "Z===", "====", "Zm 9v", "Zm9v\n", "Zm-v", "Zm_v",
        "Zg==Zg==", "=Zg=",
    ] {
        assert_eq!(decode(bad), None, "{bad:?}");
    }
    let mut small = [0u8; 2];
    assert!(STANDARD.decode_slice(b"Zm9v", &mut small).is_err());
}

proptest! {
    #[test]
    fn prop_round_trip(data in proptest::collection::vec(any::<u8>(), 0..100)) {
        let coded = encode(&data);
        prop_assert_eq!(coded.len(), base64_022::encoded_len(data.len(), true).unwrap());
        prop_assert_eq!(decode(&coded), Some(data));
    }

    #[test]
    fn prop_decode_accepts_only_canonical(text in "[A-Za-z0-9+/=]{0,16}") {
        // Anything decode accepts must re-encode to itself.
        if let Some(bytes) = decode(&text) {
            prop_assert_eq!(encode(&bytes), text);
        }
    }
}
fn hex(bytes: &[u8]) -> std::string::String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    bytes
        .iter()
        .flat_map(|b| [b >> 4, b & 0x0f])
        .map(|d| char::from(DIGITS[usize::from(d)]))
        .collect()
}

#[test]
fn test_sha1_rfc3174_vectors_match() {
    // RFC 3174 section 7.3, TEST1 to TEST4, plus the empty message.
    assert_eq!(hex(&sha1(b"")), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
    assert_eq!(
        hex(&sha1(b"abc")),
        "a9993e364706816aba3e25717850c26c9cd0d89d"
    );
    assert_eq!(
        hex(&sha1(
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
        )),
        "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
    );
    let million_a = std::vec![b'a'; 1_000_000];
    assert_eq!(
        hex(&sha1(&million_a)),
        "34aa973cd4c4daa4f61eeb2bdbad27316534016f"
    );
    let test4: Vec<u8> =
        b"0123456701234567012345670123456701234567012345670123456701234567".repeat(10);
    assert_eq!(
        hex(&sha1(&test4)),
        "dea356a2cddd90c7a7ecedc5ebb563934f460452"
    );
}

#[test]
fn test_sha1_padding_boundaries_match() {
    // Lengths around the 55/56/64-byte padding boundaries, against
    // values computed with an independent implementation (Python hashlib).
    let cases: &[(usize, &str)] = &[
        (55, "c1c8bbdc22796e28c0e15163d20899b65621d65a"),
        (56, "c2db330f6083854c99d4b5bfb6e8f29f201be699"),
        (63, "03f09f5b158a7a8cdad920bddc29b81c18a551f5"),
        (64, "0098ba824b5c16427bd7a1122a5a442a25ec644d"),
        (65, "11655326c708d70319be2610e8a57d9a5b959d3b"),
    ];
    for (len, digest) in cases {
        assert_eq!(hex(&sha1(&std::vec![b'a'; *len])), *digest, "length {len}");
    }
}

proptest! {
    #[test]
    fn prop_streaming_matches_one_shot(
        data in proptest::collection::vec(any::<u8>(), 0..400),
        cuts in proptest::collection::vec(any::<usize>(), 0..6),
    ) {
        let mut points: Vec<usize> = cuts.iter().map(|c| c % (data.len() + 1)).collect();
        points.sort_unstable();
        let mut h = Sha1::new();
        let mut last = 0;
        for p in points {
            h.update(&data[last..p]);
            last = p;
        }
        h.update(&data[last..]);
        let digest: [u8; 20] = h.finalize().into();
        prop_assert_eq!(digest, sha1(&data));
    }
}
