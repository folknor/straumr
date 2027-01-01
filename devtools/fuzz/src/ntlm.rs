//! What the NTLM login of straumr-proxy makes of the challenge of a proxy, by MS-NLMP. The second
//! reading says whether the challenge can be answered, and then takes the answer apart and does
//! its sums again.
use std::sync::Arc;

use straumr_base::{
    entropy::entropy_source,
    time::{UnixSecond, UnixTime},
};
use straumr_crypto::hash::{
    Digest, Hmac, HmacKey,
    legacy::{Md4, Md5},
};
use straumr_fuzz_engine::{Marks, Rng, Seed, Target, edit, turn};
use straumr_proxy::{LoginPolicy, LoginProvider, LoginScheme, Ntlm, Proof, Proxy, WallClock};

const UNICODE: u32 = 1;
const REQUEST_TARGET: u32 = 4;
const TARGET_INFO: u32 = 0x0080_0000;
const VERSION: u32 = 0x0200_0000;

/// 2020-01-01T00:00:00Z, and the same in tenths of a microsecond since 1601.
struct Still;
const NOW: u64 = 1_577_836_800;
const FILETIME: u64 = (NOW + 11_644_473_600) * 10_000_000;
impl WallClock for Still {
    fn unix(&self) -> Option<UnixTime> {
        Some(UnixSecond::new(NOW.cast_signed()).into())
    }
}
const DRAWN: [u8; 8] = [0xa5; 8];

fn short(m: &[u8], at: usize) -> usize {
    usize::from(u16::from_le_bytes([m[at], m[at + 1]]))
}
fn long(m: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([m[at], m[at + 1], m[at + 2], m[at + 3]])
}
/// Where a security buffer (section 2.2) says that its bytes are.
fn place(m: &[u8], at: usize) -> Option<(usize, usize)> {
    let from = usize::try_from(long(m, at + 4)).ok()?;
    let to = from.checked_add(short(m, at))?;
    (to <= m.len()).then_some((from, to))
}
fn utf16(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}
/// Whole characters, and no end in the middle.
fn is_name(bytes: &[u8]) -> bool {
    let units: Vec<u16> = bytes
        .chunks(2)
        .map(|c| c.iter().rev().fold(0, |n, &b| n << 8 | u16::from(b)))
        .collect();
    bytes.len() % 2 == 0 && String::from_utf16(&units).is_ok_and(|name| !name.contains('\0'))
}

type Pairs = Vec<(usize, Vec<u8>)>;

/// The pairs of a target information (section 2.2.2.1), if that is sound to its end.
fn pairs(mut info: &[u8]) -> Option<Pairs> {
    let mut all = Vec::new();
    loop {
        turn();
        if info.len() < 4 {
            return None;
        }
        let (id, len) = (short(info, 0), short(info, 2));
        let value = info.get(4..4 + len)?.to_vec();
        info = &info[4 + len..];
        let fits = match id {
            0 => return (len == 0 && info.is_empty()).then_some(all),
            1..=5 | 9 => is_name(&value),
            6 => len == 4,
            7 => len == 8,
            10 => len == 16,
            _ => true,
        };
        if !fits {
            return None;
        }
        all.push((id, value));
    }
}

/// The flags, the challenge of the server and what it says of itself.
fn challenge(m: &[u8]) -> Option<(u32, [u8; 8], Pairs)> {
    if m.len() < 48 || !m.starts_with(b"NTLMSSP\0\x02\0\0\0") {
        return None;
    }
    let flags = long(m, 20);
    let has = |flag| flags & flag != 0;
    let payload = if has(VERSION) { 56 } else { 48 };
    if !has(UNICODE) || !has(TARGET_INFO) || short(m, 40) == 0 {
        return None;
    }
    let (from, to) = place(m, 40).filter(|(from, _)| *from >= payload)?;
    if has(REQUEST_TARGET) && short(m, 12) > 0 {
        let (start, end) = place(m, 12).filter(|(from, _)| *from >= payload)?;
        let apart = end <= from || to <= start;
        if start % 2 != 0 || !is_name(&m[start..end]) || !apart {
            return None;
        }
    }
    Some((flags, m[24..32].try_into().ok()?, pairs(&m[from..to])?))
}

fn hmac(key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    let mut mac = Hmac::<Md5>::new(HmacKey::new(key));
    parts.iter().for_each(|part| mac.update(part));
    mac.finalize().as_ref().to_vec()
}

/// Whether `answer` is the AUTHENTICATE message (section 2.2.1.3) for this challenge.
fn check(first: &[u8], sent: &[u8], answer: &[u8], marks: &mut Marks) {
    let (flags, server, mut list) = challenge(sent).expect("no answer to this one");
    assert!(answer.starts_with(b"NTLMSSP\0\x03\0\0\0"));
    let field = |at| {
        let (from, to) = place(answer, at).expect("in the message");
        assert!(from >= 88 && short(answer, at) == short(answer, at + 2));
        &answer[from..to]
    };
    let [lm, nt, domain, user, station, key] = [12, 20, 28, 36, 44, 52].map(field);
    assert_eq!(domain, utf16("Domain"));
    assert_eq!(user, utf16("User"));
    assert!(station.is_empty() && key.is_empty());
    // Nothing that the proxy has not offered.
    assert_eq!(long(answer, 60) & !flags, 0);

    let own = hmac(&Md4::digest(&utf16("Password")), &[&utf16("USERDomain")]);
    let (proof, blob) = nt.split_at_checked(16).expect("a proof");
    assert_eq!(proof, hmac(&own, &[&server, blob]));
    let stamp = list.iter().find(|(id, _)| *id == 7).map(|(_, v)| v.clone());
    if stamp.is_some() {
        // It says that there is a code over all three messages.
        let old = list.iter().position(|(id, _)| *id == 6);
        let old = old.map_or(vec![0; 4], |at| list.remove(at).1);
        list.push((6, (long(&old, 0) | 2).to_le_bytes().to_vec()));
    }
    let time = stamp.clone().unwrap_or(FILETIME.to_le_bytes().to_vec());
    assert_eq!(blob[..8], [1, 1, 0, 0, 0, 0, 0, 0]);
    assert_eq!(blob[8..16], time[..]);
    assert_eq!(blob[16..24], DRAWN);
    let (info, end) = blob[28..].split_at(blob.len() - 28 - 4);
    assert_eq!((&blob[24..28], end), (&[0; 4][..], &[0; 4][..]));
    assert_eq!(pairs(info), Some(list));

    let mut without = answer.to_vec();
    without[72..88].fill(0);
    let code = &answer[72..88];
    if stamp.is_some() {
        assert_eq!(code, hmac(&hmac(&own, &[proof]), &[first, sent, &without]));
        assert_eq!(lm, [0; 24]);
        marks.reached("code");
    } else {
        assert_eq!(code, [0; 16]);
        assert_eq!(lm, [&hmac(&own, &[&server, &DRAWN])[..], &DRAWN].concat());
    }
}

fn ntlm(data: &[u8], marks: &mut Marks) {
    let proxy = Proxy::parse("https://Domain%5CUser:Password@p.example").expect("a proxy");
    let provider = Ntlm::new(LoginPolicy::new(["p.example"]).expect("a host")).with_sources(
        entropy_source(|out| {
            out.fill(DRAWN[0]);
            Ok(())
        }),
        Arc::new(Still),
    );
    let mut exchange = provider
        .start(LoginScheme::Ntlm, &proxy)
        .expect("a login for this proxy");
    let first = exchange.initial().expect("the first message");
    assert_eq!(first.proof, Proof::None);
    match exchange.respond(data) {
        Ok(answer) => {
            assert_eq!(answer.proof, Proof::Complete);
            check(&first.token, data, &answer.token, marks);
            marks.reached("answered");
        }
        Err(_) => assert!(challenge(data).is_none(), "a sound challenge"),
    }
    // One proof for one challenge, however that went.
    assert!(exchange.respond(data).is_err());
}

/// A challenge with this target information behind the name of the target.
fn built(flags: u32, info: &[u8]) -> Vec<u8> {
    let name = utf16("Server");
    let header = if flags & VERSION == 0 { 48 } else { 56 };
    let buffer = |len: usize, at: usize| {
        let len = u16::try_from(len).expect("short").to_le_bytes();
        let at = u32::try_from(at).expect("short").to_le_bytes();
        [&len[..], &len, &at].concat()
    };
    let mut m = b"NTLMSSP\0\x02\0\0\0".to_vec();
    m.extend(buffer(name.len(), header));
    m.extend(flags.to_le_bytes());
    m.extend(1..=8);
    m.extend([0; 8]);
    m.extend(buffer(info.len(), header + name.len()));
    m.resize(header, 0);
    m.extend(name);
    m.extend(info);
    m
}
fn pair(id: u16, value: &[u8]) -> Vec<u8> {
    let len = u16::try_from(value.len()).expect("short");
    [&id.to_le_bytes()[..], &len.to_le_bytes(), value].concat()
}
const SOUND: u32 = UNICODE | REQUEST_TARGET | TARGET_INFO;

/// Changes the pairs or the flags of a challenge, and has the rest fit them.
fn mutate(input: &mut Vec<u8>, other: &[u8], rng: &mut Rng) {
    let Some((flags, _, list)) = challenge(input) else {
        return edit(input, other, WORDS, rng);
    };
    let mut info: Vec<Vec<u8>> = list
        .iter()
        .map(|(id, value)| pair(u16::try_from(*id).expect("two bytes"), value))
        .collect();
    let at = rng.below(info.len() + 1);
    match rng.below(4) {
        0 if at < info.len() => drop(info.remove(at)),
        1 => {
            let id = u16::try_from(rng.below(12)).expect("a few");
            let len = [0, 2, 4, 8, 16][rng.below(5)];
            info.insert(at, pair(id, &vec![rng.byte(); len]));
        }
        _ => {}
    }
    let flags = if rng.below(4) == 0 {
        flags ^ 1 << rng.below(32)
    } else {
        flags
    };
    let mut changed = info.concat();
    changed.extend([0; 4]);
    if rng.below(4) == 0 {
        edit(&mut changed, other, WORDS, rng);
    }
    *input = built(flags, &changed);
}

const WORDS: &[&[u8]] = &[
    b"NTLMSSP\0\x02\0\0\0",
    b"\0\0\0\0",
    b"\x01\0\x02\0a\0",
    b"\x02\0\x02\0b\0",
    b"\x06\0\x04\0\x01\0\0\0",
    b"\x07\0\x08\0\x01\x02\x03\x04\x05\x06\x07\x08",
    b"\x0a\0\x10\0",
];

pub const TARGETS: &[Target] = &[Target {
    name: "ntlm",
    run: ntlm,
    words: WORDS,
    seeds: || {
        let names = [pair(1, &utf16("a")), pair(2, &utf16("b"))].concat();
        let end = pair(0, &[]);
        let stamped = [
            &names[..],
            &pair(6, &[1, 0, 0, 0]),
            &pair(7, &[1, 2, 3, 4, 5, 6, 7, 8]),
            &end,
        ]
        .concat();
        vec![
            Seed::new(
                "names",
                built(SOUND | VERSION, &[&names[..], &end].concat()),
                &["answered"],
            ),
            Seed::new(
                "a time",
                built(SOUND | VERSION, &stamped),
                &["answered", "code"],
            ),
            Seed::new("no version", built(SOUND, &stamped), &["answered", "code"]),
            Seed::new("no end of the pairs", built(SOUND, &names), &[]),
            Seed::new(
                "half a character",
                built(SOUND, &[pair(1, b"a"), end.clone()].concat()),
                &[],
            ),
            Seed::new("no Unicode", built(SOUND & !UNICODE, &stamped), &[]),
        ]
    },
    mutate: Some(mutate),
}];
