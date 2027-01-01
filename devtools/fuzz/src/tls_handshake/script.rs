//! What the peer says, and how an input changes it.

use super::scenarios::ENGINES;
use super::{Level, Protection};
use crate::tls_peers::Parties;
use crate::tls_wire::{self as wire, ALERT, HANDSHAKE, kind};
use straumr_tls::tls::ProtocolVersion;

/// How a signature or a Finished is made.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Proof {
    Right,
    Recorded,
    /// By the key or the secret of the other end.
    Wrong,
}

#[derive(Clone)]
pub(super) enum Patch {
    Xor(usize, u8),
    Overwrite(usize, [u8; 4]),
    Remove(usize, usize),
    Insert(usize, Vec<u8>),
    /// The length in the header, and nothing else.
    Length([u8; 3]),
}

impl Patch {
    /// An insertion and a removal leave the header right.
    pub(super) fn apply(&self, handshake: bool, raw: &mut Vec<u8>) {
        if raw.is_empty() {
            return;
        }
        let head = if handshake { raw.len().min(4) } else { 0 };
        let inside = |at: usize| head + at % (raw.len() - head + 1);
        match self {
            Self::Xor(at, bits) => {
                let at = at % raw.len();
                raw[at] ^= bits;
                return;
            }
            Self::Overwrite(at, bytes) => {
                let at = at % raw.len();
                for (old, new) in raw[at..].iter_mut().zip(bytes) {
                    *old = *new;
                }
                return;
            }
            Self::Length(length) => {
                if let Some(old) = raw.get_mut(1..4) {
                    old.copy_from_slice(length);
                }
                return;
            }
            Self::Remove(at, n) => {
                let at = inside(*at);
                let end = raw.len().min(at + n);
                drop(raw.drain(at..end));
            }
            Self::Insert(at, bytes) => {
                let at = inside(*at);
                drop(raw.splice(at..at, bytes.iter().copied()));
            }
        }
        if handshake && raw.len() >= 4 {
            let length = wire::length24(raw.len() - 4);
            raw[1..4].copy_from_slice(&length);
        }
    }
}

/// What the subject does by itself once its handshake is complete.
#[derive(Clone, Copy)]
pub(super) enum Own {
    /// So many bytes of data.
    Say(usize),
    /// A new key for what it says, and the wish for one of the peer.
    Update,
}

/// Something that the peer says: a message of the handshake, or a record of another kind.
#[derive(Clone)]
pub(super) struct Item {
    /// It waits until the subject has answered the ones before.
    pub(super) flight: usize,
    pub(super) content: wire::ContentType,
    pub(super) raw: Vec<u8>,
    /// Before the proof is made, and after that.
    pub(super) patches: [Vec<Patch>; 2],
    pub(super) proof: Proof,
    /// The longest piece in one record, if not all that fits.
    pub(super) fragment: Option<usize>,
    /// In one record with the next message.
    pub(super) joined: bool,
    /// An override. With none, use the protection due for this record.
    pub(super) protection: Option<Protection>,
    pub(super) padding: usize,
    pub(super) version: [u8; 2],
    /// What the subject does once it has that.
    pub(super) own: Vec<Own>,
}

impl Item {
    pub(super) fn new(flight: usize, (content, raw): (wire::ContentType, Vec<u8>)) -> Self {
        Self {
            flight,
            content,
            raw,
            patches: [Vec::new(), Vec::new()],
            proof: Proof::Right,
            fragment: None,
            joined: false,
            protection: None,
            padding: 0,
            version: [3, 3],
            own: Vec::new(),
        }
    }

    /// Roughly what a copy of it takes.
    fn weight(&self) -> usize {
        let of = |patch: &Patch| match patch {
            Patch::Insert(_, bytes) => bytes.len(),
            _ => 0,
        };
        let own = self.own.iter().map(|own| match own {
            Own::Say(len) => *len,
            Own::Update => 0,
        });
        let patches = self.patches.iter().flatten().map(of);
        self.raw.len() + patches.chain(own).sum::<usize>()
    }

    /// Whether it says the same as `recorded`, which is as it was recorded. The cuts, the joins
    /// and the padding are what TLS leaves to whoever sends. Its protection is judged when it is
    /// sent. What the subject does by itself is no change of what it is told.
    fn is_as(&self, recorded: &Self, version: ProtocolVersion) -> bool {
        const PROVEN: [wire::MessageKind; 3] = [
            kind::FINISHED,
            kind::CERTIFICATE_VERIFY,
            kind::SERVER_KEY_EXCHANGE,
        ];
        let handshake = self.content == HANDSHAKE;
        // TLS 1.3 has alerts whole.
        let cut = version == ProtocolVersion::TLSv1_3
            && self.content == ALERT
            && self.fragment == Some(1);
        if cut
            || self.flight != recorded.flight
            || self.content != recorded.content
            || self.version != recorded.version
        {
            return false;
        }
        let mut raw = self.raw.clone();
        for patch in &self.patches[0] {
            patch.apply(handshake, &mut raw);
        }
        if handshake
            && raw
                .first()
                .is_some_and(|kind| PROVEN.contains(&wire::MessageKind(*kind)))
        {
            // What the patches behind the proof do to it is not known here.
            return raw == recorded.raw && self.proof == Proof::Right && self.patches[1].is_empty();
        }
        for patch in &self.patches[1] {
            patch.apply(handshake, &mut raw);
        }
        raw == recorded.raw
    }
}

/// One change, in the eight bytes that an input has for each.
pub(super) type Change = [u8; 8];

/// The kinds of a [`Change`], which are its first byte.
pub(super) mod change {
    pub const XOR: u8 = 0;
    pub const OVERWRITE: u8 = 1;
    pub const REMOVE: u8 = 2;
    pub const INSERT: u8 = 3;
    pub const FILL: u8 = 4;
    pub const LENGTH: u8 = 5;
    pub const DROP: u8 = 6;
    pub const REPEAT: u8 = 7;
    pub const SWAP: u8 = 8;
    pub const FOREIGN: u8 = 9;
    pub const RECORD: u8 = 10;
    pub const FRAGMENT: u8 = 11;
    pub const JOIN: u8 = 12;
    pub const LEVEL: u8 = 13;
    pub const PAD: u8 = 14;
    pub const VERSION: u8 = 15;
    pub const PROOF: u8 = 16;
    pub const EXTENSION: u8 = 17;
    pub const CHAIN: u8 = 18;
    /// Offers a key from before that nobody has, and says that early data follow.
    pub const RESUME: u8 = 19;
    /// Has the subject say something by itself.
    pub const OWN: u8 = 20;
    pub const KINDS: u8 = 21;
}

/// The peer's side of a conversation.
pub(super) struct Script {
    pub(super) items: Vec<Item>,
    parties: &'static Parties,
    /// How many bytes the changes may still add.
    room: usize,
}

impl Script {
    pub(super) fn new(items: &[Item], parties: &'static Parties) -> Self {
        Self {
            items: items.to_vec(),
            parties,
            room: super::MOST,
        }
    }

    /// It is not certain that an honest subject takes it as it takes `recorded`.
    pub(super) fn is_changed(&self, recorded: &[Item], version: ProtocolVersion) -> bool {
        let mut pairs = self.items.iter().zip(recorded);
        self.items.len() != recorded.len() || !pairs.all(|(item, old)| item.is_as(old, version))
    }

    /// Whether `bytes` more are allowed.
    fn takes(&mut self, bytes: usize) -> bool {
        let left = self.room.checked_sub(bytes);
        self.room = left.unwrap_or(self.room);
        left.is_some()
    }

    pub(super) fn apply(&mut self, version: ProtocolVersion, change: &Change) {
        let [what, item, low, high, rest @ ..] = *change;
        let what = what % change::KINDS;
        let Some(at) = usize::from(item).checked_rem(self.items.len()) else {
            return;
        };
        let place = usize::from(u16::from_le_bytes([low, high]));
        let [a, b, c, d] = rest;
        // Short ones often enough to get to the limits on messages without data.
        let most = if self.items[at].raw.len() <= 8 {
            1200
        } else {
            4
        };
        let copies = 1 + place % most;
        let fill = usize::from(u16::from_le_bytes([a, b])) * 8;
        let more = match what {
            change::FILL => fill,
            change::REPEAT => copies * self.items[at].weight(),
            change::CHAIN => place * 8,
            change::OWN if a & 1 == 0 => place,
            _ => 0,
        };
        if !self.takes(more) {
            return;
        }
        let target = &mut self.items[at];
        let handshake = target.content == HANDSHAKE;
        let mut patch = |patch| target.patches[usize::from(d & 1)].push(patch);
        match what {
            change::FRAGMENT => target.fragment = Some(place.max(1)),
            change::JOIN => target.joined = true,
            change::OWN if a & 1 == 0 => target.own.push(Own::Say(place)),
            change::OWN => target.own.push(Own::Update),
            change::PAD => target.padding = place % 17_000,
            change::XOR => patch(Patch::Xor(place, a)),
            change::OVERWRITE => patch(Patch::Overwrite(place, rest)),
            change::REMOVE => patch(Patch::Remove(place, 1 + usize::from(a))),
            change::INSERT => {
                let bytes = [a, b, c][..1 + usize::from(d >> 1) % 3].to_vec();
                patch(Patch::Insert(place, bytes));
            }
            change::FILL => patch(Patch::Insert(place, vec![c; fill])),
            change::LENGTH => patch(Patch::Length([a, b, c])),
            change::DROP => drop(self.items.remove(at)),
            change::REPEAT => {
                let copy = target.clone();
                if self.items.len() + copies <= 1500 {
                    drop(self.items.splice(at..at, vec![copy; copies]));
                }
            }
            change::SWAP => {
                let other = place % self.items.len();
                let flights = (self.items[at].flight, self.items[other].flight);
                self.items.swap(at, other);
                (self.items[at].flight, self.items[other].flight) = flights;
            }
            change::FOREIGN => {
                let engine = ENGINES[usize::from(low) % ENGINES.len()];
                let recording = engine.recording(usize::from(high) % engine.scenarios.len());
                let found = &recording.items[usize::from(a) % recording.items.len()];
                let new = Item {
                    flight: target.flight,
                    ..found.clone()
                };
                if b & 1 == 0 {
                    self.items.insert(at, new);
                } else {
                    *target = new;
                }
            }
            change::RECORD => {
                let body = [b, c, d][..usize::from(low) % 4].to_vec();
                let new = Item::new(target.flight, (wire::ContentType(a), body));
                self.items.insert(at, new);
            }
            change::LEVEL => {
                target.protection = Some(match a % 4 {
                    0 => Protection::At(Level::Plain),
                    1 => Protection::At(Level::Handshake),
                    2 => Protection::At(Level::Application),
                    _ => Protection::Foreign,
                });
            }
            change::VERSION => target.version = [a, b],
            change::PROOF => {
                target.proof = match a % 3 {
                    0 => Proof::Right,
                    1 => Proof::Recorded,
                    _ => Proof::Wrong,
                };
            }
            change::EXTENSION if handshake => change_extension(&mut target.raw, place, rest),
            change::RESUME if handshake => resume(&mut target.raw),
            change::CHAIN => {
                let junk = vec![0x30; place * 8];
                let Parties { client, server, ca } = self.parties;
                let (client, server) = (&client.certificate[..], &server.certificate[..]);
                let chain: &[&[u8]] = match a % 7 {
                    0 => &[],
                    1 => &[client],
                    2 => &[server],
                    3 => &[server, ca],
                    4 => &[server, &junk],
                    5 => &[ca],
                    _ => &[client, &junk],
                };
                target.content = HANDSHAKE;
                target.raw = wire::certificate_message(chain, version);
            }
            _ => {}
        }
    }
}

/// Changes the list of extensions at the end of a message, and leaves all lengths right.
pub(super) fn change_extension(raw: &mut Vec<u8>, place: usize, [how, a, b, c]: [u8; 4]) {
    let Some(at) = wire::extensions_at(raw) else {
        return;
    };
    let mut list = Vec::new();
    let mut rest = &raw[at + 2..];
    while let Some((&[_, _, high, low], _)) = rest.split_first_chunk() {
        straumr_fuzz_engine::turn();
        let end = 4 + usize::from(u16::from_be_bytes([high, low]));
        let Some((extension, behind)) = rest.split_at_checked(end) else {
            return;
        };
        list.push(extension.to_vec());
        rest = behind;
    }
    let nth = place.checked_rem(list.len());
    match (how % 4, nth) {
        (1, Some(nth)) => drop(list.remove(nth)),
        (2, Some(nth)) => list.push(list[nth].clone()),
        (3, Some(nth)) => {
            let first = list.remove(nth);
            list.insert(0, first);
        }
        _ => {
            let body = &[a, b, c][..usize::from(how >> 2) % 4];
            let place = u16::try_from(place).unwrap().to_be_bytes();
            let len = [0, u8::try_from(body.len()).unwrap()];
            list.push([&place[..], &len, body].concat());
        }
    }
    end_with(raw, at, &list.concat());
}

/// Offers a pre-shared key that nobody has, and early data, which are for other records to be.
fn resume(raw: &mut Vec<u8>) {
    let Some(at) = wire::extensions_at(raw) else {
        return;
    };
    let mut list = raw[at + 2..].to_vec();
    // The mode with a key exchange, and early data.
    list.extend([0, 45, 0, 2, 1, 1, 0, 42, 0, 0]);
    // One identity of one byte with its age, and a binder of 32.
    list.extend([0, 41, 0, 44, 0, 7, 0, 1, b'x', 0, 0, 0, 0, 0, 33, 32]);
    list.extend([7; 32]);
    end_with(raw, at, &list);
}

/// Puts `list` in place of the extensions at `at`.
pub(super) fn end_with(raw: &mut Vec<u8>, at: usize, list: &[u8]) {
    let Ok(len) = u16::try_from(list.len()) else {
        return;
    };
    raw.truncate(at);
    raw.extend(len.to_be_bytes());
    raw.extend(list);
    let length = wire::length24(raw.len() - 4);
    raw[1..4].copy_from_slice(&length);
}
