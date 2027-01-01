//! What a connection of HTTP/2 may have come to, by two readers of its frames that know nothing
//! of the state of the server.
//!
//! The first reads what the client sent. Whatever the server takes for a request is the first
//! field section of its stream there: where a frame begins and what a section says do not depend
//! on what the server does, and its rules only take requests away. The other reads what came
//! back, and is also the eyes of the client in a conversation.

use std::collections::{BTreeMap, BTreeSet};

use super::{Entry, Fields, Got, Outcome, UPGRADE};
use straumr_fuzz_engine::Seed;
use straumr_test_support::http2::{
    ACK, CONTINUATION, DATA, END_HEADERS, END_STREAM, Frame, GOAWAY, HEADERS, PING, RESET,
    SETTINGS, Sections, WINDOW, built, frame, number,
};

const FRAME: usize = 16_384;
const WINDOW_SIZE: u64 = 65_535;
const REFUSED_STREAM: u32 = 7;

fn named(fields: Vec<straumr_test_support::hpack::Field>) -> Fields {
    fields
        .into_iter()
        .map(|field| {
            let name = String::from_utf8_lossy(&field.name).into_owned();
            (name, field.value)
        })
        .collect()
}

/// A stream as the client has sent it. The numbers are places in the input.
#[derive(Default)]
struct Asked {
    head: usize,
    fields: Fields,
    body: Vec<u8>,
    /// Where so much of the body was there.
    parts: Vec<(usize, usize)>,
    end: Option<usize>,
}

#[derive(Default)]
struct Client {
    streams: BTreeMap<u32, Asked>,
    /// The credit for a stream, or for the connection as stream 0.
    credit: Vec<(usize, u32, u64)>,
    /// What the window of a stream begins with.
    initial: Vec<(usize, u64)>,
    max_frame: usize,
}
impl Client {
    fn read(input: &[u8]) -> Self {
        let mut all = Self {
            max_frame: FRAME,
            ..Self::default()
        };
        let mut sections = Sections::default();
        let mut at = 24; // Client connection preface (RFC 9113 section 3.4).
        while let Some(frame) = input.get(at..).and_then(frame) {
            straumr_fuzz_engine::turn();
            at += frame.len;
            let Some(section) = sections.take(&frame) else {
                break;
            };
            if frame.payload.len() > FRAME {
                break;
            }
            let ended = frame.flags & END_STREAM != 0;
            if let Some((stream, flags, fields)) = section {
                // The later ones are trailers, or nothing.
                let asked = all.streams.entry(stream).or_insert_with(|| Asked {
                    head: at,
                    fields: named(fields),
                    ..Asked::default()
                });
                if flags & END_STREAM != 0 {
                    asked.end.get_or_insert(at);
                }
            }
            match frame.kind {
                DATA => {
                    let Some(content) = frame.content() else {
                        break;
                    };
                    if let Some(asked) = all.streams.get_mut(&frame.stream) {
                        // Nothing behind its end is a part of it.
                        if asked.end.is_none() {
                            asked.body.extend_from_slice(content);
                            asked.parts.push((at, asked.body.len()));
                        }
                        if ended {
                            asked.end.get_or_insert(at);
                        }
                    }
                }
                SETTINGS if frame.flags & ACK == 0 => {
                    for (id, value) in frame.settings() {
                        match id {
                            4 => all.initial.push((at, u64::from(value))),
                            5 => {
                                let value = usize::try_from(value).unwrap_or(usize::MAX);
                                all.max_frame = all.max_frame.max(value);
                            }
                            _ => {}
                        }
                    }
                }
                WINDOW => {
                    let more = number(frame.payload).unwrap_or(0) & (u32::MAX >> 1);
                    all.credit.push((at, frame.stream, u64::from(more)));
                }
                _ => {}
            }
        }
        all
    }
    /// The most that a stream can have been sent by the time that so much was read, whatever
    /// the order was.
    fn most(&self, stream: u32, read: usize) -> u64 {
        let begin = if stream == 0 {
            WINDOW_SIZE
        } else {
            // What held when the stream began, or came later.
            let head = self.streams.get(&stream).map_or(0, |asked| asked.head);
            let (before, later) = self
                .initial
                .split_at(self.initial.partition_point(|&(at, _)| at <= head));
            let begin = before.last().map_or(WINDOW_SIZE, |&(_, size)| size);
            let later = later.iter().take_while(|(at, _)| *at <= read);
            later.map(|&(_, size)| size).fold(begin, std::cmp::max)
        };
        let credit = self.credit.iter();
        let credit = credit.filter(|&&(at, on, _)| at <= read && on == stream);
        begin + credit.map(|&(_, _, more)| more).sum::<u64>()
    }
}
impl Asked {
    /// How much of the body was there by then.
    fn body_by(&self, read: usize) -> &[u8] {
        let parts = self.parts.iter().take_while(|(at, _)| *at <= read);
        &self.body[..parts.last().map_or(0, |&(_, len)| len)]
    }

    /// Whether the application's request can be this one. HTTP/1.1 has another place for some
    /// of the fields, and the server makes up the framing.
    fn is(&self, entry: &Entry) -> bool {
        let pseudo = |name: &str| {
            let mut fields = self.fields.iter();
            fields.find(|(n, _)| n == name).map(|(_, v)| &v[..])
        };
        let target = if entry.method == "CONNECT" && pseudo(":protocol").is_none() {
            pseudo(":authority")
        } else {
            pseudo(":path")
        };
        let authority = pseudo(":authority").or_else(|| pseudo("host"));
        let regular = self
            .fields
            .iter()
            .filter(|(name, _)| !name.starts_with(':'));
        self.head <= entry.at
            && pseudo(":method") == Some(entry.method.as_bytes())
            && target == Some(entry.target.as_bytes())
            && regular.eq(entry.fields.iter())
            && authority == entry.authority.as_deref().map(str::as_bytes)
            && self.body_by(entry.read_at).starts_with(&entry.read)
            && (!entry.ended || self.ends(entry))
    }

    /// Whether the body ends where the application was told. One that says its length ends
    /// with the last byte, whether the stream does by then or not.
    fn ends(&self, entry: &Entry) -> bool {
        let mut fields = self.fields.iter();
        let length = fields.find(|(name, _)| name == "content-length");
        match length {
            Some((_, length)) => {
                let length = std::str::from_utf8(length).ok();
                // It can have zeros in front.
                length.and_then(|length| length.parse().ok()) == Some(entry.read.len())
            }
            None => self.end.is_some_and(|end| end <= entry.read_at) && self.body == entry.read,
        }
    }
}

/// What the server has sent on a stream.
#[derive(Default)]
pub struct Answer {
    pub got: Got,
    /// Its own end of the stream.
    pub ended: bool,
    pub reset: Option<u32>,
}

/// Everything that the server has sent, frame by frame as it comes.
pub struct Server {
    at: usize,
    sections: Sections,
    pub answers: BTreeMap<u32, Answer>,
    /// Where each DATA frame begins, its stream and its size.
    pub data: Vec<(usize, u32, usize)>,
    /// What the client gets to send, on a stream or on the connection as stream 0.
    pub credit: Vec<(u32, u32)>,
    pub pings: Vec<Vec<u8>>,
    pub last: Option<u32>,
    longest: usize,
}
impl Server {
    pub fn new() -> Self {
        Self {
            at: 0,
            sections: Sections::default(),
            answers: BTreeMap::new(),
            data: Vec::new(),
            credit: Vec::new(),
            pings: Vec::new(),
            last: None,
            longest: 0,
        }
    }
    /// Go on behind what was read before.
    pub fn read(&mut self, output: &[u8]) {
        while let Some(frame) = frame(&output[self.at..]) {
            straumr_fuzz_engine::turn();
            assert!(
                self.at > 0 || (frame.kind == SETTINGS && frame.flags & ACK == 0),
                "the first frame is that of the settings"
            );
            self.longest = self.longest.max(frame.payload.len());
            self.take(&frame);
            self.at += frame.len;
        }
    }
    /// Its settings are there, which are the first frame.
    pub fn begun(&self) -> bool {
        self.at > 0
    }
    /// How many answers are whole, and whether nothing is left behind the last frame.
    pub fn whole(output: &[u8]) -> (usize, bool) {
        let mut all = Self::new();
        all.read(output);
        let whole = all.answers.values().filter(|answer| answer.got.complete);
        let clean = all.at == output.len() && !all.sections.pending();
        (whole.count(), clean)
    }
    fn take(&mut self, frame: &Frame<'_>) {
        let stream = frame.stream;
        if let Some(answer) = self.answers.get(&stream) {
            assert_eq!(answer.reset, None, "a frame behind the reset of {stream}");
            let more = matches!(frame.kind, RESET | WINDOW) || self.sections.pending();
            assert!(!answer.ended || more, "a frame behind the end of {stream}");
        }
        let section = self.sections.take(frame).expect("sound field sections");
        if let Some((stream, flags, fields)) = section {
            self.section(stream, flags & END_STREAM != 0, named(fields));
        }
        match frame.kind {
            HEADERS | CONTINUATION => {}
            DATA => {
                let content = frame.content().expect("sound padding");
                let answer = self.answers.get_mut(&stream).expect("behind a head");
                assert!(answer.got.status != 0, "behind the final head");
                answer.got.body.extend_from_slice(content);
                if frame.flags & END_STREAM != 0 {
                    (answer.ended, answer.got.complete) = (true, true);
                }
                self.data.push((self.at, stream, frame.payload.len()));
            }
            RESET => {
                let code = number(frame.payload).expect("a code");
                let answer = self.answers.entry(stream).or_default();
                assert!(!answer.ended || code == 0, "{code} behind a whole answer");
                answer.reset = Some(code);
            }
            WINDOW => {
                let more = number(frame.payload).expect("credit");
                assert!((1..1 << 31).contains(&more), "credit of {more}");
                self.credit.push((stream, more));
            }
            PING if frame.flags & ACK == 0 => self.pings.push(frame.payload.to_vec()),
            GOAWAY => {
                let last = number(frame.payload).expect("the last stream");
                assert!(self.last.is_none_or(|before| last <= before), "it rises");
                self.last = Some(last);
            }
            SETTINGS | PING => {}
            kind => panic!("a frame of type {kind}"),
        }
    }
    fn section(&mut self, stream: u32, end: bool, fields: Fields) {
        assert!(stream % 2 == 1, "an answer on {stream}");
        let answer = self.answers.entry(stream).or_default();
        let trailers = answer.got.status != 0;
        if trailers {
            assert!(end, "trailers that are not the end");
            answer.got.trailers = fields;
        } else {
            let ((name, status), fields) = fields.split_first().expect("a status");
            assert_eq!(name, ":status");
            let status = std::str::from_utf8(status).expect("digits");
            let status: u16 = status.parse().expect("a number");
            if status < 200 {
                assert!(status == 100 && !end, "{status}");
                return;
            }
            answer.got.status = status;
            answer.got.chunked = true;
            for (name, value) in fields {
                answer.got.field(name, value);
            }
        }
        if end {
            (answer.ended, answer.got.complete) = (true, true);
        }
    }
}

/// What must hold however the connection has ended.
pub fn check(run: &Outcome) -> BTreeMap<u32, Got> {
    let client = Client::read(&run.input);
    let mut server = Server::new();
    server.read(&run.output);
    assert!(server.longest <= client.max_frame, "too long a frame");
    let mut sent: BTreeMap<u32, u64> = BTreeMap::new();
    for &(at, stream, size) in &server.data {
        for stream in [0, stream] {
            let sent = sent.entry(stream).or_default();
            *sent += size as u64;
            // The server had settled on the frame before its first byte was out.
            let most = client.most(stream, run.read_by(at + 1));
            assert!(size == 0 || *sent <= most, "past the window of {stream}");
        }
    }
    let mut answered = BTreeSet::new();
    let mut refused = 0;
    for (stream, Answer { got, reset, .. }) in &server.answers {
        let Some(mark) = got.mark else {
            // The server's own: too large a head or body, or a handoff that nobody can take.
            match got.status {
                0 | 413 | 414 | 431 => {}
                500 => refused += 1,
                status => panic!("{status} on {stream}, of which the application knows nothing"),
            }
            continue;
        };
        assert!(answered.insert(mark), "one answer on two streams");
        let entry = &run.log[mark.0];
        let asked = client.streams.get(stream).expect("a stream of the client");
        assert!(asked.is(entry), "{stream} has the answer to {entry:?}");
        got.check(entry, &asked.body);
        assert!(server.last.is_none_or(|last| *stream <= last), "left out");
        assert_ne!(*reset, Some(REFUSED_STREAM), "served and refused");
    }
    let handoffs = run.log.iter().filter(|entry| entry.letter == UPGRADE);
    assert!(refused <= handoffs.count(), "a 500 without a reason");
    // One without an answer cannot be told from another that is the same.
    for entry in &run.log {
        let sent = client.streams.values().filter(|asked| asked.is(entry));
        let same = |other: &&Entry| {
            (
                &other.method,
                &other.target,
                &other.authority,
                &other.fields,
            ) == (
                &entry.method,
                &entry.target,
                &entry.authority,
                &entry.fields,
            )
        };
        let sent = sent.count();
        assert!(sent > 0, "nobody sent {entry:?}");
        let alike = client.streams.values().filter(|asked| {
            asked.is(&Entry {
                read: Vec::new(),
                ended: false,
                at: usize::MAX,
                ..entry.clone()
            })
        });
        let served = run.log.iter().filter(same).count();
        assert!(served <= alike.count(), "served twice: {entry:?}");
    }
    let answers = server.answers.into_iter();
    answers
        .map(|(stream, Answer { mut got, reset, .. })| {
            got.reset = reset;
            (stream, got)
        })
        .collect()
}

pub const WORDS: &[&[u8]] = &[
    b"\x82\x87\x84\x41\x01a",
    b"\x83\x87\x44\x02/a\x41\x01a",
    b"\x82\x87\x44\x02/e\x41\x01a",
    b"\x83\x87\x44\x02/k\x41\x01a",
    b"\x82\x87\x44\x02/j\x41\x01a",
    b"\x40\x06expect\x0c100-continue",
    b"\x5c\x013",
    b"\x3f\xe1\x1f",
    b"\x20",
    b"\xbe",
    b"\x00\x04\x00\x00\x00\x00",
    b"\x00\x04\x7f\xff\xff\xff",
    b"\x00\x01\x00\x00\x00\x00",
    b"\x7f\xff\xff\xff",
];

pub const FRAMES: &[&[u8]] = &[
    b"\x00\x00\x00\x04\x00\x00\x00\x00\x00",
    b"\x00\x00\x00\x04\x01\x00\x00\x00\x00",
    b"\x00\x00\x06\x04\x00\x00\x00\x00\x00\x00\x04\x00\x00\x00\x05",
    b"\x00\x00\x08\x06\x00\x00\x00\x00\x00pingpong",
    b"\x00\x00\x04\x08\x00\x00\x00\x00\x00\x00\x01\x00\x00",
    b"\x00\x00\x04\x08\x00\x00\x00\x00\x01\x00\x01\x00\x00",
    b"\x00\x00\x04\x08\x00\x00\x00\x00\x00\x7f\xff\x00\x01",
    b"\x00\x00\x04\x03\x00\x00\x00\x00\x01\x00\x00\x00\x08",
    b"\x00\x00\x08\x07\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00",
    b"\x00\x00\x0a\x01\x05\x00\x00\x00\x01\x82\x87\x44\x02/a\x41\x01a",
    b"\x00\x00\x0a\x01\x05\x00\x00\x00\x03\x82\x87\x44\x02/d\x41\x01a",
    b"\x00\x00\x0a\x01\x05\x00\x00\x00\x05\x82\x87\x44\x02/e\x41\x01a",
    b"\x00\x00\x0a\x01\x04\x00\x00\x00\x07\x83\x87\x44\x02/k\x41\x01a",
    b"\x00\x00\x0a\x01\x04\x00\x00\x00\x09\x83\x87\x44\x02/b\x41\x01a",
    b"\x00\x00\x03\x00\x01\x00\x00\x00\x07abc",
    b"\x00\x00\x03\x00\x00\x00\x00\x00\x09abc",
];

/// The fields of a request for a path of one letter.
fn head(method: u8, letter: u8) -> Vec<u8> {
    [&[method, 0x87, 0x44, 2, b'/', letter][..], b"\x41\x01a"].concat()
}
const GET: u8 = 0x82;
const POST: u8 = 0x83;

pub fn seeds() -> Vec<Seed> {
    use super::Slot;
    let seed = |changes: &[(Slot, u8)], frames: &[Vec<u8>]| {
        let settings = built(SETTINGS, 0, 0, &[]);
        [
            &super::prefix(2, super::SHORT, changes)[..],
            &settings,
            &frames.concat(),
        ]
        .concat()
    };
    let whole = END_STREAM | END_HEADERS;
    let get = |stream, letter| built(HEADERS, whole, stream, &head(GET, letter));
    let post = |stream, letter| built(HEADERS, END_HEADERS, stream, &head(POST, letter));
    let data = |stream, end, body: &[u8]| built(DATA, end, stream, body);
    let several = [
        get(1, b'a'),
        post(3, b'a'),
        get(5, b'd'),
        data(3, 0, b"abc"),
        data(3, END_STREAM, b"def"),
        post(7, b'k'),
        data(7, END_STREAM, b"back"),
        get(9, b'f'),
        get(11, b'j'),
    ];
    let mut large = head(GET, b'a');
    // A field of 3000 bytes that goes into the table, and then six more of it.
    large.extend(b"\x40\x01x\x7f\xb9\x16");
    large.extend([b'v'; 3000]);
    large.extend([0xbe; 6]);
    // The answer takes credit from a window that has no room for more before.
    let overflow = [
        get(1, b'a'),
        built(WINDOW, 0, 0, &(0x7fff_ffff_u32 - 65_535).to_be_bytes()),
        get(3, b'm'),
    ];
    let reset = [
        post(1, b'a'),
        data(1, 0, b"abc"),
        built(RESET, 0, 1, &[0, 0, 0, 8]),
        get(3, b'a'),
    ];
    let zeros = [
        built(
            HEADERS,
            END_HEADERS,
            1,
            &[&head(POST, b'a')[..], b"\x5c\x03003"].concat(),
        ),
        data(1, END_STREAM, b"abc"),
    ];
    // The last frame is cut off, so the request was served by the time it comes.
    let late = [post(1, b'a'), data(1, END_STREAM, b"abc"), data(1, 0, b"x")];
    // There is only room for a part of the settings, and at one moment the input fails and the
    // output does too.
    let stuck = &[
        (Slot::EndReady, 1),
        (Slot::FaultTime, 7),
        (Slot::After, 20),
        (Slot::At, 30),
        (Slot::Delay, 30),
        (Slot::Count, 0),
    ];
    vec![
        Seed::new(
            "HTTP/2: several streams",
            seed(&[(Slot::EndReady, 2)], &several),
            &["HTTP/2"],
        ),
        Seed::new(
            "HTTP/2: too large a head",
            seed(&[(Slot::Stop, 1)], &[built(HEADERS, whole, 1, &large)]),
            &["refused"],
        ),
        Seed::new(
            "HTTP/2: the most credit",
            seed(&[(Slot::FaultTime, 4), (Slot::After, 60)], &overflow),
            &["HTTP/2"],
        ),
        Seed::new(
            "HTTP/2: a length with zeros in front",
            seed(&[(Slot::EndReady, 2)], &zeros),
            &["HTTP/2"],
        ),
        Seed::new(
            "HTTP/2: an upload cut short",
            seed(&[], &[post(1, b'a'), data(1, 0, b"abc")]),
            &["HTTP/2", "failed upload"],
        ),
        Seed::new(
            "HTTP/2: data behind the end",
            seed(
                &[(Slot::EndReady, 2), (Slot::Count, 1), (Slot::Cuts, 230)],
                &late,
            ),
            // Where all of it comes at once there is no answer.
            &["refused"],
        ),
        Seed::new(
            "HTTP/2: a reset beside a request",
            seed(&[(Slot::Flags, 0xc2)], &reset),
            &["HTTP/2"],
        ),
        Seed::new(
            "HTTP/2: a read and a write that fail together",
            seed(stuck, &[get(1, b'm')]),
            &["HTTP/2", "read before write"],
        ),
        Seed::new(
            "HTTP/2: a handler that takes longer than the connection may",
            seed(
                &[
                    (Slot::EndReady, 2),
                    (Slot::FaultTime, super::fault_time(0, 4)),
                ],
                &[get(1, b'f')],
            ),
            &["HTTP/2", "out of time"],
        ),
    ]
}
