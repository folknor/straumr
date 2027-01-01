//! Conversations with a sound client. The input says what it asks for, and for each request what
//! must come of it is known before the server has seen anything.
//!
//! The client goes on as a real one does: it reads what the server sends, gives credit for it
//! when it has run out, sends the rest of its uploads as the server lets it, answers PINGs, and
//! ends its side once it has all its answers, or as soon as it has nothing more to say. The
//! answers are the same.

use std::{collections::BTreeMap, time::Duration};

use straumr_fuzz_engine::{Marks, Seed};
use straumr_http_core::{H2_PREFACE, HeaderField, h2::hpack::Encoder};
use straumr_server::FailureCause;
use straumr_test_support::http2 as wire;

use super::{Act, Entry, Got, Mute, Outcome, Peer, Setup, UPGRADE, application::long, h1, h2, run};

/// Few enough for the time of an input, and for the streams that the server takes at once.
const MOST: usize = 12;
const RECORD: usize = 3;
/// All that a window of the server holds at first.
const WINDOW: u32 = 65_535;
const INTERNAL_ERROR: u32 = 2;
/// More than all the answers of a conversation together.
const MUCH: u32 = 1 << 20;
const LETTERS: &[u8] = b"abcdefghijklm";
const AFTER: &[u8] = b"another protocol";

/// One request, and what must come of it.
struct Wanted {
    method: &'static str,
    path: String,
    letter: u8,
    body: Vec<u8>,
    /// The body says how long it is.
    length: bool,
    /// Padding, a section in two frames, trailers.
    shape: u8,
}
impl Wanted {
    fn of(record: &[u8; RECORD], number: usize) -> Self {
        let &[letter, shape, size] = record;
        let letter = LETTERS[usize::from(letter) % LETTERS.len()];
        let body = match (shape & 1, size) {
            (0, _) | (_, 0) => Vec::new(),
            (_, 255) => long(),
            (_, size) => long()[..usize::from(size)].to_vec(),
        };
        let method = match (body.is_empty(), shape & 2) {
            (false, _) => "POST",
            (true, 0) => "GET",
            (true, _) => "HEAD",
        };
        Self {
            method,
            path: format!("/{}{number}", char::from(letter)),
            letter,
            body,
            length: shape & 4 != 0,
            shape,
        }
    }
    fn head(&self) -> bool {
        self.method == "HEAD"
    }
    /// The source of the answer fails where somebody asks it.
    fn fails(&self, http2: bool) -> bool {
        // The body of a request ends with the answer in HTTP/1.1.
        let echo = self.letter == b'k' && !http2 && !self.body.is_empty();
        (matches!(self.letter, b'j' | b'l') || echo) && !self.head()
    }
    fn answer(&self) -> Vec<u8> {
        match self.letter {
            _ if self.head() => Vec::new(),
            b'a' | b'k' => self.body.clone(),
            b'b' => b"early".to_vec(),
            b'c' => self.body[..self.body.len().min(5)].to_vec(),
            b'd' => b"onetwothree".to_vec(),
            b'e' => long(),
            b'f' => b"slept".to_vec(),
            b'g' => b"last".to_vec(),
            b'i' => Vec::new(),
            b'j' | b'l' => b"half".to_vec(),
            _ => b"hello".to_vec(),
        }
    }
    /// What the handler reads of the body before it answers.
    fn read(&self) -> &[u8] {
        match self.letter {
            b'c' => &self.body[..self.body.len().min(5)],
            b'b' | b'g' | b'h' | b'i' | b'k' => &[],
            _ => &self.body,
        }
    }
    /// HTTP/1.1 goes on behind it.
    fn goes_on(&self) -> bool {
        let read = match self.letter {
            // The end of a chunked body is only found by a read for more.
            b'c' => self.body.len() < 5 || (self.length && self.body.len() == 5),
            _ => self.read().len() == self.body.len(),
        };
        read && !matches!(self.letter, b'g' | UPGRADE) && !self.fails(false)
    }
    fn status(&self) -> u16 {
        if self.letter == b'i' { 204 } else { 200 }
    }
    fn check(&self, got: &Got, http2: bool) {
        let whole = !self.fails(http2);
        assert_eq!(got.complete, whole, "{} {}", self.method, self.path);
        assert_eq!(got.status, self.status(), "{} {}", self.method, self.path);
        if http2 && !whole {
            // The client hears that there is no more to come.
            assert_eq!(got.reset, Some(INTERNAL_ERROR), "{}", self.path);
        }
        if whole && self.letter != UPGRADE {
            assert_eq!(got.body, self.answer(), "{} {}", self.method, self.path);
            let trailers = self.letter == b'd' && !self.head();
            assert_eq!(!got.trailers.is_empty(), trailers);
        }
    }
    fn check_entry(&self, entry: &Entry) {
        assert_eq!(entry.target, self.path);
        assert_eq!(entry.method, self.method);
        assert_eq!(entry.read, self.read(), "{}", self.path);
        assert!(!entry.failed, "{}", self.path);
    }
}

fn wire1(wanted: &[Wanted]) -> Vec<u8> {
    let mut wire = Vec::new();
    for ask in wanted {
        let mut head = format!("{} {} HTTP/1.1\r\nHost: a\r\n", ask.method, ask.path);
        if ask.letter == UPGRADE {
            head.push_str("Connection: upgrade\r\nUpgrade: y/1\r\n");
        }
        if ask.shape & 32 != 0 && !ask.body.is_empty() {
            head.push_str("Expect: 100-continue\r\n");
        }
        if ask.body.is_empty() {
            head.push_str("\r\n");
            wire.extend_from_slice(head.as_bytes());
        } else if ask.length {
            head.push_str(&format!("Content-Length: {}\r\n\r\n", ask.body.len()));
            wire.extend_from_slice(head.as_bytes());
            wire.extend_from_slice(&ask.body);
        } else {
            head.push_str("Transfer-Encoding: chunked\r\n\r\n");
            wire.extend_from_slice(head.as_bytes());
            let size = if ask.shape & 8 == 0 { 7000 } else { 3000 };
            for part in ask.body.chunks(size) {
                wire.extend_from_slice(format!("{:x}\r\n", part.len()).as_bytes());
                wire.extend_from_slice(part);
                wire.extend_from_slice(b"\r\n");
            }
            wire.extend_from_slice(b"0\r\n");
            if ask.shape & 16 != 0 {
                wire.extend_from_slice(b"X-T: 1\r\n");
            }
            wire.extend_from_slice(b"\r\n");
        }
    }
    wire
}

/// Reads its answers, and ends when it has them all.
struct Client1 {
    owed: usize,
    /// It does not wait for them.
    leaves: bool,
    ended: bool,
}
impl Peer for Client1 {
    fn look(&mut self, output: &[u8], log: &[Entry], quiet: bool) -> Vec<Act> {
        if self.ended || !(quiet || self.leaves) {
            return Vec::new();
        }
        if self.leaves {
            self.ended = true;
            return vec![Act::End];
        }
        let answers = h1::answers(output, log);
        if answers.iter().filter(|got| got.complete).count() < self.owed {
            return Vec::new();
        }
        self.ended = true;
        vec![Act::End]
    }
}

fn check1(wanted: &[Wanted], outcome: &Outcome) {
    let answers = h1::check(outcome);
    let served = wanted.iter().position(|ask| !ask.goes_on());
    let served = served.map_or(wanted.len(), |last| last + 1);
    assert_eq!(outcome.log.len(), served, "requests that were served");
    assert_eq!(answers.len(), served, "requests that were answered");
    let mut handoff = false;
    let mut fails = false;
    for ((ask, entry), got) in wanted.iter().zip(&outcome.log).zip(&answers) {
        ask.check_entry(entry);
        fails |= ask.fails(false);
        if ask.letter == UPGRADE {
            // One whose body was not read cannot be handed over.
            handoff = ask.body.is_empty();
            assert_eq!(got.status, if handoff { 101 } else { 500 });
        } else {
            ask.check(got, false);
        }
    }
    match &outcome.result {
        Ok(up) => {
            assert!(up.is_some() == handoff && !fails);
            assert_eq!(outcome.flushed, outcome.output.len(), "not flushed");
        }
        Err((cause, _)) => assert!(fails && matches!(cause, FailureCause::Application)),
    }
}

/// A stream with an upload that the server has yet to let through.
struct Upload {
    body: Vec<u8>,
    sent: usize,
    credit: u32,
    trailers: Option<Vec<u8>>,
    pad: bool,
}

/// Takes part in a connection of HTTP/2.
struct Client2 {
    server: h2::Server,
    /// How much of what the server has said was dealt with.
    dealt: (usize, usize, usize),
    streams: Vec<u32>,
    uploads: BTreeMap<u32, Upload>,
    credit: u32,
    /// What the server can still send, on a stream or on the connection as stream 0.
    given: BTreeMap<u32, i64>,
    begun: bool,
    ended: bool,
    /// The server had to wait for credit.
    stalled: bool,
    /// It ends as soon as everything is said, with credit for all that is still to come.
    leaves: bool,
}
impl Client2 {
    /// Uploads as far as there is credit.
    fn upload(&mut self, out: &mut Vec<u8>) {
        for (&stream, upload) in &mut self.uploads {
            loop {
                straumr_fuzz_engine::turn();
                let left = upload.body.len() - upload.sent;
                // The padding is paid for as well.
                let extra = if upload.pad { 4 } else { 0 };
                let credit = upload.credit.min(self.credit);
                let room = usize::try_from(credit).expect("a window").min(16_384);
                if room <= extra || left == 0 {
                    break;
                }
                let n = left.min(room - extra);
                let part = &upload.body[upload.sent..upload.sent + n];
                upload.sent += n;
                let last = n == left && upload.trailers.is_none();
                let end = u8::from(last);
                let payload = if upload.pad {
                    [&[3], part, &[0; 3]].concat()
                } else {
                    part.to_vec()
                };
                let paid = u32::try_from(payload.len()).expect("a frame");
                upload.credit -= paid;
                self.credit -= paid;
                let flags = if upload.pad { end | wire::PADDED } else { end };
                out.extend(wire::built(wire::DATA, flags, stream, &payload));
                if n == left
                    && let Some(block) = upload.trailers.take()
                {
                    out.extend(wire::built(
                        wire::HEADERS,
                        wire::END_HEADERS | wire::END_STREAM,
                        stream,
                        &block,
                    ));
                }
            }
        }
        self.uploads
            .retain(|_, upload| upload.sent < upload.body.len());
    }
}
impl Peer for Client2 {
    fn look(&mut self, output: &[u8], _: &[Entry], quiet: bool) -> Vec<Act> {
        self.server.read(output);
        if self.ended {
            return Vec::new();
        }
        let mut out = Vec::new();
        if !self.begun && self.server.begun() {
            self.begun = true;
            // For the settings of the server.
            out.extend(wire::built(wire::SETTINGS, wire::ACK, 0, &[]));
        }
        let (data, credit, pings) = &mut self.dealt;
        for &(_, stream, size) in &self.server.data[*data..] {
            let size = i64::try_from(size).expect("a frame");
            for stream in [0, stream] {
                let given = self.given.get_mut(&stream).expect("known");
                *given -= size;
                assert!(*given >= 0, "past the window of {stream}");
            }
        }
        *data = self.server.data.len();
        for &(stream, more) in &self.server.credit[*credit..] {
            if stream == 0 {
                self.credit += more;
            } else if let Some(upload) = self.uploads.get_mut(&stream) {
                upload.credit += more;
            }
        }
        *credit = self.server.credit.len();
        for ping in &self.server.pings[*pings..] {
            out.extend(wire::built(wire::PING, wire::ACK, 0, ping));
        }
        *pings = self.server.pings.len();
        // Nobody wants the rest of these.
        let answers = &self.server.answers;
        self.uploads
            .retain(|stream, _| answers.get(stream).is_none_or(|a| a.reset.is_none()));
        self.upload(&mut out);
        let answers = &self.server.answers;
        let over = |stream: &u32| {
            let answer = answers.get(stream);
            answer.is_some_and(|answer| answer.ended || answer.reset.is_some())
        };
        if self.leaves && self.begun && self.uploads.is_empty() {
            let open = self.streams.iter().filter(|stream| !over(stream));
            let open: Vec<_> = open.copied().collect();
            for stream in open.into_iter().chain([0]) {
                out.extend(wire::built(wire::WINDOW, 0, stream, &MUCH.to_be_bytes()));
            }
            self.ended = true;
            return vec![Act::Say(out), Act::End];
        }
        // Credit comes late: only once the server waits for it.
        if quiet && out.is_empty() {
            for (&stream, given) in &mut self.given {
                let wanted = stream == 0 || !over(&stream);
                if wanted && *given < 4000 {
                    self.stalled |= *given == 0;
                    let more = 30_000_u32;
                    *given += i64::from(more);
                    out.extend(wire::built(wire::WINDOW, 0, stream, &more.to_be_bytes()));
                }
            }
        }
        if !out.is_empty() {
            return vec![Act::Say(out)];
        }
        if quiet && self.streams.iter().all(over) && self.uploads.is_empty() {
            self.ended = true;
            return vec![Act::End];
        }
        Vec::new()
    }
}

/// The client before it has heard anything, and what it says by then.
fn wire2(wanted: &[Wanted], window: u32, leaves: bool) -> (Vec<u8>, Client2) {
    let mut wire = H2_PREFACE.to_vec();
    let settings = [&[0, 4][..], &window.to_be_bytes()].concat();
    wire.extend(wire::built(wire::SETTINGS, 0, 0, &settings));
    // Keep the encoded conversation, including dynamic indexing and cuts.
    // Check it against the intended fields before either server reads it.
    let mut reader = straumr_test_support::hpack::Reader::default();
    let mut encoder = Encoder::new(straumr_http_core::h2::hpack::TableSize::INITIAL);
    let mut client = Client2 {
        server: h2::Server::new(),
        dealt: (0, 0, 0),
        streams: Vec::new(),
        uploads: BTreeMap::new(),
        credit: WINDOW,
        given: BTreeMap::from([(0, i64::from(WINDOW))]),
        begun: false,
        ended: false,
        stalled: false,
        leaves,
    };
    for (stream, ask) in (1..).step_by(2).zip(wanted) {
        let length = ask.body.len().to_string();
        let mut fields = vec![
            HeaderField::new(b":method", ask.method.as_bytes()),
            HeaderField::new(b":scheme", b"https"),
            HeaderField::new(b":path", ask.path.as_bytes()),
            HeaderField::new(b":authority", b"a"),
            HeaderField::new(b"x-kept", b"the same in every request"),
        ];
        let upload = !ask.body.is_empty();
        if ask.length && upload {
            fields.push(HeaderField::new(b"content-length", length.as_bytes()));
        }
        if ask.shape & 32 != 0 && upload {
            fields.push(HeaderField::new(b"expect", b"100-continue"));
        }
        let mut block = Vec::new();
        encoder.encode(&fields, &mut block).unwrap();
        let decoded = reader.read(&block, usize::MAX).expect("encoded request");
        assert!(
            decoded
                .iter()
                .map(|field| (field.name.as_slice(), field.value.as_slice()))
                .eq(fields.iter().map(|field| (field.name, field.value))),
            "request fields changed during encoding"
        );
        let end = u8::from(!upload);
        if ask.shape & 16 != 0 {
            let (first, rest) = block.split_at(block.len() / 2);
            wire.extend(wire::built(wire::HEADERS, end, stream, first));
            wire.extend(wire::built(
                wire::CONTINUATION,
                wire::END_HEADERS,
                stream,
                rest,
            ));
        } else {
            wire.extend(wire::built(
                wire::HEADERS,
                end | wire::END_HEADERS,
                stream,
                &block,
            ));
        }
        client.streams.push(stream);
        let _new = client.given.insert(stream, i64::from(window));
        if upload {
            let _new = client.uploads.insert(
                stream,
                Upload {
                    body: ask.body.clone(),
                    sent: 0,
                    credit: WINDOW,
                    // A literal that is not kept, so its place among the sections is free.
                    trailers: (ask.shape & 64 != 0).then(|| b"\x00\x03x-t\x011".to_vec()),
                    pad: ask.shape & 8 != 0,
                },
            );
        }
    }
    (wire, client)
}

fn check2(wanted: &[Wanted], outcome: &Outcome) {
    let answers = h2::check(outcome);
    assert!(outcome.result.is_ok(), "{:?}", outcome.result);
    assert_eq!(outcome.flushed, outcome.output.len(), "not flushed");
    assert!(h2::Server::whole(&outcome.output).1, "half a frame");
    assert_eq!(outcome.log.len(), wanted.len(), "requests that were served");
    for (stream, ask) in (1..).step_by(2).zip(wanted) {
        let mut entries = outcome.log.iter();
        let entry = entries.find(|entry| entry.target == ask.path);
        ask.check_entry(entry.expect("every request is served"));
        let got = &answers[&stream];
        if ask.letter == UPGRADE {
            assert_eq!((got.status, got.complete), (500, true));
        } else {
            ask.check(got, true);
        }
    }
    let known = |cause: &FailureCause| matches!(cause, FailureCause::Application);
    let causes = wanted
        .iter()
        .filter(|ask| ask.fails(true) || ask.letter == UPGRADE);
    assert!(outcome.told.iter().all(known), "{:?}", outcome.told);
    assert_eq!(outcome.told.len(), causes.count());
}

pub fn check(setup: &Setup, content: &[u8], marks: &mut Marks) {
    let (records, _) = content.as_chunks::<RECORD>();
    let records = records.iter().take(MOST).enumerate();
    let mut wanted: Vec<_> = records.map(|(i, record)| Wanted::of(record, i)).collect();
    // More than one of the long ones takes too long.
    let mut long = false;
    for ask in &mut wanted {
        let many = ask.body.len() > 1000;
        if many && long {
            ask.body.truncate(1000);
        }
        long |= many;
        if ask.letter == b'e' {
            if long && !many {
                ask.letter = b'm';
                ask.path = ask.path.replace("/e", "/m");
            }
            long = true;
        }
    }
    if wanted.is_empty() {
        return;
    }
    if setup.http2() {
        let window = u32::from(setup.byte(super::Slot::ScaleWindow)) * 300;
        let run2 = |leaves, make: &dyn Fn(&[u8]) -> super::Script| {
            let (wire, mut client) = wire2(&wanted, window, leaves);
            (run(setup, make(&wire), &mut client), client)
        };
        let leaves = setup.leaves();
        let (whole, client) = run2(leaves, &|wire| Setup::whole(wire));
        check2(&wanted, &whole);
        let (cut, _) = run2(leaves, &|wire| setup.cut(wire, Duration::from_millis(1)).0);
        check2(&wanted, &cut);
        marks.reached("HTTP/2 conversation");
        if client.stalled {
            marks.reached("late credit");
        }
        let before = whole.eof.map(|at| h2::Server::whole(&whole.output[..at]).0);
        if before.is_some_and(|before| before < h2::Server::whole(&whole.output).0) {
            marks.reached("answers behind the end");
        }
        // Its input has an end of its own.
        let (rough, _) = run2(false, &|wire| setup.rough(wire));
        let _answers = rough.judge();
        rough.marks(marks);
    } else {
        let mut wire = wire1(&wanted);
        let mut owed = wanted.len();
        if let Some(last) = wanted.iter().position(|ask| !ask.goes_on()) {
            owed = last + 1;
            if wanted[last].letter == UPGRADE && last + 1 == wanted.len() {
                wire.extend_from_slice(AFTER);
            }
        }
        let client = || Client1 {
            owed,
            leaves: setup.leaves(),
            ended: false,
        };
        let whole = run(setup, Setup::whole(&wire), &mut client());
        check1(&wanted, &whole);
        let (cut, _) = setup.cut(&wire, Duration::from_millis(1));
        let cut = run(setup, cut, &mut client());
        check1(&wanted, &cut);
        marks.reached("HTTP/1.1 conversation");
        whole.marks(marks);
        let rough = run(setup, setup.rough(&wire), &mut Mute);
        let _answers = rough.judge();
        rough.marks(marks);
    }
}

pub fn seeds() -> Vec<Seed> {
    use super::Slot;
    let at = |letter: u8| letter - b'a';
    let asks = |records: &[[u8; RECORD]]| -> Vec<u8> {
        let records = records.iter();
        let records = records.map(|&[letter, shape, size]| [at(letter), shape, size]);
        records.flatten().collect()
    };
    let seed = |changes: &[(Slot, u8)], records: &[[u8; RECORD]]| {
        [
            super::prefix(0, super::WHOLE, changes).to_vec(),
            asks(records),
        ]
        .concat()
    };
    let pipeline = [
        [b'a', 1, 9],
        [b'c', 5, 5],
        [b'd', 0, 0],
        [b'e', 2, 0],
        [b'f', 33, 20],
        [b'j', 2, 0],
        [b'i', 0, 0],
        [b'a', 25, 255],
        [b'h', 0, 0],
    ];
    let chunked = [[b'c', 1, 5], [b'a', 0, 0]];
    let echo = [[b'a', 0, 0], [b'k', 5, 9], [b'a', 0, 0]];
    let streams = [
        [b'a', 25, 9],
        [b'k', 73, 255],
        [b'j', 0, 0],
        [b'b', 5, 200],
        [b'd', 17, 30],
        [b'e', 2, 0],
        [b'h', 0, 0],
        [b'f', 1, 3],
        [b'l', 0, 0],
    ];
    let long = [[b'e', 0, 0], [b'm', 0, 0]];
    vec![
        Seed::new(
            "a pipeline",
            seed(&[(Slot::Flags, 1)], &pipeline),
            &["HTTP/1.1 conversation", "handoff"],
        ),
        Seed::new(
            "the end of a chunked body is not looked for",
            seed(&[(Slot::Flags, 1), (Slot::FaultTime, 6)], &chunked),
            &["HTTP/1.1 conversation"],
        ),
        Seed::new(
            "the body of a request in its answer",
            seed(
                &[(Slot::Flags, 1), (Slot::EndReady, 2), (Slot::Stop, 9)],
                &echo,
            ),
            &["HTTP/1.1 conversation"],
        ),
        Seed::new(
            "streams",
            seed(
                &[
                    (Slot::Flags, 3),
                    (Slot::EndReady, 1),
                    (Slot::ScaleWindow, 255),
                ],
                &streams,
            ),
            &["HTTP/2 conversation", "late credit"],
        ),
        Seed::new(
            "a pipeline whose client says no more",
            seed(&[(Slot::Flags, 17)], &pipeline),
            &["HTTP/1.1 conversation", "handoff"],
        ),
        Seed::new(
            "streams whose client says no more",
            seed(
                &[
                    (Slot::Flags, 19),
                    (Slot::EndReady, 2),
                    (Slot::ScaleWindow, 255),
                ],
                &streams,
            ),
            &["HTTP/2 conversation", "answers behind the end"],
        ),
        Seed::new(
            "no credit to begin with",
            seed(&[(Slot::Flags, 7), (Slot::Stop, 21)], &long),
            &["HTTP/2 conversation", "late credit"],
        ),
        Seed::new(
            "streams of pieces that are ready",
            seed(
                &[
                    (Slot::Flags, 3),
                    (Slot::EndReady, super::end_ready(1, 63)),
                    (Slot::ScaleWindow, 255),
                ],
                &streams,
            ),
            &["HTTP/2 conversation", "late credit"],
        ),
    ]
}
