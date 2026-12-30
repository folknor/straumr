//! What an end of HTTP/2 may say and report, by a reading of the same bytes that knows nothing of
//! its state. The frames and HPACK are those of straumr-test-support.
//!
//! What the peer sent is read as far as it is sound. The rules of the connection only take
//! something away from that, so every event has to be there. What the end has sent has to be
//! sound to its last byte.

use std::collections::BTreeMap;

use straumr_http_core::{
    HeaderField,
    h2::{
        conn::{Event, ResetCause, StatusField},
        frame::StreamId,
    },
};
use straumr_test_support::{
    hpack::Field,
    http2::{
        ACK, CONTINUATION, DATA, END_STREAM, GOAWAY, HEADERS, PING, RESET, SETTINGS, Sections,
        WINDOW, frame, number,
    },
};

const FRAME: usize = 16_384;
const WINDOW_SIZE: u64 = 65_535;
const INITIAL_WINDOW: u16 = 4;
const MAX_FRAME: u16 = 5;

/// A field section, and whether the stream ends with it.
struct Section {
    fields: Vec<Field>,
    ends: bool,
}

#[derive(Default)]
struct Stream {
    sections: Vec<Section>,
    /// Up to the end of the stream.
    body: Vec<u8>,
    /// The payloads of its DATA frames, with the padding.
    flow: u64,
    credit: u64,
    ended: bool,
    resets: Vec<u32>,
}

/// One direction of a connection.
#[derive(Default)]
pub struct Direction {
    streams: BTreeMap<u32, Stream>,
    /// The connection's own, as those of a stream.
    flow: u64,
    credit: u64,
    settings: Vec<(u16, u32)>,
    /// How many there are, and how many that acknowledge one.
    said: [usize; 2],
    pings: Vec<Vec<u8>>,
    answers: Vec<Vec<u8>>,
    /// The last stream and the code of each GOAWAY.
    goodbyes: Vec<(u32, u32)>,
    longest: usize,
    /// How much was read.
    read: usize,
    pending: bool,
}

impl Direction {
    /// Everything up to the first frame that no peer can make sense of, or that is not whole.
    pub fn read(bytes: &[u8]) -> Self {
        let mut all = Self::default();
        let mut sections = Sections::default();
        while let Some(frame) = frame(&bytes[all.read..]) {
            straumr_fuzz_engine::turn();
            let Some(section) = sections.take(&frame) else {
                break;
            };
            let ends = frame.flags & END_STREAM != 0;
            if let Some((stream, flags, fields)) = section {
                let of = all.streams.entry(stream).or_default();
                let ends = flags & END_STREAM != 0;
                of.sections.push(Section { fields, ends });
                of.ended |= ends;
            }
            match frame.kind {
                DATA => {
                    let Some(content) = frame.content() else {
                        break;
                    };
                    let of = all.streams.entry(frame.stream).or_default();
                    if !of.ended {
                        of.body.extend_from_slice(content);
                    }
                    of.ended |= ends;
                    of.flow += frame.payload.len() as u64;
                    all.flow += frame.payload.len() as u64;
                }
                SETTINGS => {
                    all.said[usize::from(frame.flags & ACK)] += 1;
                    all.settings.extend(frame.settings());
                }
                PING if frame.flags & ACK == 0 => all.pings.push(frame.payload.to_vec()),
                PING => all.answers.push(frame.payload.to_vec()),
                RESET => {
                    let code = number(frame.payload);
                    let of = all.streams.entry(frame.stream).or_default();
                    of.resets.extend(code);
                }
                WINDOW => {
                    let more = number(frame.payload).unwrap_or(0) & (u32::MAX >> 1);
                    if frame.stream == 0 {
                        all.credit += u64::from(more);
                    } else {
                        all.streams.entry(frame.stream).or_default().credit += u64::from(more);
                    }
                }
                GOAWAY => {
                    let last = number(frame.payload).map(|last| last & (u32::MAX >> 1));
                    let code = frame.payload.get(4..).and_then(number);
                    all.goodbyes.extend(last.zip(code));
                }
                _ => {}
            }
            all.longest = all.longest.max(frame.payload.len());
            all.read += frame.len;
        }
        all.pending = sections.pending();
        all
    }

    /// The largest value of a setting in it, or what holds without one.
    fn most(&self, id: u16, without: u64) -> u64 {
        let values = self.settings.iter().filter(|(own, _)| *own == id);
        values.map(|&(_, v)| u64::from(v)).fold(without, u64::max)
    }

    /// What this end said to a peer that has said `peer`, in the order of the frames.
    pub fn check(output: &[u8], peer: &Self, failed: bool) -> Self {
        let all = Self::read(output);
        assert!(all.read == output.len() && !all.pending, "half a frame");
        let mut ended = BTreeMap::new();
        let (mut at, mut last) = (0, u32::MAX);
        while let Some(frame) = frame(&output[at..]) {
            straumr_fuzz_engine::turn();
            assert!(
                at > 0 || (frame.kind == SETTINGS && frame.flags & ACK == 0),
                "the first frame is that of the settings"
            );
            at += frame.len;
            // Behind its own end it can still give credit or give up on the rest.
            let of = ended.entry(frame.stream).or_insert((false, false));
            match frame.kind {
                HEADERS | DATA => {
                    assert_eq!(*of, (false, false), "behind the end of {}", frame.stream);
                    of.0 = frame.flags & END_STREAM != 0;
                }
                RESET => of.1 = true,
                WINDOW => {
                    let more = number(frame.payload).expect("credit");
                    assert!((1..1 << 31).contains(&more), "credit of {more}");
                }
                GOAWAY => {
                    let now = number(frame.payload).expect("the last stream");
                    assert!(now <= last, "the last stream rises");
                    last = now;
                }
                SETTINGS | PING | CONTINUATION => {}
                kind => panic!("a frame of type {kind}"),
            }
        }
        assert!(all.longest as u64 <= peer.most(MAX_FRAME, FRAME as u64));
        assert!(all.said[1] <= peer.said[0], "an answer to no settings");
        assert!(peer.pings.starts_with(&all.answers), "an answer to no ping");
        assert!(all.flow <= WINDOW_SIZE + peer.credit, "past the window");
        let window = peer.most(INITIAL_WINDOW, WINDOW_SIZE);
        for (id, stream) in &all.streams {
            let credit = peer.streams.get(id).map_or(0, |of| of.credit);
            assert!(stream.flow <= window + credit, "past the window of {id}");
        }
        assert!(!failed || !all.goodbyes.is_empty(), "it failed in silence");
        all
    }

    /// The streams that have a head, each with the fields of that and its body.
    pub fn messages(&self) -> impl Iterator<Item = (u32, Pairs<'_>, &[u8])> {
        self.streams.iter().filter_map(|(id, stream)| {
            let head = stream.sections.first()?;
            Some((*id, pairs(&head.fields), &stream.body[..]))
        })
    }
}

type Pairs<'a> = Vec<(&'a [u8], &'a [u8])>;

fn pairs(fields: &[Field]) -> Pairs<'_> {
    let fields = fields.iter();
    fields.map(|f| (&f.name[..], &f.value[..])).collect()
}

/// What a connection has told its application of what the peer sent.
#[derive(Default)]
pub struct Heard {
    /// How many sections of each stream.
    sections: BTreeMap<u32, usize>,
    /// How much of the body of each stream.
    bodies: BTreeMap<u32, usize>,
}

impl Heard {
    /// The next section of the stream has all of `fields`, in this order. The connection can
    /// leave some out.
    fn section<'a>(
        &mut self,
        peer: &Direction,
        stream: StreamId,
        fields: impl Iterator<Item = HeaderField<'a>>,
        ends: bool,
    ) {
        let section = self.next(peer, stream);
        let mut sent = section.fields.iter();
        for field in fields {
            let same = |own: &Field| own.name == field.name && own.value == field.value;
            assert!(sent.any(same), "a field that nobody sent on {stream:?}");
        }
        assert!(ends || !section.ends, "the end of {stream:?} is not told");
    }

    fn next<'a>(&mut self, peer: &'a Direction, stream: StreamId) -> &'a Section {
        let number = self.sections.entry(stream.value()).or_default();
        let of = peer.streams.get(&stream.value());
        let section = of.and_then(|of| of.sections.get(*number));
        *number += 1;
        section.unwrap_or_else(|| panic!("no such head on {stream:?}"))
    }

    fn status(&self, peer: &Direction, stream: StreamId, status: StatusField) {
        let section = &peer.streams[&stream.value()].sections[self.sections[&stream.value()] - 1];
        let digits = status.status.as_u16().to_string();
        let sent = section.fields.iter().find(|f| f.name == b":status");
        assert_eq!(sent.map(|f| &f.value[..]), Some(digits.as_bytes()));
    }

    pub fn event(&mut self, peer: &Direction, event: &Event<'_>) {
        match event {
            Event::Request {
                reply_to,
                request: Ok(request),
                end_stream,
                ..
            } => {
                let stream = reply_to.stream();
                self.section(peer, stream, request.fields.iter(), *end_stream);
                let section = &peer.streams[&stream.value()].sections[0];
                let sent = |name: &str| {
                    let mut fields = section.fields.iter();
                    let field = fields.find(|f| f.name == name.as_bytes());
                    field.map(|f| &f.value[..])
                };
                for name in [":method", ":scheme", ":authority", ":path", ":protocol"] {
                    assert_eq!(request.fields.get(name), sent(name), "{name}");
                }
            }
            Event::Request {
                reply_to,
                request: Err(oversized),
                ..
            } => {
                let section = self.next(peer, reply_to.stream());
                if let Some(method) = oversized.method() {
                    let is =
                        |f: &Field| f.name == b":method" && f.value == method.as_str().as_bytes();
                    assert!(section.fields.iter().any(is), "a method that nobody sent");
                }
            }
            Event::Response {
                stream,
                status,
                fields,
                end_stream,
                ..
            } => {
                self.section(peer, *stream, fields.iter(), *end_stream);
                self.status(peer, *stream, *status);
            }
            Event::Informational {
                stream,
                status,
                fields,
                ..
            } => {
                self.section(peer, *stream, fields.iter(), true);
                self.status(peer, *stream, *status);
                assert!((100..200).contains(&status.status.as_u16()));
            }
            Event::Trailers { stream, fields } => {
                self.section(peer, *stream, fields.iter(), true);
                let had = self.bodies.get(&stream.value()).copied().unwrap_or(0);
                assert_eq!(had, peer.streams[&stream.value()].body.len(), "a hole");
            }
            Event::Data {
                stream,
                data,
                end_stream,
            } => {
                let of = peer.streams.get(&stream.value()).expect("a stream");
                let had = self.bodies.entry(stream.value()).or_default();
                assert!(
                    of.body[*had..].starts_with(data),
                    "other data than was sent"
                );
                *had += data.len();
                if *end_stream {
                    assert!(of.ended && *had == of.body.len(), "an end that nobody said");
                }
            }
            Event::Reset { stream, outcome } => {
                if let ResetCause::Peer(code) = outcome.cause() {
                    let of = peer.streams.get(&stream.value()).expect("a stream");
                    assert!(of.resets.contains(&code.value()), "nobody reset {stream:?}");
                }
            }
            Event::GoAway { code } => {
                let mut said = peer.goodbyes.iter();
                assert!(said.any(|(_, own)| *own == code.value()), "nobody goes");
            }
            _ => {}
        }
    }
}

#[test]
fn a_reading_tells_what_does_not_fit() {
    use straumr_test_support::http2::{END_HEADERS, built};
    let settings = built(SETTINGS, 0, 0, &[]);
    let peer = Direction::read(&settings);
    let head = built(HEADERS, END_HEADERS, 1, &[0x88]);
    let data = |len, end| built(DATA, end, 1, &vec![7; len]);
    let judged = |frames: &[Vec<u8>]| {
        let output = frames.concat();
        std::panic::catch_unwind(|| drop(Direction::check(&output, &peer, false))).is_ok()
    };
    assert!(judged(&[
        settings.clone(),
        head.clone(),
        data(9, END_STREAM)
    ]));
    let window = |more: u32| Direction::read(&built(WINDOW, 0, 0, &more.to_be_bytes()));
    assert_eq!(window(9).credit, 9);
    for wrong in [
        vec![head.clone()],
        vec![settings.clone(), head[..5].to_vec()],
        vec![settings.clone(), head.clone(), data(FRAME + 1, 0)],
        vec![
            settings.clone(),
            head.clone(),
            data(1, END_STREAM),
            data(1, 0),
        ],
        vec![settings.clone(), head, data(FRAME, 0).repeat(4)],
        vec![settings.clone(), built(PING, ACK, 0, &[0; 8])],
        vec![settings.clone(), built(SETTINGS, ACK, 0, &[]).repeat(2)],
        vec![settings, built(5, 0, 1, &[0; 4])],
    ] {
        assert!(!judged(&wrong));
    }
}
