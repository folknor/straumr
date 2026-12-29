//! What `ws-messages` sends in either direction: the plan both processes are
//! given, the bytes of the frames that arrive at the measured side, and the
//! check of the bytes it answers with. The framing here is written out by hand
//! and shares nothing with straumr-ws, so the other end stays the same when the
//! crate changes, and a mistake of the crate does not agree with itself.

use crate::common::{Args, Failure, Outcome};

/// What acknowledges a one-way run: one small binary message.
pub const ACK: &[u8] = b"ok";

const MAX_SIZE: usize = 1 << 20;
const MAX_DEPTH: usize = 1024;
/// The most payload in one batch. Half of what a connection queues at most.
const MAX_BATCH: usize = 16 << 20;
/// The least `Limits::try_with_send_frame` takes.
const MIN_FRAME: usize = 125;
/// How many of the first masking keys are compared with each other.
const KEYS: usize = 4096;

// The peer command line and its reader share the same spelling for each case.
macro_rules! choices {
    ($ty:ident, $flag:literal, $($case:ident = $word:literal),+ $(,)?) => {
        #[derive(Clone, Copy, PartialEq, Eq)]
        pub enum $ty { $($case),+ }

        impl $ty {
            pub fn parse(args: &mut Args) -> Result<Self, Failure> {
                let value = args.choice($flag, &[$($word),+])?;
                match value.as_str() {
                    $($word => Ok(Self::$case),)+
                    _ => Err(format!("unexpected --{} {value}", $flag)),
                }
            }

            pub fn name(self) -> &'static str {
                match self { $(Self::$case => $word),+ }
            }
        }
    }
}

choices!(Side, "side", Server = "server", Client = "client");
choices!(Flow, "flow", Echo = "echo", Recv = "recv", Send = "send");
// Text is ASCII. Wide contains mostly two- to four-byte characters.
// The connection answers a Ping without application code.
choices!(
    Content,
    "content",
    Text = "text",
    Wide = "wide",
    Binary = "binary",
    Ping = "ping"
);

/// The work, as far as both ends have to agree on it.
#[derive(Clone)]
pub struct Plan {
    pub side: Side,
    pub flow: Flow,
    pub content: Content,
    pub size: usize,
    /// Payload bytes in a frame. Zero: every message is one frame.
    pub frame: usize,
    pub depth: usize,
    /// In the window.
    pub messages: u64,
}

impl Plan {
    pub fn parse(args: &mut Args) -> Result<Self, Failure> {
        let side = Side::parse(args)?;
        let flow = Flow::parse(args)?;
        let content = Content::parse(args)?;
        let mut count = |name| -> Result<usize, Failure> {
            usize::try_from(args.u64(name)?).map_err(|e| format!("--{name}: {e}"))
        };
        let (size, frame, depth) = (count("size")?, count("frame")?, count("depth")?);
        let messages = args.u64("messages")?;
        if !(1..=MAX_SIZE).contains(&size) {
            return Err(format!("--size {size}: 1 to {MAX_SIZE}"));
        }
        if frame != 0 && !(MIN_FRAME..size).contains(&frame) {
            return Err(format!(
                "--frame {frame}: 0, or at least {MIN_FRAME} and less than the size"
            ));
        }
        if !(1..=MAX_DEPTH).contains(&depth) || depth * size > MAX_BATCH {
            return Err(format!(
                "--depth {depth}: 1 to {MAX_DEPTH}, and at most {MAX_BATCH} bytes in a batch"
            ));
        }
        if messages == 0 || !messages.is_multiple_of(depth as u64) {
            return Err(format!(
                "--messages {messages}: a positive multiple of the depth"
            ));
        }
        if flow == Flow::Recv && depth != 1 {
            return Err("--depth is for echo and send".to_owned());
        }
        if content == Content::Ping
            && (flow != Flow::Echo || depth != 1 || frame != 0 || size > 125)
        {
            return Err(
                "--content ping: echo, one at a time, 125 bytes at most and no --frame".to_owned(),
            );
        }
        Ok(Self {
            side,
            flow,
            content,
            size,
            frame,
            depth,
            messages,
        })
    }

    /// The command line that [`parse`](Self::parse) reads.
    pub fn args(&self) -> Vec<String> {
        let numbers = [
            ("size", self.size as u64),
            ("frame", self.frame as u64),
            ("depth", self.depth as u64),
            ("messages", self.messages),
        ];
        let words = [
            ("side", self.side.name()),
            ("flow", self.flow.name()),
            ("content", self.content.name()),
        ];
        let mut args = Vec::new();
        for (name, value) in words {
            args.extend([format!("--{name}"), value.to_owned()]);
        }
        for (name, value) in numbers {
            args.extend([format!("--{name}"), value.to_string()]);
        }
        args
    }

    /// Messages before the window: a twentieth of it, in whole batches.
    pub fn warmup(&self) -> u64 {
        let depth = self.depth as u64;
        let most = if self.flow == Flow::Echo {
            1_000
        } else {
            100_000
        };
        (self.messages / depth / 20).clamp(1, most) * depth
    }

    pub fn total(&self) -> u64 {
        self.warmup() + self.messages
    }

    fn shape(&self) -> Shape {
        Shape {
            content: self.content,
            payload: payload(self.content, self.size),
            frame: self.frame,
        }
    }

    /// The payload of every message.
    pub fn payload(&self) -> Vec<u8> {
        payload(self.content, self.size)
    }

    /// The bytes of `messages` messages for the measured side.
    pub fn incoming(&self, messages: usize) -> Vec<u8> {
        self.shape().encode(self.side, messages)
    }

    /// The check of its messages.
    pub fn answers(&self) -> Answers {
        Answers::new(&self.shape(), self.side)
    }

    /// How many messages are written or checked at a time in a one-way run, so
    /// that small ones do not cost the other end a call each.
    pub fn group(&self) -> usize {
        ((128 << 10) / self.answers().len()).max(1)
    }
}

fn ack_shape() -> Shape {
    Shape {
        content: Content::Binary,
        payload: ACK.to_vec(),
        frame: 0,
    }
}

/// The acknowledgment as it arrives at the measured side.
pub fn ack(side: Side) -> Vec<u8> {
    ack_shape().encode(side, 1)
}

/// The check of the acknowledgment that the measured side sends.
pub fn ack_answers(side: Side) -> Answers {
    Answers::new(&ack_shape(), side)
}

fn payload(content: Content, size: usize) -> Vec<u8> {
    const ASCII: &str = r#"{"type":"entity","id":4711,"state":"on"},"#;
    const WIDE: &str = "blåbærsyltetøy 漢字かな交じり文 Ελληνικά \u{1F980}\u{1F30A} ";
    let repeated = |text: &str| {
        let mut out = String::with_capacity(size);
        for c in text.chars().cycle() {
            if out.len() + c.len_utf8() > size {
                break;
            }
            out.push(c);
        }
        // What the last character left over.
        while out.len() < size {
            out.push('x');
        }
        out.into_bytes()
    };
    match content {
        Content::Text => repeated(ASCII),
        Content::Wide => repeated(WIDE),
        Content::Binary | Content::Ping => {
            let mut noise = Noise(0x9E37_79B9);
            (0..size).map(|_| noise.next().to_be_bytes()[0]).collect()
        }
    }
}

/// A generator for bytes that only have to differ.
struct Noise(u32);

impl Noise {
    fn next(&mut self) -> u32 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 17;
        self.0 ^= self.0 << 5;
        self.0
    }
}

struct Shape {
    content: Content,
    payload: Vec<u8>,
    frame: usize,
}

impl Shape {
    /// The first byte of each frame, and its payload.
    fn frames(&self) -> Vec<(u8, &[u8])> {
        let first = match self.content {
            Content::Text | Content::Wide => 1,
            Content::Binary => 2,
            Content::Ping => 9,
        };
        let size = if self.frame == 0 {
            self.payload.len()
        } else {
            self.frame
        };
        let count = self.payload.len().div_ceil(size);
        let frames = self.payload.chunks(size).enumerate();
        frames
            .map(|(i, piece)| {
                let opcode = if i == 0 { first } else { 0 };
                let fin = if i + 1 == count { 0x80 } else { 0 };
                (fin | opcode, piece)
            })
            .collect()
    }

    /// Messages for `side`: masked for a server, each frame with its own key.
    fn encode(&self, side: Side, messages: usize) -> Vec<u8> {
        let masked = side == Side::Server;
        let frames = self.frames();
        let mut noise = Noise(0x1234_5677);
        let mut out = Vec::new();
        for _ in 0..messages {
            for (first, piece) in &frames {
                out.extend(head(*first, piece.len(), masked));
                if masked {
                    let key = noise.next().to_be_bytes();
                    out.extend(key);
                    out.extend(piece.iter().zip(key.iter().cycle()).map(|(b, k)| b ^ k));
                } else {
                    out.extend(*piece);
                }
            }
        }
        out
    }
}

/// A Pong for the measured side.
pub fn pong(side: Side, payload: &[u8]) -> Vec<u8> {
    let masked = side == Side::Server;
    let mut out = head(0x8A, payload.len(), masked);
    if masked {
        out.extend([0; 4]); // a key that changes nothing
    }
    out.extend(payload);
    out
}

/// The payload of the Ping that `frame` is, if it is one.
pub fn ping(side: Side, frame: &[u8]) -> Option<Vec<u8>> {
    let (&[first, _], rest) = frame.split_first_chunk::<2>()?;
    if first != 0x89 {
        return None;
    }
    if side == Side::Server {
        return Some(rest.to_vec());
    }
    let (key, rest) = rest.split_first_chunk::<4>()?;
    Some(
        rest.iter()
            .zip(key.iter().cycle())
            .map(|(b, k)| b ^ k)
            .collect(),
    )
}

/// The length of the frame that `bytes` begins with, once its header is there.
pub fn frame_len(bytes: &[u8]) -> Option<usize> {
    let (&[_, second], rest) = bytes.split_first_chunk::<2>()?;
    let key = if second & 0x80 == 0 { 0 } else { 4 };
    let (extra, len): (usize, usize) = match second & 0x7F {
        126 => (2, usize::from(u16::from_be_bytes(*rest.first_chunk()?))),
        127 => (
            8,
            usize::try_from(u64::from_be_bytes(*rest.first_chunk()?)).ok()?,
        ),
        len => (0, usize::from(len)),
    };
    (2 + extra + key).checked_add(len)
}

/// A frame header without its masking key.
fn head(first: u8, len: usize, masked: bool) -> Vec<u8> {
    let bit = if masked { 0x80 } else { 0 };
    let mut out = vec![first];
    match (u8::try_from(len), u16::try_from(len)) {
        (Ok(len), _) if len < 126 => out.push(bit | len),
        (_, Ok(len)) => {
            out.push(bit | 126);
            out.extend(len.to_be_bytes());
        }
        _ => {
            out.push(bit | 127);
            out.extend((len as u64).to_be_bytes());
        }
    }
    out
}

/// Checks what the measured side sends, byte for byte.
pub struct Answers {
    masked: bool,
    /// The header of each frame of a message, and its payload.
    frames: Vec<(Vec<u8>, Vec<u8>)>,
    len: usize,
    keys: Vec<u32>,
}

impl Answers {
    fn new(shape: &Shape, side: Side) -> Self {
        let masked = side == Side::Client;
        let frames: Vec<_> = shape
            .frames()
            .into_iter()
            .map(|(first, piece)| {
                // A Ping is answered by a Pong with the same payload.
                let first = if first == 0x89 { 0x8A } else { first };
                (head(first, piece.len(), masked), piece.to_vec())
            })
            .collect();
        let key = if masked { 4 } else { 0 };
        let len = frames
            .iter()
            .map(|(head, piece)| head.len() + key + piece.len())
            .sum();
        Self {
            masked,
            frames,
            len,
            // Here and not in a window that counts allocations.
            keys: Vec::with_capacity(if masked { KEYS } else { 0 }),
        }
    }

    /// The bytes of one message on the wire.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Checks whole messages.
    pub fn check(&mut self, mut bytes: &[u8]) -> Outcome {
        const SHORT: &str = "the measured side sent part of a message";
        while !bytes.is_empty() {
            for (head, piece) in &self.frames {
                bytes = bytes.strip_prefix(head.as_slice()).ok_or_else(|| {
                    format!(
                        "a frame does not begin with {head:02x?} but {:02x?}",
                        start(bytes)
                    )
                })?;
                let mut key = [0; 4];
                if self.masked {
                    let (sent, rest) = bytes.split_first_chunk::<4>().ok_or(SHORT)?;
                    (key, bytes) = (*sent, rest);
                    if self.keys.len() < KEYS {
                        self.keys.push(u32::from_ne_bytes(key));
                        if self.keys.len() == KEYS {
                            repeats(&mut self.keys)?;
                        }
                    }
                }
                let (got, rest) = bytes.split_at_checked(piece.len()).ok_or(SHORT)?;
                if !same(got, piece, key) {
                    return Err("a message has other content".to_owned());
                }
                bytes = rest;
            }
        }
        Ok(())
    }

    /// Looks at the masking keys where there were fewer than [`KEYS`].
    pub fn finish(mut self) -> Outcome {
        repeats(&mut self.keys)
    }
}

/// Refuses masking keys that repeat. Among [`KEYS`] random ones even one pair
/// is rare.
fn repeats(keys: &mut [u32]) -> Outcome {
    keys.sort_unstable();
    let pairs = keys.array_windows::<2>().filter(|[a, b]| a == b).count();
    if pairs > 2 {
        return Err(format!(
            "{pairs} masking keys among the first {} repeat",
            keys.len()
        ));
    }
    Ok(())
}

fn start(bytes: &[u8]) -> &[u8] {
    bytes.get(..14).unwrap_or(bytes)
}

fn same(got: &[u8], want: &[u8], key: [u8; 4]) -> bool {
    let mask = u32::from_ne_bytes(key);
    let (got, got_tail) = got.as_chunks::<4>();
    let (want, want_tail) = want.as_chunks::<4>();
    let words = got.iter().zip(want).fold(0, |wrong, (a, b)| {
        wrong | (u32::from_ne_bytes(*a) ^ mask ^ u32::from_ne_bytes(*b))
    });
    let tail = got_tail
        .iter()
        .zip(want_tail)
        .zip(key)
        .fold(0, |wrong, ((a, b), k)| wrong | (a ^ k ^ b));
    words == 0 && tail == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plan(side: Side, content: Content, size: usize, frame: usize) -> Plan {
        Plan {
            side,
            flow: Flow::Echo,
            content,
            size,
            frame,
            depth: 1,
            messages: 1,
        }
    }

    #[test]
    fn peer_plan_round_trips_every_choice() {
        for side in [Side::Client, Side::Server] {
            for flow in [Flow::Echo, Flow::Recv, Flow::Send] {
                for content in [Content::Text, Content::Wide, Content::Binary, Content::Ping] {
                    let work = Plan {
                        side,
                        flow,
                        content,
                        size: 8,
                        frame: 0,
                        depth: 1,
                        messages: 10,
                    };
                    let words = work.args().into_iter().map(Into::into).collect::<Vec<_>>();
                    let mut args = Args::parse(&words).unwrap();
                    let parsed = Plan::parse(&mut args);
                    if content == Content::Ping && flow != Flow::Echo {
                        assert!(parsed.is_err());
                    } else {
                        assert_eq!(parsed.unwrap().args(), work.args());
                    }
                    args.finish().unwrap();
                }
            }
        }
    }

    #[test]
    fn a_ping_is_found_and_answered() {
        for (made_for, sent_by) in [(Side::Server, Side::Client), (Side::Client, Side::Server)] {
            let mut bytes = plan(made_for, Content::Ping, 8, 0).incoming(1);
            let payload = payload(Content::Ping, 8);
            assert_eq!(frame_len(&bytes[..1]), None);
            assert_eq!(frame_len(&bytes), Some(bytes.len()));
            assert_eq!(ping(sent_by, &bytes), Some(payload.clone()));
            bytes = pong(made_for, &payload);
            assert_eq!(bytes[0], 0x8A);
            assert_eq!(frame_len(&bytes), Some(bytes.len()));
            let large = plan(made_for, Content::Text, 70_000, 0).incoming(1);
            assert_eq!(frame_len(&large), Some(large.len()));
            assert_eq!(ping(sent_by, &large), None);
        }
    }

    /// RFC 6455 section 5.7 has these frames.
    #[test]
    fn frames_are_those_of_the_rfc() {
        assert_eq!(head(0x81, 5, false), [0x81, 5]);
        assert_eq!(head(0x81, 5, true), [0x81, 0x85]);
        assert_eq!(head(0x82, 256, false), [0x82, 0x7E, 1, 0]);
        assert_eq!(
            head(0x82, 65536, false),
            [0x82, 0x7F, 0, 0, 0, 0, 0, 1, 0, 0]
        );
    }

    #[test]
    fn the_check_takes_the_messages_and_nothing_else() {
        // What one side is sent is what the other would send, apart from Pings.
        for (made_for, measured) in [(Side::Server, Side::Client), (Side::Client, Side::Server)] {
            for (content, size, frame) in [
                (Content::Text, 1, 0),
                (Content::Wide, 4001, 1000),
                (Content::Binary, 70_000, 0),
            ] {
                let bytes = plan(made_for, content, size, frame).incoming(3);
                let shape = plan(measured, content, size, frame);
                let mut answers = shape.answers();
                assert_eq!(bytes.len(), 3 * answers.len());
                answers.check(&bytes).unwrap();
                answers.finish().unwrap();
                // Each with a check of its own, which has seen no key before.
                let cut = &bytes[..bytes.len() - 1];
                assert!(shape.answers().check(cut).is_err());
                for at in [0, bytes.len() - 1] {
                    let mut wrong = bytes.clone();
                    wrong[at] ^= 1;
                    assert!(shape.answers().check(&wrong).is_err());
                }
            }
        }
    }

    #[test]
    fn keys_that_repeat_are_refused() {
        let bytes = plan(Side::Server, Content::Text, 5, 0).incoming(1);
        let mut answers = plan(Side::Client, Content::Text, 5, 0).answers();
        for _ in 0..10 {
            answers.check(&bytes).unwrap();
        }
        assert!(answers.finish().is_err());
    }

    #[test]
    fn text_has_its_size_and_is_utf_8() {
        for size in [1, 2, 3, 100, 4095] {
            for content in [Content::Text, Content::Wide] {
                let text = String::from_utf8(payload(content, size)).unwrap();
                assert_eq!(text.len(), size);
            }
        }
    }
}
