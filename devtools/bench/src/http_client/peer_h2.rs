//! The peer's HTTP/2: frames in, frames out, and credit both ways.

use super::content::PIECE;
use super::peer::{Closes, Ends, Machine, Script, Shared};
use super::stats::Counts;
use crate::common::{Failure, Outcome};
use std::collections::{BTreeMap, VecDeque};

/// Credit that both connection windows keep apart from the streams' own.
const CONNECTION_WINDOW: u32 = 16 << 20;
/// What either side has before it hears of anything else.
const INITIAL_WINDOW: u32 = 65_535;
/// Bytes in a frame sent on a stream that the client has reset.
pub const LATE_BYTES: u32 = 1024;
/// The records of its own resets that the client keeps with the streams this
/// family allows it.
const RECORDS: u64 = 256;
/// The first byte of the field block of a `GET`, the index of `:method: GET`.
const METHOD_GET: u8 = 0x82;

const DATA: u8 = 0;
const HEADERS: u8 = 1;
const RST_STREAM: u8 = 3;
const SETTINGS: u8 = 4;
const PING: u8 = 6;
const GOAWAY: u8 = 7;
const WINDOW_UPDATE: u8 = 8;
const CONTINUATION: u8 = 9;

const ACK: u8 = 1;
const END_STREAM: u8 = 1;
const END_HEADERS: u8 = 4;
const PADDED: u8 = 8;
const PRIORITY: u8 = 0x20;

struct Answer {
    /// In which gathering it goes out.
    round: u64,
    begun: bool,
    at: u64,
    left: u64,
    ends: Ends,
}

struct Stream {
    window: i64,
    get: bool,
    /// What came in.
    received: u64,
    /// Of that, what the client has no new credit for yet.
    consumed: u32,
    answer: Option<Answer>,
}

/// Frames to come on a stream that the client has reset.
struct Late {
    id: u32,
    window: i64,
    left: u32,
    /// How many resets had come with its own.
    born: u64,
}

pub struct H2 {
    input: Vec<u8>,
    greeted: bool,
    /// Written before anything else.
    control: Vec<u8>,
    /// The client's initial window and largest frame.
    initial: i64,
    largest: usize,
    credit: i64,
    streams: BTreeMap<u32, Stream>,
    /// The last stream that sent something.
    turn: u32,
    /// A field block still goes on.
    block: Option<(u32, bool)>,
    consumed: u32,
    late: VecDeque<Late>,
    resets: u64,
    answered: u64,
    /// Heads sent.
    heads: u64,
    over: bool,
    fence: u64,
    fenced: u64,
}

fn header(out: &mut Vec<u8>, len: usize, kind: u8, flags: u8, stream: u32) {
    let len = u32::try_from(len).unwrap_or(u32::MAX).to_be_bytes();
    out.extend_from_slice(len.get(1..).unwrap_or_default());
    out.extend_from_slice(&[kind, flags]);
    out.extend_from_slice(&stream.to_be_bytes());
}

fn number(bytes: &[u8]) -> Result<u32, Failure> {
    let bytes = bytes.get(..4).and_then(|b| b.try_into().ok());
    bytes
        .map(u32::from_be_bytes)
        .ok_or_else(|| "a frame is too short".to_owned())
}

impl H2 {
    pub fn new(script: &Script) -> Self {
        let mut control = Vec::new();
        // MAX_CONCURRENT_STREAMS and INITIAL_WINDOW_SIZE.
        header(&mut control, 12, SETTINGS, 0, 0);
        control.extend_from_slice(&[0, 3]);
        control.extend_from_slice(&1000u32.to_be_bytes());
        control.extend_from_slice(&[0, 4]);
        control.extend_from_slice(&script.window.to_be_bytes());
        header(&mut control, 4, WINDOW_UPDATE, 0, 0);
        control.extend_from_slice(&(CONNECTION_WINDOW - INITIAL_WINDOW).to_be_bytes());
        Self {
            input: Vec::new(),
            greeted: false,
            control,
            initial: i64::from(INITIAL_WINDOW),
            largest: PIECE,
            credit: i64::from(INITIAL_WINDOW),
            streams: BTreeMap::new(),
            turn: 0,
            block: None,
            consumed: 0,
            late: VecDeque::new(),
            resets: 0,
            answered: 0,
            heads: 0,
            over: false,
            fence: 0,
            fenced: 0,
        }
    }

    fn complete(&mut self, id: u32, shared: &Shared, counts: &mut Counts) {
        counts.requests += 1;
        counts.used = 1;
        let open = u64::try_from(self.streams.len()).unwrap_or(u64::MAX);
        counts.peak_open = counts.peak_open.max(open);
        let script = &shared.script;
        if let Closes::Unanswered(after) = script.closes
            && self.answered >= after
        {
            self.over = true;
            return;
        }
        let Some(stream) = self.streams.get_mut(&id) else {
            return;
        };
        let ends = if stream.get { script.ends } else { Ends::Whole };
        let round = if ends == script.ends {
            let Some(round) = shared.arrived() else {
                return;
            };
            round
        } else {
            0
        };
        if ends == Ends::Never {
            return;
        }
        stream.answer = Some(Answer {
            round,
            begun: false,
            at: 0,
            left: script.content.len() + u64::from(ends == Ends::Fault),
            ends,
        });
    }

    fn head(&mut self, id: u32, end: bool, shared: &Shared, counts: &mut Counts) -> Outcome {
        if end {
            if shared.script.upload.len() > 0 {
                return Err("upload ended at the request head".to_owned());
            }
            self.complete(id, shared, counts);
        } else if shared.script.send_continue {
            // Literal without indexing, static name 8 (:status), raw "100".
            let block = b"\x08\x03100";
            header(&mut self.control, block.len(), HEADERS, END_HEADERS, id);
            self.control.extend_from_slice(block);
        }
        Ok(())
    }

    fn frame(
        &mut self,
        kind: u8,
        flags: u8,
        id: u32,
        payload: &[u8],
        shared: &Shared,
        counts: &mut Counts,
    ) -> Outcome {
        match kind {
            HEADERS => {
                let skip =
                    usize::from(flags & PADDED != 0) + if flags & PRIORITY != 0 { 5 } else { 0 };
                let get = payload.get(skip) == Some(&METHOD_GET);
                self.streams.insert(
                    id,
                    Stream {
                        window: self.initial,
                        get,
                        received: 0,
                        consumed: 0,
                        answer: None,
                    },
                );
                let end = flags & END_STREAM != 0;
                if flags & END_HEADERS == 0 {
                    self.block = Some((id, end));
                } else {
                    self.head(id, end, shared, counts)?;
                }
            }
            CONTINUATION => {
                if flags & END_HEADERS != 0
                    && let Some((id, end)) = self.block.take()
                {
                    self.head(id, end, shared, counts)?;
                }
            }
            DATA => self.data(flags, id, payload, shared, counts)?,
            RST_STREAM => {
                counts.resets += 1;
                self.resets += 1;
                if let Some(stream) = self.streams.remove(&id)
                    && shared.script.late > 0
                {
                    counts.late_pending += u64::from(shared.script.late);
                    self.late.push_back(Late {
                        id,
                        window: stream.window,
                        left: shared.script.late,
                        born: self.resets,
                    });
                }
            }
            SETTINGS if flags & ACK == 0 => {
                counts.settings += 1;
                for setting in payload.as_chunks::<6>().0 {
                    let value = number(setting.get(2..).unwrap_or_default())?;
                    match setting {
                        [0, 4, ..] => {
                            let delta = i64::from(value) - self.initial;
                            self.initial = i64::from(value);
                            for stream in self.streams.values_mut() {
                                stream.window += delta;
                            }
                            counts.stream_window = u64::from(value);
                        }
                        [0, 5, ..] => {
                            self.largest = usize::try_from(value).unwrap_or(PIECE).min(PIECE);
                        }
                        _ => {}
                    }
                }
                if counts.stream_window == 0 {
                    counts.stream_window = u64::from(INITIAL_WINDOW);
                }
                header(&mut self.control, 0, SETTINGS, ACK, 0);
            }
            PING if flags & ACK == 0 => {
                counts.pings += 1;
                header(&mut self.control, 8, PING, ACK, 0);
                self.control.extend_from_slice(payload);
            }
            PING => {
                let fence = payload.try_into().map_or(0, u64::from_be_bytes);
                self.fenced = self.fenced.max(fence);
            }
            GOAWAY => {
                counts.goaways += 1;
                let code = number(payload.get(4..).unwrap_or_default())?;
                counts.goaways_error += u64::from(code != 0);
            }
            WINDOW_UPDATE => {
                let credit = number(payload)?;
                if id == 0 {
                    counts.updates_connection += 1;
                    self.credit += i64::from(credit);
                } else {
                    counts.updates_stream += 1;
                    counts.update_sizes.add(credit);
                    counts.updates_unit += u64::from(credit <= shared.script.unit);
                    if let Some(stream) = self.streams.get_mut(&id) {
                        stream.window += i64::from(credit);
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn data(
        &mut self,
        flags: u8,
        id: u32,
        payload: &[u8],
        shared: &Shared,
        counts: &mut Counts,
    ) -> Outcome {
        if flags & PADDED != 0 {
            return Err("the client pads its DATA".to_owned());
        }
        let n = u32::try_from(payload.len()).map_err(|e| e.to_string())?;
        counts.data_in += u64::from(n > 0);
        if n > 0 {
            counts.data_sizes.add(n);
        }
        counts.received += u64::from(n);
        let end = flags & END_STREAM != 0;
        // The connection's credit is no stream's concern, and never the reason
        // that an upload waits.
        self.consumed += n;
        if self.consumed >= CONNECTION_WINDOW / 2 {
            update(&mut self.control, 0, std::mem::take(&mut self.consumed));
        }
        let Some(stream) = self.streams.get_mut(&id) else {
            return Ok(());
        };
        shared.script.upload.check(stream.received, payload)?;
        stream.received += u64::from(n);
        stream.consumed += n;
        if end {
            if stream.received != shared.script.upload.len() {
                return Err(format!("an upload ended after {} bytes", stream.received));
            }
            self.complete(id, shared, counts);
        } else if stream.consumed > 0 && stream.consumed >= shared.script.window / 2 {
            update(&mut self.control, id, std::mem::take(&mut stream.consumed));
        }
        Ok(())
    }

    /// The next `DATA` frame of a stream that may send, after the one before.
    fn next(&self) -> Option<u32> {
        let ready = |(id, stream): (&u32, &Stream)| {
            let answer = stream.answer.as_ref()?;
            (answer.begun && answer.left > 0 && stream.window > 0).then_some(*id)
        };
        if self.credit <= 0 {
            return None;
        }
        let after = self.streams.range(self.turn + 1..).find_map(ready);
        after.or_else(|| self.streams.range(..=self.turn).find_map(ready))
    }

    fn send_late(&mut self, out: &mut Vec<u8>, lag: u64, counts: &mut Counts) {
        while let Some(late) = self.late.front_mut() {
            let bytes = i64::from(LATE_BYTES);
            if self.resets - late.born < lag || self.credit < bytes {
                return;
            }
            if late.window >= bytes && late.left > 0 {
                header(out, PIECE.min(1024), DATA, 0, late.id);
                out.extend_from_slice(&[b'l'; 1024]);
                self.credit -= bytes;
                late.window -= bytes;
                late.left -= 1;
                counts.late_sent += 1;
                counts.late_old += u64::from(self.resets - late.born >= RECORDS);
                counts.late_pending -= 1;
                continue;
            }
            counts.late_pending -= u64::from(late.left);
            self.late.pop_front();
        }
    }
}

fn update(out: &mut Vec<u8>, stream: u32, credit: u32) {
    header(out, 4, WINDOW_UPDATE, 0, stream);
    out.extend_from_slice(&credit.to_be_bytes());
}

fn reset(out: &mut Vec<u8>, stream: u32) {
    header(out, 4, RST_STREAM, 0, stream);
    // INTERNAL_ERROR
    out.extend_from_slice(&2u32.to_be_bytes());
}

impl Machine for H2 {
    fn feed(&mut self, bytes: &[u8], shared: &Shared, counts: &mut Counts) -> Outcome {
        self.input.extend_from_slice(bytes);
        let input = std::mem::take(&mut self.input);
        let mut rest = &input[..];
        if !self.greeted {
            let preface = straumr_http_core::H2_PREFACE;
            if rest.len() < preface.len() {
                self.input = input;
                return Ok(());
            }
            rest = rest
                .strip_prefix(preface)
                .ok_or("the client does not begin with the preface")?;
            self.greeted = true;
        }
        while let Some((head, behind)) = rest.split_first_chunk::<9>() {
            let [a, b, c, kind, flags, id @ ..] = *head;
            let len = usize::try_from(u32::from_be_bytes([0, a, b, c])).unwrap_or(usize::MAX);
            let Some((payload, next)) = behind.split_at_checked(len) else {
                break;
            };
            let id = u32::from_be_bytes(id) & (u32::MAX >> 1);
            self.frame(kind, flags, id, payload, shared, counts)?;
            rest = next;
        }
        self.input = rest.to_vec();
        Ok(())
    }

    fn fill(&mut self, out: &mut Vec<u8>, room: usize, shared: &Shared, counts: &mut Counts) {
        out.append(&mut self.control);
        if self.over {
            return;
        }
        let script = &shared.script;
        let round = shared.round();
        self.send_late(out, script.lag, counts);
        let waiting: Vec<u32> = self
            .streams
            .iter()
            .filter(|(_, s)| {
                s.answer
                    .as_ref()
                    .is_some_and(|a| !a.begun && a.round <= round)
            })
            .map(|(id, _)| *id)
            .collect();
        for id in waiting {
            let Some(stream) = self.streams.get_mut(&id) else {
                continue;
            };
            let Some(answer) = &mut stream.answer else {
                continue;
            };
            answer.begun = true;
            let bare = answer.left == 0;
            let block = shared.heads.get(self.heads);
            self.heads += 1;
            counts.block_bytes += block.len() as u64;
            let mut parts = block.chunks(self.largest).peekable();
            let mut kind = HEADERS;
            while let Some(part) = parts.next() {
                let mut flags = 0;
                if parts.peek().is_none() {
                    flags |= END_HEADERS;
                }
                if bare && kind == HEADERS {
                    flags |= END_STREAM;
                }
                header(out, part.len(), kind, flags, id);
                out.extend_from_slice(part);
                kind = CONTINUATION;
            }
            if bare {
                self.streams.remove(&id);
                self.answered += 1;
                counts.responses += 1;
            }
        }
        while out.len() < room
            && let Some(id) = self.next()
        {
            self.turn = id;
            let Some(stream) = self.streams.get_mut(&id) else {
                return;
            };
            let Some(answer) = &mut stream.answer else {
                return;
            };
            let allowed = stream.window.min(self.credit);
            let n = usize::try_from(allowed)
                .unwrap_or(0)
                .min(self.largest)
                .min(usize::try_from(answer.left).unwrap_or(usize::MAX));
            let mut piece = script.content.piece(answer.at, n);
            if piece.is_empty() {
                // What a file has no byte for.
                piece = b"x";
            }
            let n = piece.len() as u64;
            let last = n == answer.left;
            let whole = answer.ends == Ends::Whole;
            let flags = if last && whole { END_STREAM } else { 0 };
            header(out, piece.len(), DATA, flags, id);
            out.extend_from_slice(piece);
            let size = u32::try_from(piece.len()).unwrap_or(0);
            counts.sent += n;
            counts.data_out += 1;
            counts.data_out_small += u64::from(size < 4096);
            if script.upload.len() == 0 {
                counts.data_sizes.add(size);
            }
            answer.at += n;
            answer.left -= n;
            stream.window -= i64::from(size);
            self.credit -= i64::from(size);
            if last {
                match answer.ends {
                    // Only the client can end these.
                    Ends::Open | Ends::Fault | Ends::Never => {}
                    Ends::Reset => {
                        reset(out, id);
                        self.streams.remove(&id);
                    }
                    Ends::Whole => {
                        self.streams.remove(&id);
                    }
                }
                self.answered += 1;
                counts.responses += 1;
            }
        }
        if let Closes::Behind(after) = script.closes
            && self.answered >= after
        {
            self.over = true;
        }
    }

    fn over(&self) -> bool {
        self.over
    }

    fn fence(&mut self, n: u64) -> bool {
        // An answer to one sent before the preface would come all the same, but
        // there is nothing to wait for yet.
        if !self.greeted {
            return false;
        }
        if n > self.fence {
            self.fence = n;
            header(&mut self.control, 8, PING, 0, 0);
            self.control.extend_from_slice(&n.to_be_bytes());
        }
        true
    }

    fn fenced(&self) -> u64 {
        self.fenced
    }
}
