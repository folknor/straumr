//! The peer's HTTP/1.1: one request after the other, with or without a body.

use super::content::PIECE;
use super::peer::{Closes, Ends, Machine, Shared};
use super::stats::Counts;
use crate::common::{Failure, Outcome};

/// What the bytes to come are.
enum Expect {
    Head,
    /// A body with a content-length.
    Length(u64),
    ChunkSize,
    /// What is left of a chunk, its line end included.
    Chunk(u64),
    /// The line behind the last chunk.
    LastLine,
}

struct Answer {
    open: bool,
    round: u64,
    begun: bool,
    at: u64,
    left: u64,
}

pub struct H1 {
    input: Vec<u8>,
    expect: Expect,
    received: u64,
    answer: Option<Answer>,
    interim: bool,
    answered: u64,
    /// The request at hand is a `GET`.
    get: bool,
    over: bool,
}

impl H1 {
    pub fn new() -> Self {
        Self {
            input: Vec::new(),
            expect: Expect::Head,
            received: 0,
            answer: None,
            interim: false,
            answered: 0,
            get: false,
            over: false,
        }
    }

    fn complete(&mut self, shared: &Shared, counts: &mut Counts) -> Outcome {
        if self.answer.is_some() {
            return Err("a request before the last one was answered"
                .to_owned()
                .into());
        }
        self.whole(shared)?;
        self.expect = Expect::Head;
        counts.requests += 1;
        counts.used = 1;
        counts.peak_open = counts.peak_open.max(1);
        if let Closes::Unanswered(after) = shared.script.closes
            && self.answered >= after
        {
            self.over = true;
            return Ok(());
        }
        let Some(round) = shared.arrived() else {
            return Ok(());
        };
        self.answer = Some(Answer {
            open: self.get && shared.script.ends == Ends::Open,
            round,
            begun: false,
            at: 0,
            left: shared.script.content.len(),
        });
        Ok(())
    }

    fn body(&mut self, bytes: &[u8], shared: &Shared, counts: &mut Counts) -> Outcome {
        shared.script.upload.check(self.received, bytes)?;
        self.received += bytes.len() as u64;
        counts.received += bytes.len() as u64;
        Ok(())
    }

    fn whole(&self, shared: &Shared) -> Outcome {
        if self.received == shared.script.upload.len() {
            Ok(())
        } else {
            Err(format!("an upload ended after {} bytes", self.received).into())
        }
    }

    /// Takes one part of the input. Returns how much, 0 for more to come first.
    fn part(
        &mut self,
        rest: &[u8],
        shared: &Shared,
        counts: &mut Counts,
    ) -> Result<usize, Failure> {
        match self.expect {
            Expect::Head => {
                let Some(end) = find(rest, b"\r\n\r\n") else {
                    return Ok(0);
                };
                let head = rest.get(..end).unwrap_or_default().to_ascii_lowercase();
                let head = String::from_utf8(head).map_err(|e| e.to_string())?;
                self.received = 0;
                self.get = head.starts_with("get ");
                let field = |name: &str| {
                    head.lines()
                        .find_map(|line| line.strip_prefix(name)?.strip_prefix(':'))
                        .map(str::trim)
                };
                if shared.script.send_continue {
                    if field("expect") != Some("100-continue") {
                        return Err("missing Expect: 100-continue".to_owned().into());
                    }
                    self.interim = true;
                }
                use straumr_bench::wire::{Fields, Framing};
                let mut fields = Fields::default();
                for line in head.split("\r\n").skip(1) {
                    fields.add(line.as_bytes())?;
                }
                match fields.get() {
                    Some(Framing::Chunked) => self.expect = Expect::ChunkSize,
                    None | Some(Framing::Length(0)) => self.complete(shared, counts)?,
                    Some(Framing::Length(n)) => self.expect = Expect::Length(n as u64),
                }
                Ok(end + 4)
            }
            Expect::Length(left) => {
                let n = take(rest, left);
                self.body(rest.get(..n).unwrap_or_default(), shared, counts)?;
                counts.data_in += 1;
                self.expect = Expect::Length(left - n as u64);
                if left == n as u64 {
                    self.complete(shared, counts)?;
                }
                Ok(n)
            }
            Expect::ChunkSize => {
                let Some(end) = find(rest, b"\r\n") else {
                    return Ok(0);
                };
                let line = std::str::from_utf8(rest.get(..end).unwrap_or_default())
                    .map_err(|e| e.to_string())?;
                let n = u64::from_str_radix(line, 16).map_err(|e| format!("a chunk: {e}"))?;
                self.expect = if n == 0 {
                    Expect::LastLine
                } else {
                    counts.data_in += 1;
                    Expect::Chunk(n + 2)
                };
                Ok(end + 2)
            }
            Expect::Chunk(left) => {
                let n = take(rest, left);
                let content = take(rest, left.saturating_sub(2));
                self.body(rest.get(..content).unwrap_or_default(), shared, counts)?;
                let left = left - n as u64;
                self.expect = if left == 0 {
                    Expect::ChunkSize
                } else {
                    Expect::Chunk(left)
                };
                Ok(n)
            }
            Expect::LastLine => {
                if rest.len() < 2 {
                    return Ok(0);
                }
                self.complete(shared, counts)?;
                Ok(2)
            }
        }
    }
}

fn find(bytes: &[u8], what: &[u8]) -> Option<usize> {
    bytes.windows(what.len()).position(|w| w == what)
}

fn take(bytes: &[u8], left: u64) -> usize {
    bytes.len().min(usize::try_from(left).unwrap_or(usize::MAX))
}

impl Machine for H1 {
    fn feed(&mut self, bytes: &[u8], shared: &Shared, counts: &mut Counts) -> Outcome {
        self.input.extend_from_slice(bytes);
        let input = std::mem::take(&mut self.input);
        let mut rest = &input[..];
        while !rest.is_empty() && !self.over {
            let n = self.part(rest, shared, counts)?;
            if n == 0 {
                break;
            }
            rest = rest.get(n..).unwrap_or_default();
        }
        self.input = rest.to_vec();
        Ok(())
    }

    fn fill(&mut self, out: &mut Vec<u8>, room: usize, shared: &Shared, counts: &mut Counts) {
        if std::mem::take(&mut self.interim) {
            out.extend_from_slice(b"HTTP/1.1 100 Continue\r\n\r\n");
        }
        let script = &shared.script;
        let round = shared.round();
        let Some(answer) = self.answer.as_mut().filter(|a| a.round <= round) else {
            return;
        };
        if !answer.begun {
            answer.begun = true;
            let head = if answer.open {
                shared.heads.open()
            } else {
                shared.heads.get(self.answered)
            };
            counts.block_bytes += head.len() as u64;
            out.extend_from_slice(head);
        }
        while answer.left > 0 && out.len() < room {
            let n = usize::try_from(answer.left).unwrap_or(PIECE);
            let piece = script.content.piece(answer.at, n);
            if script.unsized_body {
                out.extend_from_slice(format!("{:x}\r\n", piece.len()).as_bytes());
            }
            out.extend_from_slice(piece);
            if script.unsized_body {
                out.extend_from_slice(b"\r\n");
            }
            let n = piece.len() as u64;
            answer.at += n;
            answer.left -= n;
            counts.sent += n;
            counts.data_out += 1;
        }
        if answer.left > 0 {
            return;
        }
        if script.unsized_body {
            out.extend_from_slice(b"0\r\n\r\n");
        }
        counts.responses += 1;
        self.answered += 1;
        if answer.open {
            // The connection can take no more.
            answer.round = u64::MAX;
            return;
        }
        self.answer = None;
        if let Closes::Behind(after) = script.closes
            && self.answered >= after
        {
            self.over = true;
        }
    }

    fn over(&self) -> bool {
        self.over
    }

    fn fence(&mut self, _: u64) -> bool {
        false
    }

    fn fenced(&self) -> u64 {
        0
    }
}
