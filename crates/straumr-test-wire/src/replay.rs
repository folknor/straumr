//! Strict, ordered replay of one duplex stream. Only the live tool writes recordings.
//! Call [Replay::finish] after asserting the protocol result, even after an expected error.

use std::collections::VecDeque;
use std::io::{self, Error, ErrorKind, Read, Write};

pub const MAGIC: &[u8] = b"straumr-wire\x01";

/// Public test inputs. Name the generator and seed, clock origin and advances,
/// signer fixture and nonce source. Use "none" for an unused input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Inputs<'a> {
    pub case: &'a str,
    pub entropy: &'a str,
    pub clock: &'a str,
    pub signer: &'a str,
}

impl<'a> Inputs<'a> {
    pub fn fields(self) -> [&'a str; 4] {
        [self.case, self.entropy, self.clock, self.signer]
    }
}

pub struct Peer<'a> {
    pub version: &'a str,
    /// Program first. Empty arguments and spaces survive as supplied.
    pub argv: Vec<&'a str>,
}

#[must_use = "finish the replay to detect a short exchange"]
pub struct Replay<'a> {
    pub peer: Peer<'a>,
    pending: VecDeque<(u8, &'a [u8])>,
    offset: usize,
    failed: Option<String>,
    eof: bool,
}

fn invalid() -> Error {
    Error::new(ErrorKind::InvalidData, "invalid wire recording")
}

fn take<'a>(src: &mut &'a [u8], n: usize) -> io::Result<&'a [u8]> {
    let (bytes, rest) = src.split_at_checked(n).ok_or_else(invalid)?;
    *src = rest;
    Ok(bytes)
}

fn number(src: &mut &[u8]) -> io::Result<usize> {
    let n = u32::from_be_bytes(take(src, 4)?.try_into().map_err(|_| invalid())?);
    usize::try_from(n).map_err(|_| invalid())
}

fn field<'a>(src: &mut &'a [u8]) -> io::Result<&'a [u8]> {
    let n = number(src)?;
    take(src, n)
}

fn string<'a>(src: &mut &'a [u8]) -> io::Result<&'a str> {
    str::from_utf8(field(src)?).map_err(|_| invalid())
}

impl<'a> Replay<'a> {
    pub fn open(bytes: &'a [u8], expected: Inputs<'_>) -> io::Result<Self> {
        let (mut src, checksum) = bytes
            .split_at_checked(bytes.len().saturating_sub(4))
            .ok_or_else(invalid)?;
        if crc32fast::hash(src).to_be_bytes() != checksum || take(&mut src, MAGIC.len())? != MAGIC {
            return Err(invalid());
        }
        for value in expected.fields() {
            if value.trim().is_empty() || string(&mut src)? != value {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    "wire case or deterministic inputs differ",
                ));
            }
        }
        let version = string(&mut src)?;
        let mut argv = Vec::new();
        for _ in 0..number(&mut src)? {
            argv.push(string(&mut src)?);
        }
        if version.trim().is_empty() || argv.first().is_none_or(|s| s.trim().is_empty()) {
            return Err(invalid());
        }
        let mut pending = VecDeque::new();
        let mut closed = false;
        loop {
            let tag = take(&mut src, 1)?[0];
            match tag {
                b'.' if src.is_empty() && !pending.is_empty() => break,
                b'!' if !closed => {
                    closed = true;
                    pending.push_back((tag, &[][..]));
                }
                b'>' | b'<' if tag == b'>' || !closed => {
                    let data = field(&mut src)?;
                    if data.is_empty() {
                        return Err(invalid());
                    }
                    pending.push_back((tag, data));
                }
                _ => return Err(invalid()),
            }
        }
        Ok(Self {
            peer: Peer { version, argv },
            pending,
            offset: 0,
            failed: None,
            eof: false,
        })
    }

    fn check(&self) -> io::Result<()> {
        match &self.failed {
            Some(why) => Err(Error::new(ErrorKind::InvalidData, why.clone())),
            None => Ok(()),
        }
    }

    fn fail(&mut self, why: &str) -> io::Result<usize> {
        let message = format!("wire byte {}: {why}", self.offset);
        self.failed = Some(message.clone());
        Err(Error::new(ErrorKind::InvalidData, message))
    }

    pub fn finish(self) -> io::Result<()> {
        self.check()?;
        if !self.pending.is_empty() {
            return Err(Error::new(
                ErrorKind::UnexpectedEof,
                format!("exchange stopped at wire byte {}", self.offset),
            ));
        }
        Ok(())
    }
}

impl Read for Replay<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.check()?;
        if buf.is_empty() || self.eof {
            return Ok(0);
        }
        match self.pending.front_mut() {
            Some((b'<', bytes)) => {
                let n = bytes.read(buf)?;
                self.offset += n;
                if bytes.is_empty() {
                    self.pending.pop_front();
                }
                Ok(n)
            }
            Some((b'!', _)) => {
                self.pending.pop_front();
                self.eof = true;
                Ok(0)
            }
            Some(_) => Err(ErrorKind::WouldBlock.into()),
            None => self.fail("unrecorded read"),
        }
    }
}

impl Write for Replay<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.check()?;
        if buf.is_empty() {
            return Ok(0);
        }
        let Some((b'>', bytes)) = self.pending.front_mut() else {
            return self.fail("unexpected output");
        };
        let n = buf.len().min(bytes.len());
        if let Some(i) = bytes.iter().zip(buf).position(|(a, b)| a != b) {
            self.offset += i;
            return self.fail("output differs");
        }
        self.offset += n;
        *bytes = &bytes[n..];
        if bytes.is_empty() {
            self.pending.pop_front();
        }
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.check()
    }
}
