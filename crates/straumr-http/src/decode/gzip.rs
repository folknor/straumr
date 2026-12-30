//! The members of a gzip body: the envelope of RFC 1952 is read here, and the DEFLATE in it by
//! zlib-rs. It is called directly, since the decoder behind flate2 is chosen by whatever features
//! the other crates of a build turn on, and its default one takes a match that reaches back
//! before the first byte of a member.
//!
//! zlib-rs refuses a dynamic block that describes 31 or 32 distance codes, as zlib does. RFC 1951
//! (3.2.7) lets a block do so, though the last two can never be used.
use super::*;
use zlib_rs::{Inflate, InflateError, InflateFlush, Status};

pub(super) struct Gzip {
    input: BufReader<Reader>,
    envelope: Envelope,
    /// One for all members, so that a member costs no allocation.
    inflate: Inflate,
    /// The last call filled the output, so there can be more without any more input.
    more: bool,
    /// What went wrong behind bytes that had to be handed over first.
    failure: Option<io::Error>,
}

impl Gzip {
    pub(super) fn new(input: BufReader<Reader>) -> Self {
        Self {
            input,
            envelope: Envelope {
                part: Part::Fixed(0),
                flags: 0,
                sum: crc32fast::Hasher::new(),
                size: 0,
            },
            inflate: Inflate::new(false, 15),
            more: false,
            failure: None,
        }
    }
}

impl AsyncRead for Gzip {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let s = self.get_mut();
        if out.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if let Some(failure) = s.failure.take() {
            return Poll::Ready(Err(failure));
        }
        let corrupt = || fault(DecodeError::Corrupt(ContentCoding::Gzip));
        loop {
            let bytes = if s.more {
                s.input.buffer()
            } else {
                let bytes = ready!(Pin::new(&mut s.input).poll_fill_buf(cx))?;
                if bytes.is_empty() {
                    // Only between two members is that the end.
                    return Poll::Ready(match s.envelope.part {
                        Part::Fixed(0) => Ok(0),
                        _ => Err(fault(DecodeError::EndsEarly(ContentCoding::Gzip))),
                    });
                }
                bytes
            };
            if !matches!(s.envelope.part, Part::Data) {
                let mut read = 0;
                for &byte in bytes {
                    if matches!(s.envelope.part, Part::Data) {
                        break;
                    }
                    if !s.envelope.take(byte) {
                        return Poll::Ready(Err(corrupt()));
                    }
                    read += 1;
                }
                Pin::new(&mut s.input).consume(read);
                continue;
            }

            let before = (s.inflate.total_in(), s.inflate.total_out());
            let status = s.inflate.decompress(bytes, out, InflateFlush::NoFlush);
            let delta = |now: u64, before: u64| {
                usize::try_from(now - before).map_err(|_| super::local(Error::invariant()))
            };
            let read = delta(s.inflate.total_in(), before.0)?;
            let written = delta(s.inflate.total_out(), before.1)?;
            // Without input there need not be any progress: then there was no more.
            let stuck = read == 0 && written == 0 && !s.more;
            Pin::new(&mut s.input).consume(read);
            s.envelope.data(&out[..written]);
            s.more = written == out.len();
            let failure = match status {
                Ok(Status::StreamEnd) => {
                    s.envelope.part = Part::Trailer(0);
                    s.inflate.reset(false);
                    s.more = false;
                    None
                }
                Ok(_) => stuck.then(corrupt),
                Err(InflateError::DataError) => Some(corrupt()),
                Err(InflateError::MemError) => Some(super::local(Error::new(
                    crate::Reason::Local(crate::LocalKind::DecoderAllocation),
                ))),
                Err(_) => Some(super::local(Error::invariant())),
            };
            if written > 0 {
                s.failure = failure;
                return Poll::Ready(Ok(written));
            }
            if let Some(failure) = failure {
                return Poll::Ready(Err(failure));
            }
        }
    }
}

/// What the next byte of a member belongs to.
#[derive(Clone, Copy)]
enum Part {
    /// The ten bytes that every header has. Before the first of them no member has begun.
    Fixed(usize),
    /// With its first byte, if that is read.
    ExtraLength(Option<u8>),
    /// How much of it is left.
    Extra(u16),
    /// The name or the comment, up to a zero.
    Text,
    HeaderSum(usize),
    Data,
    /// The checksum and the length of the data.
    Trailer(usize),
}

struct Envelope {
    part: Part,
    /// Of the fields that are still to come.
    flags: u8,
    /// Of the header, and then of the data.
    sum: crc32fast::Hasher,
    /// Of the data, modulo 2^32.
    size: u32,
}

impl Envelope {
    fn data(&mut self, bytes: &[u8]) {
        self.sum.update(bytes);
        for part in bytes.chunks(1 << 30) {
            self.size = self
                .size
                .wrapping_add(u32::try_from(part.len()).unwrap_or_default());
        }
    }

    /// Whether the envelope can have this byte here.
    fn take(&mut self, byte: u8) -> bool {
        if !matches!(self.part, Part::HeaderSum(_) | Part::Trailer(_)) {
            self.sum.update(&[byte]);
        }
        self.part = match self.part {
            Part::Fixed(at) => {
                let right = match at {
                    0 => byte == 0x1f,
                    1 => byte == 0x8b,
                    2 => byte == 8,
                    3 => {
                        self.flags = byte;
                        byte & 0xe0 == 0
                    }
                    _ => true,
                };
                if !right {
                    return false;
                }
                if at < 9 {
                    Part::Fixed(at + 1)
                } else {
                    self.next()
                }
            }
            Part::ExtraLength(None) => Part::ExtraLength(Some(byte)),
            Part::ExtraLength(Some(low)) => match u16::from_le_bytes([low, byte]) {
                0 => self.next(),
                len => Part::Extra(len),
            },
            Part::Extra(left) if left > 1 => Part::Extra(left - 1),
            Part::Text if byte != 0 => Part::Text,
            Part::Extra(_) | Part::Text => self.next(),
            Part::HeaderSum(at) => {
                if self.sum.clone().finalize().to_le_bytes().get(at) != Some(&byte) {
                    return false;
                }
                if at == 0 {
                    Part::HeaderSum(1)
                } else {
                    self.next()
                }
            }
            Part::Trailer(at) => {
                let sum = self.sum.clone().finalize().to_le_bytes();
                let size = self.size.to_le_bytes();
                if sum.iter().chain(&size).nth(at) != Some(&byte) {
                    return false;
                }
                if at < 7 {
                    Part::Trailer(at + 1)
                } else {
                    self.sum.reset();
                    Part::Fixed(0)
                }
            }
            Part::Data => return false,
        };
        true
    }

    /// What comes behind a part of the header, in the order of RFC 1952.
    fn next(&mut self) -> Part {
        for (flag, part) in [
            (4, Part::ExtraLength(None)),
            (8, Part::Text),
            (16, Part::Text),
            (2, Part::HeaderSum(0)),
        ] {
            if self.flags & flag != 0 {
                self.flags &= !flag;
                return part;
            }
        }
        self.sum.reset();
        self.size = 0;
        Part::Data
    }
}
