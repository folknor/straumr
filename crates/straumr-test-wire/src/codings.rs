//! Whole-buffer readings of HTTP content codings.
pub mod inflate;
pub mod zstd;

use std::panic::{AssertUnwindSafe, catch_unwind};

const MAX_BYTES: usize = 1 << 20;
pub const MAX_WINDOW: u64 = 1 << 24;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Coding {
    Gzip,
    Br,
    Zstd,
}

/// How far a second reading got.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Verdict {
    Whole,
    /// It stops before its end. Nothing wrong was found by then, which does not say that it could
    /// go on in a sound way.
    Short,
    Bad,
    /// The client refuses something that the RFC of the coding allows, whatever comes behind it,
    /// which is not read, and need not be sound: see `inflate::Stop::Distances` and `zstd`. A
    /// seed reaches each of these by its name.
    Stricter(&'static str),
    Dictionary,
    Window(u64),
    /// More than the output limit. Nothing is known of the rest.
    Large,
    /// A block of zstd has literals that are not coded as RFC 8878 has it, and that mzstd, the
    /// client's decoder, can take all the same, as the C decoder does: see `zstd`. It was
    /// decided that the client leaves that to mzstd. So it may take them or refuse them, and what
    /// comes from there on is compared with nothing. The end of a run says how often, as
    /// "not compared".
    Disputed,
    /// The other decoder failed in itself.
    Unknown,
}

/// Bytes to put into a content so that its checksums hold.
pub type Patches = Vec<(usize, Vec<u8>)>;

/// The second reading. With `patches` a checksum that does not hold is written down there and
/// passes. Each is worked out from what the second reading decoded before it.
pub struct Reading<'a> {
    content: &'a [u8],
    limit: usize,
    at: usize,
    pub bytes: Vec<u8>,
    pub parts: usize,
    /// What the other decoder says is wrong, for whoever has to settle a disagreement.
    pub why: String,
    pub patches: Option<Patches>,
}

impl<'a> Reading<'a> {
    pub fn new(content: &'a [u8]) -> Self {
        Self {
            content,
            limit: MAX_BYTES,
            at: 0,
            bytes: Vec::new(),
            parts: 0,
            why: String::new(),
            patches: None,
        }
    }

    pub fn run(&mut self, coding: Coding) -> Verdict {
        // The client takes a body without any content for one that is empty.
        if self.content.is_empty() {
            return Verdict::Whole;
        }
        let end = match coding {
            Coding::Gzip => self.members(),
            // The others are our own. A panic there is for us to repair.
            Coding::Br => {
                catch_unwind(AssertUnwindSafe(|| self.brotli())).unwrap_or(Err(Verdict::Unknown))
            }
            Coding::Zstd => self.frames(),
        };
        end.err().unwrap_or(Verdict::Whole)
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], Verdict> {
        let part = self.content[self.at..].get(..n).ok_or(Verdict::Short)?;
        self.at += n;
        Ok(part)
    }
    fn number<const N: usize>(&mut self) -> Result<[u8; N], Verdict> {
        self.take(N)?.try_into().map_err(|_| Verdict::Unknown)
    }
    /// What comes next has to be `right`.
    fn checksum(&mut self, right: &[u8]) -> Result<(), Verdict> {
        let at = self.at;
        if self.take(right.len())? != right {
            let patches = self.patches.as_mut().ok_or(Verdict::Bad)?;
            patches.push((at, right.to_vec()));
        }
        Ok(())
    }
    fn give(&mut self, bytes: &[u8]) -> Result<(), Verdict> {
        self.bytes.extend_from_slice(bytes);
        if self.bytes.len() > self.limit {
            return Err(Verdict::Large);
        }
        Ok(())
    }

    /// RFC 1952.
    fn members(&mut self) -> Result<(), Verdict> {
        while self.at < self.content.len() {
            let (start, from) = (self.at, self.bytes.len());
            for right in [0x1f, 0x8b, 8] {
                if self.take(1)? != [right] {
                    return Err(Verdict::Bad);
                }
            }
            let flags = self.take(1)?[0];
            if flags & 0xe0 != 0 {
                return Err(Verdict::Bad);
            }
            let _time_and_system = self.take(6)?;
            if flags & 4 != 0 {
                let len = u16::from_le_bytes(self.number()?);
                let _extra = self.take(len.into())?;
            }
            for text in [8, 16] {
                while flags & text != 0 && self.take(1)? != [0] {}
            }
            if flags & 2 != 0 {
                let sum = crc32fast::hash(&self.content[start..self.at]);
                self.checksum(&sum.to_le_bytes()[..2])?;
            }
            self.inflate()?;
            let member = &self.bytes[from..];
            let len = u32::try_from(member.len()).map_err(|_| Verdict::Unknown)?;
            let sum = crc32fast::hash(member);
            self.checksum(&sum.to_le_bytes())?;
            self.checksum(&len.to_le_bytes())?;
            self.parts += 1;
        }
        Ok(())
    }

    /// One stream of DEFLATE.
    fn inflate(&mut self) -> Result<(), Verdict> {
        use inflate::Stop;
        let mut bits = inflate::Bits::new(&self.content[self.at..]);
        let end = inflate::stream(&mut bits, &mut self.bytes, self.limit);
        self.at += bits.bytes();
        end.map_err(|stop| match stop {
            Stop::Short => Verdict::Short,
            Stop::Large => Verdict::Large,
            Stop::Distances => Verdict::Stricter("too many distances"),
            Stop::Bad(why) => {
                self.why = why.into();
                Verdict::Bad
            }
        })
    }

    /// RFC 7932, with the windows that it has.
    fn brotli(&mut self) -> Result<(), Verdict> {
        use mbrotli::{DecodeOperation, DecoderConfig, DecoderStatus, Decompressor};
        let window = mbrotli::WindowLimit::standard(24).map_err(|_| Verdict::Unknown)?;
        let config = DecoderConfig::default().with_window_limit(window);
        let mut decoder = Decompressor::new(config).map_err(|_| Verdict::Unknown)?;
        let mut session = decoder
            .start(Default::default())
            .map_err(|_| Verdict::Unknown)?;
        let mut out = [0; 4096];
        loop {
            let rest = &self.content[self.at..];
            let step = session.process(rest, &mut out, DecodeOperation::Process);
            let step = step.map_err(|error| {
                self.why = format!("{error:?}");
                Verdict::Bad
            })?;
            self.at += step.consumed;
            self.give(&out[..step.produced])?;
            match step.status {
                DecoderStatus::Finished => break,
                DecoderStatus::NeedsInput if self.at == self.content.len() => {
                    return Err(Verdict::Short);
                }
                _ => {}
            }
        }
        self.parts += 1;
        // There is one stream, and nothing behind it.
        if self.at < self.content.len() {
            return Err(Verdict::Bad);
        }
        Ok(())
    }
}

/// Check a server encoder against known nonempty plaintext. A prefix must already
/// yield every byte supplied so far, even if the frame trailer is absent.
/// At EOF require a real member and a conclusive reading of the entire wire.
pub fn matches_output(coding: Coding, wire: &[u8], expected: &[u8], end: End) -> bool {
    if wire.is_empty() || expected.is_empty() {
        return false;
    }
    let mut reading = Reading::new(wire);
    reading.limit = expected.len();
    let verdict = reading.run(coding);
    reading.bytes == expected
        && match end {
            End::Prefix => matches!(verdict, Verdict::Short | Verdict::Whole),
            End::Complete => {
                verdict == Verdict::Whole && reading.parts > 0 && reading.at == wire.len()
            }
        }
}

#[derive(Clone, Copy, Debug)]
pub enum End {
    Prefix,
    Complete,
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn visible_plaintext_does_not_prove_completion() {
        // A stored DEFLATE block with CRC and size, and a raw zstd block
        // followed by an empty last block. Both give the byte before EOF.
        let gzip = b"\x1f\x8b\x08\0\0\0\0\0\0\xff\x01\x01\0\xfe\xffx\x83\x16\xdc\x8c\x01\0\0\0";
        let zstd = b"\x28\xb5\x2f\xfd\x20\x01\x08\0\0x\x01\0\0";
        for (coding, wire, trailer) in [
            (Coding::Gzip, gzip.as_slice(), 8),
            (Coding::Zstd, zstd.as_slice(), 3),
        ] {
            let prefix = &wire[..wire.len() - trailer];
            assert!(matches_output(coding, prefix, b"x", End::Prefix));
            assert!(!matches_output(coding, prefix, b"x", End::Complete));
            assert!(matches_output(coding, wire, b"x", End::Complete));
            let mut bad = wire.to_vec();
            bad[prefix.len()] ^= 6;
            for end in [End::Prefix, End::Complete] {
                assert!(!matches_output(coding, &bad, b"x", end));
                assert!(!matches_output(coding, wire, b"y", end));
                assert!(!matches_output(coding, &[], b"", end));
            }
        }
        // A dictionary request after a valid frame is inconclusive even when
        // the decoded bytes so far agree.
        let dictionary = [zstd.as_slice(), b"\x28\xb5\x2f\xfd\x21\x01\x01"].concat();
        assert!(!matches_output(
            Coding::Zstd,
            &dictionary,
            b"x",
            End::Prefix
        ));
        assert!(!matches_output(
            Coding::Zstd,
            &dictionary,
            b"x",
            End::Complete
        ));
    }
}
