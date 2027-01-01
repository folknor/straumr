//! Frame layout for HTTP/2 peers in tests.
pub const DATA: u8 = 0;
pub const HEADERS: u8 = 1;
pub const RESET: u8 = 3;
pub const SETTINGS: u8 = 4;
pub const PING: u8 = 6;
pub const GOAWAY: u8 = 7;
pub const WINDOW: u8 = 8;
pub const CONTINUATION: u8 = 9;
pub const ACK: u8 = 1;
pub const END_STREAM: u8 = 1;
pub const END_HEADERS: u8 = 4;
pub const PADDED: u8 = 8;
pub const PRIORITY: u8 = 0x20;

pub struct Frame<'a> {
    pub kind: u8,
    pub flags: u8,
    pub stream: u32,
    pub payload: &'a [u8],
    /// With its header.
    pub len: usize,
}

/// The frame at the start of the bytes, if all of it is there.
pub fn frame(bytes: &[u8]) -> Option<Frame<'_>> {
    let (&[a, b, c, kind, flags, s1, s2, s3, s4], rest) = bytes.split_first_chunk::<9>()?;
    let size = usize::try_from(u32::from_be_bytes([0, a, b, c])).expect("24 bits");
    Some(Frame {
        kind,
        flags,
        stream: u32::from_be_bytes([s1, s2, s3, s4]) & (u32::MAX >> 1),
        payload: rest.get(..size)?,
        len: 9 + size,
    })
}

pub fn number(bytes: &[u8]) -> Option<u32> {
    Some(u32::from_be_bytes(*bytes.first_chunk()?))
}

impl<'a> Frame<'a> {
    /// The payload without its padding and the priority. None if they do not fit.
    pub fn content(&self) -> Option<&'a [u8]> {
        let mut content = self.payload;
        if self.flags & PADDED != 0 {
            let (&pad, rest) = content.split_first()?;
            content = &rest[..rest.len().checked_sub(usize::from(pad))?];
        }
        if self.kind == HEADERS && self.flags & PRIORITY != 0 {
            content = content.get(5..)?;
        }
        Some(content)
    }
    pub fn settings(&self) -> impl Iterator<Item = (u16, u32)> + use<'a> {
        let (settings, _) = self.payload.as_chunks();
        settings.iter().map(|&[a, b, c, d, e, f]| {
            let id = u16::from_be_bytes([a, b]);
            (id, u32::from_be_bytes([c, d, e, f]))
        })
    }
}

const fn length(size: usize) -> [u8; 3] {
    assert!(size <= 0xff_ffff);
    let bytes = size.to_be_bytes();
    let last = bytes.len() - 1;
    [bytes[last - 2], bytes[last - 1], bytes[last]]
}

/// Encode only the fixed header. Bench peers validate responses independently
/// and the fuzzer assigns byte ownership partway through the header.
#[inline]
pub const fn header(size: usize, kind: u8, flags: u8, stream: u32) -> [u8; 9] {
    let [a, b, c] = length(size);
    let [s1, s2, s3, s4] = stream.to_be_bytes();
    [a, b, c, kind, flags, s1, s2, s3, s4]
}

/// A frame with its header.
pub fn built(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let head = header(payload.len(), kind, flags, stream);
    let mut frame = Vec::with_capacity(head.len() + payload.len());
    frame.extend(head);
    frame.extend_from_slice(payload);
    frame
}

pub fn resize(frame: &mut [u8], size: usize) {
    frame[..3].copy_from_slice(&length(size));
}

/// The frames of an input, for whoever changes them. What is left at the end is one more, made
/// whole.
pub fn frames(mut input: &[u8]) -> Vec<Vec<u8>> {
    let mut all = Vec::new();
    while let Some(frame) = frame(input) {
        let (this, rest) = input.split_at(frame.len);
        all.push(this.to_vec());
        input = rest;
    }
    if let Some((header, rest)) = input.split_first_chunk::<9>() {
        let mut last = header.to_vec();
        resize(&mut last, rest.len());
        last.extend_from_slice(rest);
        all.push(last);
    }
    all
}

/// Stream, flags of the opening HEADERS frame and decoded fields.
pub type Section = (u32, u8, Vec<crate::hpack::Field>);

/// Field sections in the order of the connection, each of them one block.
#[derive(Default)]
pub struct Sections {
    decoder: crate::hpack::Reader,
    /// The stream, the flags of its first frame, and the block as far as it goes.
    open: Option<(u32, u8, Vec<u8>)>,
}
impl Sections {
    pub fn pending(&self) -> bool {
        self.open.is_some()
    }
    /// None if this ends the connection, or says no more that can be relied on. Otherwise the
    /// section that is whole with this frame.
    pub fn take(&mut self, frame: &Frame<'_>) -> Option<Option<Section>> {
        match (&mut self.open, frame.kind) {
            (None, HEADERS) => {
                let block = frame.content()?.to_vec();
                self.open = Some((frame.stream, frame.flags, block));
            }
            (Some((stream, _, block)), CONTINUATION) if *stream == frame.stream => {
                block.extend_from_slice(frame.payload);
            }
            (None, kind) if kind != CONTINUATION => return Some(None),
            _ => return None,
        }
        if frame.flags & END_HEADERS == 0 {
            return Some(None);
        }
        let (stream, flags, block) = self.open.take()?;
        let fields = self.decoder.read(&block, 1 << 24)?;
        Some(Some((stream, flags, fields)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_keeps_all_three_length_bytes_and_the_raw_stream() {
        assert_eq!(
            header(0x123456, HEADERS, END_HEADERS, 0x89abcdef),
            [0x12, 0x34, 0x56, 1, 4, 0x89, 0xab, 0xcd, 0xef]
        );
        assert_eq!(&header(0xff_ffff, 0, 0, 0)[..3], &[255; 3]);
        assert!(std::panic::catch_unwind(|| header(0x100_0000, 0, 0, 0)).is_err());
    }
}
