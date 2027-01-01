//! Bytes that are all there and are read piece by piece.

/// Given out from front to back. How far that has come is moved by [`take`](Self::take)
/// alone, and so never past the end, where a read would take it for the end of a body.
#[derive(Default)]
pub(super) struct Held {
    bytes: Vec<u8>,
    at: usize,
}
impl Held {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self { bytes, at: 0 }
    }
    /// Zero once all is given out, or if there is no room in `out`.
    pub fn take(&mut self, out: &mut [u8]) -> usize {
        let rest = &self.bytes[self.at..];
        let n = rest.len().min(out.len());
        out[..n].copy_from_slice(&rest[..n]);
        self.at += n;
        n
    }
    /// The buffer, to be filled again once all of it is given out.
    pub fn recycle(self) -> Vec<u8> {
        assert_eq!(self.at, self.bytes.len(), "bytes that nobody has read");
        let mut bytes = self.bytes;
        bytes.clear();
        bytes
    }
}

#[test]
fn it_gives_out_each_byte_once_and_then_its_buffer() {
    let mut held = Held::new(b"abcde".to_vec());
    let mut out = [0; 3];
    assert_eq!(held.take(&mut []), 0);
    assert_eq!((held.take(&mut out), &out), (3, b"abc"));
    assert_eq!((held.take(&mut out), &out[..2]), (2, &b"de"[..]));
    assert_eq!(held.take(&mut out), 0);
    let spent = held.recycle();
    assert!(spent.is_empty() && spent.capacity() >= 5);
    assert_eq!(Held::default().take(&mut out), 0);
}
