//! The same pauses and observations for Rust readers and release peers.
use futures_lite::{
    AsyncRead, AsyncReadExt, Stream,
    future::{block_on, poll_once},
};
use std::{
    io::{self, Read, Write},
    sync::mpsc,
    task::Poll,
};
use straumr_server::BLOCK;
use straumr_test_wait::patience;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    Reader,
    Writer,
    Stream,
}

/// The source cannot continue until the decoder has seen the last piece.
pub struct Turns {
    turn: mpsc::Receiver<()>,
    given: usize,
    piece: Vec<u8>,
}
impl Read for Turns {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.given > 0 {
            self.turn
                // real-time: bound the wait for the decoder on the other thread.
                .recv_timeout(patience())
                .map_err(|_| io::Error::other("nobody saw it"))?;
        }
        self.given += 1;
        if self.given == 4 {
            return Ok(0);
        }
        buf[..self.piece.len()].copy_from_slice(&self.piece);
        Ok(self.piece.len())
    }
}
impl Turns {
    pub fn write(mut self, out: &mut dyn Write) -> io::Result<()> {
        let mut block = vec![0; BLOCK];
        loop {
            let n = self.read(&mut block)?;
            if n == 0 {
                return Ok(());
            }
            out.write_all(&block[..n])?;
            out.flush()?;
        }
    }

    pub fn chunks(mut self) -> impl Stream<Item = io::Result<Vec<u8>>> {
        futures_lite::stream::poll_fn(move |_| {
            if self.given > 0 && self.turn.try_recv().is_err() {
                return Poll::Pending;
            }
            self.given += 1;
            Poll::Ready((self.given < 4).then(|| Ok(self.piece.clone())))
        })
    }
}

pub fn progress<R: AsyncRead + Unpin>(
    coding: &str,
    encode: impl Fn(Source, Turns) -> R,
    prefix: impl Fn(&[u8], &[u8]) -> bool,
    complete: impl Fn(&[u8], &[u8]) -> bool,
) {
    for source in [Source::Reader, Source::Writer, Source::Stream] {
        for piece in [noise(5), noise(BLOCK)] {
            let what = format!("{coding}, {source:?}, {}", piece.len());
            let (seen, turn) = mpsc::channel();
            let mut reader = encode(
                source,
                Turns {
                    turn,
                    given: 0,
                    piece: piece.clone(),
                },
            );
            let (mut packed, mut block) = (Vec::new(), vec![0; BLOCK]);
            let mut whole = Vec::new();
            for _ in 0..3 {
                whole.extend_from_slice(&piece);
                while let Some(n) = block_on(poll_once(reader.read(&mut block))) {
                    let n = n.unwrap();
                    assert!(n > 0, "{what}");
                    packed.extend_from_slice(&block[..n]);
                }
                // A worker may still be writing. The stream was polled
                // directly above and has to have delivered everything.
                while !prefix(&packed, &whole) {
                    assert_ne!(source, Source::Stream, "{what}");
                    let n = block_on(reader.read(&mut block)).unwrap();
                    assert!(n > 0, "{what}");
                    packed.extend_from_slice(&block[..n]);
                }
                seen.send(()).unwrap();
            }
            block_on(reader.read_to_end(&mut packed)).unwrap();
            assert!(complete(&packed, &whole), "{what}");
        }
    }
}

pub fn noise(len: usize) -> Vec<u8> {
    let mut x = 0x2545_F491_u32;
    std::iter::repeat_with(|| {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        x.to_le_bytes()[1]
    })
    .take(len)
    .collect()
}
