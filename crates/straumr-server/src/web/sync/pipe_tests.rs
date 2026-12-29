use super::*;
use crate::{FinalStatus, Response};
use futures_lite::AsyncReadExt;
use std::{sync::mpsc, time::Duration};
use straumr_test_support::watched;

#[test]
fn guide_worker_limits() {
    assert_eq!(Permits::default().limit.load(Ordering::Relaxed), 256);
    let shared = Workers::shared();
    assert_eq!(shared.permits.limit.load(Ordering::Relaxed), 256);
    assert!(Arc::ptr_eq(&shared.permits, &Workers::shared().permits));
}

/// The ends of a pipe that nobody runs a job for.
fn bare(joins: Option<Owed>) -> (PipeWriter, Piped) {
    let (_, end) = async_channel::bounded(1);
    ends(joins, Reading::new(None), end)
}
fn next(reader: &mut Piped) -> Vec<u8> {
    let mut out = vec![0; 2 * BLOCK];
    let n = block_on(reader.read(&mut out)).unwrap();
    out.truncate(n);
    out
}

/// Those behind the first find it still there. Joined, they would be held
/// back together with the last byte, or refused together.
#[test]
fn pieces_join_short_of_the_end_of_a_body() {
    for (joins, length, joined) in [
        (true, None, true),
        (true, Some(5), true),
        (true, Some(4), false),
        (true, Some(3), false),
        (true, Some(0), false),
        (false, None, false),
    ] {
        let (mut writer, mut reader) = bare(joins.then(|| Owed::new(length)));
        writer.write_all(b"ab").unwrap();
        writer.flush().unwrap();
        writer.write_all(b"cd").unwrap();
        assert_eq!(writer.join(), joined, "{joins} {length:?}");
        if joined {
            assert_eq!(next(&mut reader), b"abcd");
        } else {
            assert_eq!(next(&mut reader), b"ab");
            writer.publish().unwrap();
            assert_eq!(next(&mut reader), b"cd");
        }
    }
    // Those that have joined count as well.
    let (mut writer, mut reader) = bare(Some(Owed::new(Some(3))));
    for (piece, left) in [(b"A", 2), (b"B", 1)] {
        writer.write_all(piece).unwrap();
        writer.flush().unwrap();
        assert_eq!(writer.joins, Some(Owed::new(Some(left))));
    }
    writer.write_all(b"C").unwrap();
    assert!(!writer.join());
    assert_eq!(next(&mut reader), b"AB");
    // Nor does anything join a piece that was too much.
    let (mut writer, mut reader) = bare(Some(Owed::new(Some(3))));
    writer.write_all(b"ABCD").unwrap();
    writer.flush().unwrap();
    writer.write_all(b"E").unwrap();
    assert!(!writer.join());
    assert_eq!(next(&mut reader), b"ABCD");
}

/// A worker is ahead by a block and what does not fit into it, and what
/// has gathered comes at once.
#[test]
fn small_pieces_gather_while_nobody_takes_them() {
    const PIECE: usize = 64;
    struct Pieces(mpsc::Sender<()>);
    impl io::Read for Pieces {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let _counted = self.0.send(());
            buf[..PIECE].fill(b'x');
            Ok(PIECE)
        }
    }
    let (tx, asked) = mpsc::channel();
    let reply = Reply::reader(Response::new(FinalStatus::OK), None, Pieces(tx));
    let mut reader = reply.into_reader().unwrap();
    for _ in 0..=BLOCK / PIECE {
        asked
            .recv_timeout(straumr_test_support::patience())
            .unwrap();
    }
    // Nobody has taken it, so there is no room for the last one.
    // real-time: nothing tells that the worker waits for some.
    let more = asked.recv_timeout(Duration::from_millis(20));
    assert_eq!(more, Err(mpsc::RecvTimeoutError::Timeout));
    let mut out = vec![0; 2 * BLOCK];
    assert_eq!(block_on(reader.read(&mut out)).unwrap(), BLOCK);
}

/// Its last block outlives it, and what comes after that is how it ended.
#[test]
fn a_worker_that_is_done_waits_for_nobody() {
    for case in 0..3 {
        let (tx, end) = async_channel::bounded(1);
        let (out, mut reader) = ends(None, Reading::new(None), end);
        let permit = Arc::new(Permits::new(1)).permit().unwrap();
        let worker = std::thread::spawn(move || {
            let owing = Whose::default().owing();
            perform(tx, permit, owing, Phase::Response, out, |out| {
                out.write_all(b"last")?;
                out.flush()?;
                match case {
                    0 => Ok(()),
                    1 => Err(io::ErrorKind::InvalidData.into()),
                    _ => std::panic::panic_any("test producer panic"),
                }
            });
        });
        assert_eq!(worker.join().is_err(), case == 2);
        assert!(reader.free.is_closed());
        assert_eq!(next(&mut reader), b"last");
        let end = catch_unwind(AssertUnwindSafe(|| block_on(reader.read(&mut [0]))));
        match (case, end) {
            (0, Ok(end)) => assert_eq!(end.unwrap(), 0),
            (1, Ok(end)) => assert_eq!(end.unwrap_err().kind(), io::ErrorKind::InvalidData),
            (2, Err(payload)) => {
                assert_eq!(payload.downcast_ref(), Some(&"test producer panic"));
            }
            (_, end) => panic!("{case}: {:?}", end.is_ok()),
        }
    }
}

/// Whether it waits for room by then or only gets there later.
#[test]
fn a_worker_that_waits_for_room_hears_that_its_reader_is_gone() {
    for pause in [0, 20] {
        let (mut writer, reader) = bare(None);
        let (tx, ended) = mpsc::channel();
        let (full, seen) = mpsc::channel();
        std::thread::spawn(move || {
            writer.write_all(b"x").unwrap();
            writer.flush().unwrap();
            writer.write_all(b"x").unwrap();
            full.send(()).unwrap();
            tx.send(writer.flush().map_err(|e| e.kind())).unwrap();
        });
        seen.recv().unwrap();
        // real-time: two orders of a race, both of them right.
        std::thread::sleep(Duration::from_millis(pause));
        drop(reader);
        let ended = ended
            .recv_timeout(straumr_test_support::patience())
            .unwrap();
        assert_eq!(ended, Err(io::ErrorKind::BrokenPipe));
    }
}

/// There is room, in the pipe or in the block that nobody will take.
#[test]
fn room_is_no_sign_of_a_reader() {
    for before in [0, 1] {
        let (mut writer, reader) = bare(Some(Owed::new(None)));
        for _ in 0..before {
            writer.write_all(b"x").unwrap();
            writer.flush().unwrap();
        }
        drop(reader);
        writer.write_all(b"x").unwrap();
        let gone = writer.flush().unwrap_err();
        assert_eq!(gone.kind(), io::ErrorKind::BrokenPipe, "{before}");
    }
}

/// Whoever comes first at each turn, no byte is lost, doubled or moved.
#[test]
fn a_pipe_keeps_every_byte_in_its_place() {
    const LENGTH: usize = 1 << 20;
    struct Count(usize);
    impl io::Read for Count {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            // Of many sizes, up to all there is room for.
            let n = (self.0 % 977 * 31 + 1).min(LENGTH - self.0).min(buf.len());
            for byte in &mut buf[..n] {
                *byte = u8::try_from(self.0 % 251).map_err(io::Error::other)?;
                self.0 += 1;
            }
            Ok(n)
        }
    }
    for length in [None, Some(LENGTH as u64)] {
        let reply = Reply::reader(Response::new(FinalStatus::OK), length, Count(0));
        let mut reader = reply.into_reader().unwrap();
        // It is a megabyte in small pieces, in a build that checks everything.
        let out = watched(2 * straumr_test_support::patience(), move || {
            let mut out = Vec::new();
            block_on(reader.read_to_end(&mut out)).unwrap();
            out
        });
        assert_eq!(out.len(), LENGTH);
        assert!(
            out.iter()
                .enumerate()
                .all(|(i, b)| i % 251 == usize::from(*b))
        );
    }
}
