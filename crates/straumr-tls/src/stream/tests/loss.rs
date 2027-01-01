//! What a blocking read does once output was lost, for a caller that ends its wait.
use super::*;
use straumr_host::stream::{AfterRead, after_read, read_past_loss, read_until_loss};

const LOST: Option<ErrorKind> = Some(ErrorKind::BrokenPipe);

/// What a read came to, and what it was told beside it. The kind is that of an error that is no news.
type Heard = (Result<Vec<u8>, Option<ErrorKind>>, Option<ErrorKind>);

fn heard((read, lost): (io::Result<Vec<u8>>, Option<io::Error>)) -> Heard {
    let read = read.map_err(|error| {
        let news = matches!(after_read(&error), AfterRead::NewsOfLoss);
        assert!(!news || error.kind() == ErrorKind::WouldBlock);
        (!news).then(|| error.kind())
    });
    (read, lost.map(|error| error.kind()))
}

fn read<S: Read + Write>(stream: &mut TlsStream<S>) -> io::Result<Vec<u8>> {
    let mut out = [0; 8];
    let n = stream.read(&mut out)?;
    Ok(out[..n].to_vec())
}

/// The caller has begun no limit yet, so the thread is not kept waiting. After the news it has.
#[test]
fn a_read_that_would_wait_after_a_loss_tells_of_it_first() {
    for written in [true, false] {
        let mut s = open(TLS13);
        hang_up(&mut s);
        if written {
            assert_eq!(s.write(b"x").unwrap(), 1);
        } else {
            // The read finds out as it answers.
            s.get_mut().peer.insist_on_key_update().unwrap();
            s.get_mut().collect();
        }
        s.get_mut().waited = [0; 2];
        assert_eq!(heard(read_until_loss(|| read(&mut s))), (Err(None), LOST));
        assert_eq!(s.get_ref().waited[0], 0, "{written}");
        for waits in 1..3 {
            let quiet = Err(Some(ErrorKind::WouldBlock));
            assert_eq!(heard(read_past_loss(|| read(&mut s))), (quiet, LOST));
            assert_eq!(s.get_ref().waited[0], waits);
        }
        s.get_mut().say(b"answer");
        let answer = Ok(b"answer".to_vec());
        assert_eq!(heard(read_past_loss(|| read(&mut s))), (answer, LOST));
        // Nobody else would end the wait.
        assert_eq!(kind(read(&mut s)), ErrorKind::BrokenPipe);
        assert_eq!(s.get_ref().waited[0], 2);
    }
}

/// What the peer has said is given, and the loss beside it.
#[test]
fn a_loss_takes_no_data_away() {
    let mut s = open(TLS13);
    s.get_mut().say(b"first");
    s.get_mut().peer.insist_on_key_update().unwrap();
    s.get_mut().collect();
    hang_up(&mut s);
    let first = Ok(b"first".to_vec());
    assert_eq!(heard(read_until_loss(|| read(&mut s))), (first, LOST));
    // Only the transport knows whether there is more, and it could wait.
    s.get_mut().say(b"second");
    assert_eq!(heard(read_until_loss(|| read(&mut s))), (Err(None), LOST));
    let second = Ok(b"second".to_vec());
    assert_eq!(heard(read_past_loss(|| read(&mut s))), (second, LOST));
}

/// Whoever sends in the middle of a read of their own hears of it there, whatever they have read.
#[test]
fn a_flush_that_fails_in_a_read_tells_of_the_loss() {
    let mut s = open(TLS13);
    s.get_mut().room = 0;
    assert_eq!(s.write(b"x").unwrap(), 1);
    hang_up(&mut s);
    let (flushed, lost) = read_until_loss(|| s.flush());
    assert_eq!(kind(flushed), ErrorKind::BrokenPipe);
    assert_eq!(lost.map(|error| error.kind()), LOST);
}

#[test]
fn how_the_peer_ends_decides_what_ends_a_wait_past_a_loss() {
    // The first two are no end, but a wait that finds nothing.
    for (end, expected) in endings().into_iter().skip(2) {
        let mut s = open(TLS13);
        hang_up(&mut s);
        assert_eq!(s.write(b"x").unwrap(), 1);
        end(s.get_mut());
        for _ in 0..2 {
            let (last, lost) = read_past_loss(|| read(&mut s));
            let last = last
                .map(|data| assert!(data.is_empty()))
                .map_err(|e| (e.kind(), Error::of(&e).is_some()));
            assert_eq!((last, lost.map(|e| e.kind())), (expected, LOST));
        }
    }
}

/// It can be that of another TLS than the caller thinks, and nothing is to be waited for.
#[test]
fn a_failure_of_tls_is_no_loss_for_a_blocking_read() {
    let mut s = open(TLS13);
    s.get_mut().say(b"data");
    let bad = [&[23, 3, 3, 0, 32][..], &[0; 32]].concat();
    s.get_mut().inbox.extend(bad);
    let data = Ok(b"data".to_vec());
    assert_eq!(heard(read_until_loss(|| read(&mut s))), (data, None));
    s.get_mut().waited = [0; 2];
    for _ in 0..2 {
        let bad = Err(Some(ErrorKind::InvalidData));
        assert_eq!(heard(read_until_loss(|| read(&mut s))), (bad, None));
    }
    assert_eq!(s.get_ref().waited, [0; 2]);
}

/// The stream below finds out, and the one above takes the news for no end of its input.
#[test]
fn the_news_of_a_loss_passes_through_a_stream_above() {
    let (client, server) = ends(TLS13, Arc::new(Silent));
    let mut below = open(TLS13);
    below.get_mut().above = Some(server);
    let mut stream = TlsStream::new(below, client).unwrap();
    assert_eq!(kind(read(&mut stream)), ErrorKind::WouldBlock);
    let below = stream.get_mut();
    below.get_mut().peer.insist_on_key_update().unwrap();
    below.get_mut().collect();
    hang_up(below);
    below.get_mut().waited = [0; 2];
    assert_eq!(
        heard(read_until_loss(|| read(&mut stream))),
        (Err(None), LOST)
    );
    assert_eq!(stream.get_ref().get_ref().waited[0], 0);
    let (typed, _) = read_until_loss(|| stream.try_read(&mut [0; 8]));
    let Attempt::Later { needs, reason } = typed else {
        panic!("{typed:?}")
    };
    assert_eq!(needs, Needs::Loss);
    assert!(matches!(after_read(&reason), AfterRead::NewsOfLoss));
    let quiet = Err(Some(ErrorKind::WouldBlock));
    assert_eq!(heard(read_past_loss(|| read(&mut stream))), (quiet, LOST));
    let pipe = stream.get_mut().get_mut();
    let above = pipe.above.as_mut().unwrap();
    above.send(b"answer").unwrap();
    let records = above.pop();
    pipe.say(&records);
    let answer = Ok(b"answer".to_vec());
    assert_eq!(heard(read_past_loss(|| read(&mut stream))), (answer, LOST));
}
