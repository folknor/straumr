//! Observe initialized bytes at release on this test thread only.
use crate::{
    ClientConn, ClientEvent, FieldSpan, Limits, OwnedRequestHead, Parsed, Request, Response,
    ServerConn, ServerEvent, parse_request_head,
};
use std::cell::RefCell;

thread_local! {
    static RELEASES: RefCell<Option<Vec<Vec<u8>>>>=const {RefCell::new(None)};
}

pub(crate) fn inspect(bytes: &[u8]) {
    RELEASES.with_borrow_mut(|slot| {
        if let Some(releases) = slot {
            releases.push(bytes.to_vec());
        }
    });
}

fn released(exchange: impl FnOnce()) -> Vec<Vec<u8>> {
    RELEASES.set(Some(Vec::new()));
    exchange();
    RELEASES.take().unwrap()
}

fn check_growth(marker: &[u8], exchange: impl Fn(bool)) {
    for wipe in [true, false] {
        let blocks = released(|| exchange(wipe));
        // The first allocation grows while the marker is still pinned.
        // The last one is dropped when the exchange ends.
        assert_eq!(blocks.len(), 2);
        assert_eq!(blocks[0].len(), 4096);
        assert!(blocks[1].len() > blocks[0].len());
        for block in blocks {
            assert_eq!(block.windows(marker.len()).any(|w| w == marker), !wipe);
        }
    }
}

/// A head of about 6 KiB: past the first 4 KiB allocation, so the buffer
/// grows while it is read.
fn big_head(start: &[u8], marker: &[u8]) -> Vec<u8> {
    let mut head = Vec::with_capacity(8 * 1024);
    head.extend_from_slice(start);
    head.extend_from_slice(marker);
    head.extend_from_slice(b"\r\n");
    for i in 0..60 {
        head.extend_from_slice(format!("x-pad-{i:02}: {}\r\n", "p".repeat(90)).as_bytes());
    }
    head
}

fn serve(wire: &[u8], wipe: bool) {
    let mut conn = ServerConn::new();
    conn.set_wipe(wipe);
    let mut out = Vec::new();
    for piece in wire.chunks(1000) {
        assert_eq!(conn.feed(piece), piece.len());
        loop {
            match conn.poll().unwrap() {
                ServerEvent::NeedInput => break,
                ServerEvent::RequestEnd => {
                    conn.respond(&Response::new(crate::FinalStatus::NO_CONTENT), &mut out)
                        .unwrap();
                }
                _ => {}
            }
        }
    }
}

#[test]
fn test_server_wipe_leaves_no_credential_in_freed_blocks_after_growth() {
    const MARKER: &[u8] = b"Zm9vOnNlcnZlci1tYXJrZXI";
    let mut wire = big_head(
        b"GET / HTTP/1.1\r\nHost: a\r\nAuthorization: Basic ",
        MARKER,
    );
    wire.extend_from_slice(b"\r\n");
    assert!(wire.len() > 6000 && wire.len() < 8 * 1024, "{}", wire.len());
    check_growth(MARKER, |wipe| serve(&wire, wipe));
}

fn fetch(wire: &[u8], wipe: bool) {
    let mut conn = ClientConn::new();
    conn.set_wipe(wipe);
    conn.send_request(&Request::get("/").header("host", "a"), &mut Vec::new())
        .unwrap();
    for piece in wire.chunks(1000) {
        assert_eq!(conn.feed(piece), piece.len());
        loop {
            match conn.poll().unwrap() {
                ClientEvent::NeedInput | ClientEvent::Idle => break,
                _ => {}
            }
        }
    }
}

#[test]
fn test_client_wipe_leaves_no_cookie_in_freed_blocks_after_growth() {
    const MARKER: &[u8] = b"c2Vzc2lvbi1jbGllbnQtbWFya2Vy";
    let mut wire = big_head(b"HTTP/1.1 200 OK\r\nSet-Cookie: sid=", MARKER);
    wire.extend_from_slice(b"Content-Length: 0\r\n\r\n");
    check_growth(MARKER, |wipe| fetch(&wire, wipe));
}

#[test]
fn test_owned_head_wipe_zeroes_its_bytes_and_spare_capacity() {
    const MARKER: &[u8] = b"b3duZWQtaGVhZC1tYXJrZXI";
    let mut wire = b"GET / HTTP/1.1\r\nHost: a\r\nAuthorization: Basic ".to_vec();
    wire.extend_from_slice(MARKER);
    wire.extend_from_slice(b"\r\n\r\n");
    let finish = |head: OwnedRequestHead, wipe: bool| {
        if wipe {
            head.wipe();
        } else {
            let (bytes, _, _) = head.into_parts();
            inspect(&bytes);
        }
    };

    // An owned copy kept past the connection's own (wiped) buffer.
    let owned = |wipe: bool| {
        let mut conn = ServerConn::new();
        conn.set_wipe(true);
        assert_eq!(conn.feed(&wire), wire.len());
        let ServerEvent::Request(req) = conn.poll().unwrap() else {
            panic!("no request")
        };
        finish(req.to_owned(), wipe);
    };
    for wipe in [true, false] {
        let blocks = released(|| owned(wipe));
        assert_eq!(blocks.len(), 2);
        assert_eq!(blocks[0].windows(MARKER.len()).any(|w| w == MARKER), !wipe);
        assert!(blocks[1].iter().all(|&b| b == 0));
    }

    // One whose fields were changed: nobody can reach what it was before, nor what
    // was refused.
    let mut slots = [FieldSpan::default(); 8];
    let Ok(Parsed::Complete { head, .. }) = parse_request_head(&wire, &Limits::new(), &mut slots)
    else {
        panic!("no head")
    };
    let mut head = head.view().to_owned();
    let secret = Some(MARKER);
    let blocks = released(|| {
        head.set_headers(&[("x", secret)]).unwrap();
        head.set_headers(&[("x", secret), ("host", None)])
            .unwrap_err();
        head.set_headers(&[("x", None), ("authorization", None)])
            .unwrap();
    });
    assert_eq!(blocks.len(), 3);
    assert!(blocks.iter().flatten().all(|&b| b == 0));

    // A head rebuilt from reused vectors: the longer head copied first is
    // left in the spare capacity, which the wipe zeroes too.
    let reused = || {
        let (mut bytes, mut spans) = (Vec::new(), Vec::new());
        let mut slots = [FieldSpan::default(); 8];
        let Ok(Parsed::Complete { head, .. }) =
            parse_request_head(&wire, &Limits::new(), &mut slots)
        else {
            panic!("no head")
        };
        let _view_result = head.view().copy_into(&mut bytes, &mut spans);
        let previous = bytes.len();
        let allocation = bytes.as_ptr();
        let short = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n";
        // Unwiped control. The marker lies entirely beyond the short head.
        assert!(
            bytes[short.len()..]
                .windows(MARKER.len())
                .any(|w| w == MARKER)
        );
        let mut slots = [FieldSpan::default(); 8];
        let Ok(Parsed::Complete { head, .. }) =
            parse_request_head(short, &Limits::new(), &mut slots)
        else {
            panic!("no head")
        };
        let facts = head.view().copy_into(&mut bytes, &mut spans);
        assert!(bytes.capacity() > bytes.len());
        assert_eq!(allocation, bytes.as_ptr());
        assert!(bytes.len() < previous);
        let capacity = bytes.capacity();
        let head = OwnedRequestHead::from_parts(bytes, spans, facts).unwrap();
        let blocks = released(|| head.wipe());
        assert_eq!(blocks.len(), 1);
        // The whole allocation must have become initialized and zeroed,
        // including every byte occupied by the previous head.
        assert_eq!(blocks[0], vec![0; capacity]);
    };
    reused();
}
