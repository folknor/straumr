use super::*;

#[test]
fn manual_if_range_allows_a_full_response() {
    let (url, t) = server(|mut s| {
        let h = head(&mut s);
        assert!(h.contains("range: bytes=3-\r\n"));
        assert!(h.contains("if-range: \"one\"\r\n"));
        s.write_all(b"HTTP/1.1 200 OK\r\nETag: \"two\"\r\nContent-Length: 6\r\n\r\nabcdef")
            .unwrap();
    });
    let request = Request::get(&url)
        .unwrap()
        .range(3, None)
        .unwrap()
        .header("if-range", "\"one\"")
        .unwrap();
    let response = BlockingClient::try_new(setup())
        .unwrap()
        .send(request)
        .unwrap();
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(&response.bytes().unwrap()[..], b"abcdef");
    straumr_test_support::joined("the peer", patience(), t);
}

#[test]
fn driver_resume_rejects_unverified_responses() {
    for (status, tag, range, body) in [
        (200, "\"one\"", "3-5/6", "abc"),
        (206, "\"two\"", "3-5/6", "abc"),
        (206, "\"one\"", "2-4/5", "abc"),
        (206, "\"one\"", "3-4/6", "ab"),
        (206, "\"one\"", "3-5/6", "ab"),
        (206, "\"one\"", "3-5/6", "abcd"),
    ] {
        let (url, t) = server(move |mut s| {
            let h = head(&mut s);
            assert!(h.contains("range: bytes=3-\r\n") && h.contains("accept-encoding: identity"));
            assert!(h.contains("if-range: \"one\""));
            write!(s,"HTTP/1.1 {status} Status\r\nETag: {tag}\r\nContent-Range: bytes {range}\r\nConnection: close\r\n\r\n{body}").unwrap();
        });
        let result = BlockingClient::try_new(setup())
            .unwrap()
            .send(resume::download(&url, 3, "\"one\"").unwrap())
            .and_then(BlockingResponse::bytes);
        assert_eq!(result.unwrap_err().kind(), ErrorKind::Resume);
        straumr_test_support::joined("the peer", patience(), t);
    }
}

#[test]
fn driver_resume_pins_size_and_representation() {
    for (size, extra) in [
        (7, ""),
        (6, "Content-Type: multipart/byteranges; boundary=x\r\n"),
    ] {
        let (url, t) = server(move |mut s| {
            head(&mut s);
            write!(s,"HTTP/1.1 206 Partial\r\nETag: \"a\"\r\nContent-Range: bytes 3-5/6\r\nContent-Length: 3\r\n{extra}\r\ndef").unwrap();
        });
        let request = resume::download_sized(&url, 3, "\"a\"", size).unwrap();
        assert_eq!(
            BlockingClient::try_new(setup())
                .unwrap()
                .send(request)
                .err()
                .map(|e| e.kind()),
            Some(ErrorKind::Resume)
        );
        straumr_test_support::joined("the peer", patience(), t);
    }
}

#[test]
fn zero_length_and_mutated_resume_are_checked_before_dial() {
    let never = Arc::new(Never(AtomicUsize::new(0)));
    let c = BlockingClient::try_new(Config {
        connector: std::sync::Arc::<Never>::clone(&never),
        ..setup()
    })
    .unwrap();
    let request = Request::new(Method::POST, "http://a/")
        .unwrap()
        .body(Body::reader(io::Cursor::new(b"extra"), Some(0)));
    assert_eq!(
        c.send(request).err().map(|e| e.kind()),
        Some(ErrorKind::RequestBody)
    );
    for i in 0..5 {
        let mut request = resume::download("http://a/a#fragment", 123, "\"tag\"").unwrap();
        match i {
            0 => request.url.set_path("/b"),
            1 => request.method = Method::HEAD,
            2 => request.headers.clear(),
            3 => {
                request.redirects = Some(Redirect::Follow(std::num::NonZeroUsize::new(2).unwrap()));
            }
            _ => request = request.header("accept-encoding", "gzip").unwrap(),
        }
        assert_eq!(
            c.send(request).err().map(|e| e.kind()),
            Some(ErrorKind::Invalid)
        );
    }
    assert_eq!(never.0.load(Ordering::SeqCst), 0);
}

/// A download that goes on after its range is the server's fault, and no larger
/// limit would help it.
#[test]
fn driver_a_range_that_goes_on_is_no_limit() {
    let reply = "HTTP/1.1 206 Partial\r\nETag: \"one\"\r\nContent-Range: bytes 3-5/6\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nabcd\r\n0\r\n\r\n";
    for (wire, decoded, kind, reason) in [
        (3, 3, ErrorKind::Resume, Some(ResumeError::TooLong)),
        (9, 3, ErrorKind::Resume, Some(ResumeError::TooLong)),
        (2, 3, ErrorKind::Limit(LimitKind::WireBody), None),
        (3, 2, ErrorKind::Limit(LimitKind::DecodedBody), None),
    ] {
        let (url, t) = server(move |mut s| {
            head(&mut s);
            s.write_all(reply.as_bytes()).unwrap();
        });
        let client = BlockingClient::try_new(Config {
            wire_limit: WireBytes(wire),
            decoded_limit: DecodedBytes(decoded),
            ..setup()
        })
        .unwrap();
        let request = resume::download(&url, 3, "\"one\"").unwrap();
        let error = client.send(request).unwrap().bytes().unwrap_err();
        assert_eq!(error.kind(), kind);
        let source = std::error::Error::source(&error);
        let given = source
            .and_then(|e| e.downcast_ref::<ResumeError>())
            .copied();
        assert_eq!(given, reason);
        straumr_test_support::joined("the peer", patience(), t);
    }
}
