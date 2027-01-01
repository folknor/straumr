use super::*;

/// Whichever way the body is read on after a failure, the answer is that same
/// failure, and never a clean end.
#[test]
fn driver_a_failed_body_never_reads_as_complete() {
    type Ask = fn(&str) -> resume::Outgoing;
    let get: Ask = |url| Request::get(url).build().unwrap().into();
    let whole = "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc";
    for (wire, ask, reply, kind) in [
        (
            u64::MAX,
            get,
            "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nab",
            ErrorKind::Truncated,
        ),
        (2, get, whole, ErrorKind::Limit(LimitKind::WireBody)),
        (
            u64::MAX,
            |url| {
                let request = Request::get(url)
                    .decoded_limit(DecodedBytes(2))
                    .build()
                    .unwrap();
                request.into()
            },
            whole,
            ErrorKind::Limit(LimitKind::DecodedBody),
        ),
        (
            u64::MAX,
            get,
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 4\r\n\r\nnope",
            ErrorKind::Decode,
        ),
        // Framed correctly to its end, and shorter than the range it states.
        (
            u64::MAX,
            |url| {
                resume::download(url, resume::ByteOffset(3), "\"one\"")
                    .build()
                    .unwrap()
                    .into()
            },
            "HTTP/1.1 206 Partial\r\nETag: \"one\"\r\nContent-Range: bytes 3-5/6\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab\r\n0\r\n\r\n",
            ErrorKind::Resume,
        ),
    ] {
        let clock = HandClock::new();
        let (url, t) = server(move |mut s| {
            head(&mut s);
            s.write_all(reply.as_bytes()).unwrap();
        });
        let mut response = BlockingClient::try_new(Config {
            clock: Some(clock.handle()),
            wire_limit: WireBytes(wire),
            ..setup()
        })
        .unwrap()
        .send(ask(&url))
        .unwrap();
        straumr_test_support::joined("the peer", patience(), t);
        let first = loop {
            match response.chunk() {
                Ok(chunk) => assert!(chunk.is_some(), "a clean end instead of {kind:?}"),
                Err(error) => break error,
            }
        };
        assert_eq!(first.kind(), kind);
        // The failure came first, so the total deadline has no say any more.
        clock.advance(Duration::from_secs(60));
        let mut data = vec![1; 5];
        let reads = [
            Error::from(response.read(&mut []).unwrap_err()),
            Error::from(response.read(&mut [0; 8]).unwrap_err()),
            response.chunk_into(&mut data).unwrap_err(),
            response.chunk().unwrap_err(),
            response.bytes().unwrap_err(),
        ];
        assert!(data.is_empty());
        let facts = |error: &Error| {
            let source = std::error::Error::source(error);
            (
                (error.kind(), error.dispatch(), error.redirected()),
                #[cfg(feature = "h2")]
                error.stream(),
                error.origin().cloned(),
                source.map(|cause| std::ptr::from_ref(cause).cast::<()>()),
            )
        };
        for error in reads {
            assert_eq!(facts(&error), facts(&first));
        }
    }
}

/// A body that was read to its end stays at its end, however late it is.
#[test]
fn driver_a_complete_body_stays_complete() {
    let clock = HandClock::new();
    let (url, t) = server(|mut s| {
        head(&mut s);
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .unwrap();
    });
    let mut response = BlockingClient::try_new(Config {
        clock: Some(clock.handle()),
        ..setup()
    })
    .unwrap()
    .send(Request::get(&url).build().unwrap())
    .unwrap();
    straumr_test_support::joined("the peer", patience(), t);
    let mut body = Vec::new();
    response.read_to_end(&mut body).unwrap();
    assert_eq!(body, b"ok");
    clock.advance(Duration::from_secs(60));
    assert_eq!(response.read(&mut [0; 8]).unwrap(), 0);
    assert!(response.chunk().unwrap().is_none());
}

/// The stream ends after the failure, also after one that was there before.
#[cfg(feature = "tokio")]
#[test]
fn tokio_byte_stream_gives_a_failure_once() {
    use futures_lite::StreamExt;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    for failed_before in [false, true] {
        let (url, t) = server(|mut s| {
            head(&mut s);
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nhi")
                .unwrap();
        });
        runtime.block_on(async {
            let client = Client::try_tokio(setup()).unwrap();
            let mut response = client
                .send(Request::get(&url).build().unwrap())
                .await
                .unwrap();
            if failed_before {
                while let Ok(chunk) = response.chunk().await {
                    assert!(chunk.is_some());
                }
                let mut space = [0; 4];
                let mut space = tokio::io::ReadBuf::new(&mut space);
                let read = std::future::poll_fn(|cx| {
                    let response = std::pin::Pin::new(&mut response);
                    tokio::io::AsyncRead::poll_read(response, cx, &mut space)
                });
                let again = Error::from(read.await.unwrap_err());
                assert_eq!(again.kind(), ErrorKind::Truncated);
            }
            let mut stream = std::pin::pin!(response.bytes_stream());
            let failure = loop {
                match stream.next().await.expect("a failure before the end") {
                    Ok(chunk) => assert!(!chunk.is_empty()),
                    Err(error) => break error,
                }
            };
            assert_eq!(failure.kind(), ErrorKind::Truncated);
            assert!(stream.next().await.is_none());
        });
        straumr_test_support::joined("the peer", patience(), t);
    }
}

#[test]
fn driver_bad_upload() {
    for (length, mismatch) in [(3, BodyMismatch::Long), (5, BodyMismatch::Short)] {
        let (url, t) = server(|mut s| {
            drop(io::copy(&mut s, &mut io::sink()));
        });
        let r = Request::builder(Method::PUT, &url)
            .body(Body::reader(io::Cursor::new(*b"abcd"), Some(length)))
            .build()
            .unwrap();
        let error = BlockingClient::try_new(setup())
            .unwrap()
            .send(r)
            .err()
            .unwrap();
        assert_eq!(error.kind(), ErrorKind::RequestBody);
        let source = std::error::Error::source(&error).unwrap();
        assert_eq!(source.downcast_ref::<BodyMismatch>(), Some(&mismatch));
        straumr_test_support::joined("the peer", patience(), t);
    }
}

#[test]
fn empty_encoded_http1_needs_complete_framing() {
    for coding in ["gzip", "br", "zstd"] {
        let get = |framing: &'static str| {
            exchange(setup(), move |s| {
                write!(
                    s,
                    "HTTP/1.1 200 OK\r\nContent-Encoding: {coding}\r\n{framing}"
                )
                .unwrap();
            })
        };
        for complete in [
            "Content-Length: 0\r\n\r\n",
            "Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            "Connection: close\r\n\r\n",
        ] {
            assert!(get(complete).unwrap().is_empty(), "{coding} {complete:?}");
        }
        for truncated in [
            "Content-Length: 1\r\n\r\n",
            "Transfer-Encoding: chunked\r\n\r\n",
            "Transfer-Encoding: chunked\r\n\r\n0\r\n",
        ] {
            assert_eq!(get(truncated).unwrap_err().kind(), ErrorKind::Truncated);
        }
        // A single encoded byte can yield zero decoded bytes. It still
        // commits us to checking the coding through its end.
        assert_eq!(
            get("Connection: close\r\n\r\n\x1f").unwrap_err().kind(),
            ErrorKind::Decode
        );
    }
}

#[test]
#[cfg(feature = "h2")]
fn empty_encoded_http2_needs_end_stream() {
    for coding in ["gzip", "br", "zstd"] {
        // HPACK :status 200 and a literal with indexed name content-encoding (26).
        let mut fields = vec![0x88, 0x0f, 11, u8::try_from(coding.len()).unwrap()];
        fields.extend_from_slice(coding.as_bytes());
        let head = frame(1, 4, 1, &fields);
        let data = |flags| [head.clone(), frame(0, flags, 1, &[])].concat();
        for complete in [frame(1, 5, 1, &fields), data(1)] {
            assert!(h2_result(complete).unwrap().is_empty(), "{coding}");
        }
        assert_eq!(h2_result(data(0)).unwrap_err().kind(), ErrorKind::Truncated);
        let reset = frame(3, 0, 1, &8u32.to_be_bytes());
        assert_eq!(
            h2_result([head, reset].concat()).unwrap_err().kind(),
            ErrorKind::Reset(h2::ErrorCode::CANCEL)
        );
        // END_STREAM cannot satisfy a promised byte.
        fields.extend_from_slice(b"\x0f\x0d\x011");
        assert!(h2_result(frame(1, 5, 1, &fields)).is_err());
    }
}

#[test]
fn driver_continue_exact_length_and_late_excess() {
    // The extra byte arrives in a separate poll after the promised prefix.
    let reader = futures_lite::io::AsyncReadExt::chain(
        futures_lite::io::Cursor::new(b"abcd"),
        futures_lite::io::Cursor::new(b"e"),
    );
    let (url, t) = server(|mut s| {
        let mut request = Vec::new();
        s.read_to_end(&mut request).unwrap();
        assert!(!request.ends_with(b"abcd"));
    });
    let result = BlockingClient::try_new(setup()).unwrap().send(
        Request::builder(Method::PUT, &url)
            .body(Body::stream(reader, Some(4)))
            .build()
            .unwrap(),
    );
    assert!(matches!(result, Err(e) if e.kind() == ErrorKind::RequestBody));
    straumr_test_support::joined("the peer", patience(), t);
}

#[test]
fn driver_wire_limit_and_no_content_framing() {
    assert_eq!(
        exchange(
            Config {
                wire_limit: WireBytes(2),
                ..setup()
            },
            |s| s
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc")
                .unwrap()
        )
        .unwrap_err()
        .kind(),
        ErrorKind::Limit(LimitKind::WireBody)
    );
    for &length in b"09" {
        let body = exchange(setup(), move |s| {
            write!(
                s,
                "HTTP/1.1 204 Empty\r\nContent-Length: {}\r\n\r\n",
                char::from(length)
            )
            .unwrap();
        })
        .unwrap();
        assert!(body.is_empty());
        // HPACK static index 9 is :status 204, index 28 is content-length.
        #[cfg(feature = "h2")]
        let block = [0x89, 0x0f, 0x0d, 1, length];
        #[cfg(feature = "h2")]
        assert!(h2_result(frame(1, 5, 1, &block)).unwrap().is_empty());
    }
    for fields in [
        "Transfer-Encoding: chunked",
        "Content-Length: 0\r\nTransfer-Encoding: chunked",
        "Content-Length: 0\r\nContent-Length: 0",
        "Content-Length: +0",
    ] {
        let result = exchange(setup(), move |s| {
            write!(s, "HTTP/1.1 204 Empty\r\n{fields}\r\n\r\n").unwrap();
        });
        assert_eq!(result.unwrap_err().kind(), ErrorKind::Protocol, "{fields}");
    }
    assert!(Request::get("http://a/").basic("x:y", "z").build().is_err());
    assert!(
        Request::get("http://a/")
            .bearer("x\r\nInjected: true")
            .build()
            .is_err()
    );
    assert!(
        Request::get("http://a/")
            .bearer("secret")
            .build()
            .unwrap()
            .headers()["authorization"]
            .is_sensitive()
    );
}

#[test]
fn early_success_preserves_status_and_reports_unsent_upload() {
    for &protocol in PROTOCOLS {
        let (url, t) = match protocol {
            HttpProtocol::Http1 => server(|mut s| {
                head(&mut s);
                s.write_all(b"HTTP/1.1 204 Empty\r\n\r\n").unwrap();
                until_closed(&mut s);
            }),
            #[cfg(feature = "h2")]
            HttpProtocol::Http2 => h2_peer(|s| {
                drop(s.write_all(&[frame(1, 5, 1, &[0x89]), frame(3, 0, 1, &[0; 4])].concat()));
                until_closed(s);
            }),
            _ => unreachable!("{protocol:?}"),
        };
        let request = Request::builder(Method::PUT, &url)
            .body(Body::bytes("not sent"))
            .expect_continue()
            .build()
            .unwrap();
        let response = BlockingClient::try_new(Config {
            protocol: spoken(protocol),
            // However slow the peer is, the upload does not start without it.
            continue_timeout: straumr_base::time::Timeout::Off,
            ..setup()
        })
        .unwrap()
        .send(request)
        .unwrap();
        assert_eq!(response.status, 204);
        assert!(!response.upload_complete());
        assert_eq!(
            response.bytes().unwrap_err().kind(),
            ErrorKind::UploadCutShort
        );
        straumr_test_support::joined("the peer", patience(), t);
    }
}

#[test]
fn buffered_helpers_have_a_separate_limit() {
    let cfg = Config {
        limits: {
            let mut limits = ClientLimits::default();
            limits.buffered_body = BufferedBytes(2);
            limits
        },
        ..setup()
    };
    let reply = |s: &mut Peer| {
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc")
            .unwrap();
    };
    assert_eq!(
        exchange(cfg.clone(), reply).unwrap_err().kind(),
        ErrorKind::Limit(LimitKind::BufferedBody)
    );

    let (url, peer) = server(move |mut s| {
        head(&mut s);
        reply(&mut s);
    });
    let mut response = BlockingClient::try_new(cfg)
        .unwrap()
        .send(Request::get(&url).build().unwrap())
        .unwrap();
    let mut data = Vec::new();
    let mut total = 0;
    loop {
        let n = response.chunk_into(&mut data).unwrap();
        if n == 0 {
            break;
        }
        total += n;
    }
    assert_eq!(total, 3);
    straumr_test_support::joined("the peer", patience(), peer);
}

/// Where the fault is, and nothing of what is there.
#[test]
fn driver_a_body_that_cannot_be_read_says_where() {
    let reply = |body: &'static [u8]| {
        server(move |mut s| {
            head(&mut s);
            write!(
                s,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                body.len()
            )
            .unwrap();
            s.write_all(body).unwrap();
        })
    };
    let get = |url: &str| {
        let client = BlockingClient::try_new(setup()).unwrap();
        client.send(Request::get(url).build().unwrap()).unwrap()
    };
    for (body, fault, line, column) in [
        (&b"[1,\n hunter2]"[..], JsonFault::Syntax, 2, 2),
        (b"[\"hunter2\"]", JsonFault::Shape, 1, 10),
        (b"[1", JsonFault::EndsEarly, 1, 2),
    ] {
        let (url, t) = reply(body);
        let error = get(&url).json::<Vec<u8>>().unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Json);
        assert!(!format!("{error:?}").contains("hunter2"));
        let source = std::error::Error::source(&error).unwrap();
        let json = source.downcast_ref::<InvalidJson>().unwrap();
        assert_eq!(
            (json.fault(), json.line(), json.column()),
            (fault, line, column)
        );
        straumr_test_support::joined("the peer", patience(), t);
    }
    let (url, t) = reply(b"ab\xffcd");
    let error = get(&url).text().unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Text);
    let source = std::error::Error::source(&error).unwrap();
    assert_eq!(
        source.downcast_ref::<TextError>(),
        Some(&TextError { valid_up_to: 2 })
    );
    straumr_test_support::joined("the peer", patience(), t);
}

#[test]
fn driver_hostile_framing() {
    for prefix in ["", "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nhi"] {
        let error =
            exchange(setup(), move |s| s.write_all(prefix.as_bytes()).unwrap()).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Truncated);
        #[cfg(feature = "h2")]
        assert_eq!(error.stream(), None);
    }
    for response in [
        "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\na".into(),
        "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
            .into(),
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n".into(),
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nG\r\n".into(),
        "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
            .into(),
        format!("HTTP/1.1 200 OK\r\nx: {}\r\n\r\n", "A".repeat(66000)),
        "HTTP/1.1 103 Early Hints\r\n\r\n".repeat(20),
    ] {
        assert!(
            exchange(setup(), move |s| {
                drop(s.write_all(response.as_bytes()));
            })
            .is_err()
        );
    }
    assert_eq!(
        exchange(setup(), |s| s
            .write_all(b"HTTP/1.0 200 OK\r\n\r\nhello")
            .unwrap())
        .unwrap(),
        b"hello"
    );
}
#[test]
fn driver_expect() {
    for mode in 0..3 {
        let clock = HandClock::new();
        let timer = Arc::clone(&clock);
        let (url, t) = server(move |mut s| {
            let h = head(&mut s);
            assert!(h.contains("expect: 100-continue"));
            assert!(h.contains("content-length: 4"));
            if mode == 0 {
                s.write_all(b"HTTP/1.1 103 Hints\r\n\r\nHTTP/1.1 100 Continue\r\n\r\n")
                    .unwrap();
            }
            if mode == 1 {
                s.write_all(b"HTTP/1.1 417 No\r\nContent-Length: 0\r\n\r\n")
                    .unwrap();
                assert_eq!(s.read(&mut [0]).unwrap(), 0);
                return;
            }
            if mode == 2 {
                let at = timer.time() + T;
                until("the continue timer", || waiting_for(&timer, at) > 0, || {});
                timer.advance(T);
            }
            let mut body = [0; 4];
            s.read_exact(&mut body).unwrap();
            assert_eq!(&body, b"test");
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .unwrap();
        });
        let req = Request::builder(Method::POST, &url)
            .body(Body::bytes("test"))
            .expect_continue()
            .build()
            .unwrap();
        let c = BlockingClient::try_new(Config {
            clock: Some(clock),
            continue_timeout: straumr_base::time::Timeout::After(T),
            ..setup()
        })
        .unwrap();
        let r = c.send(req).unwrap();
        assert_eq!(r.status, if mode == 1 { 417 } else { 200 });
        r.bytes().unwrap();
        straumr_test_support::joined("the peer", patience(), t);
    }
}

#[test]
fn a_quota_error_identifies_the_reader_only_by_its_payload() {
    struct Full;
    impl Write for Full {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::ErrorKind::QuotaExceeded.into())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    for limited in [true, false] {
        let (url, peer) = server(|mut s| {
            head(&mut s);
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nx")
                .unwrap();
        });
        let client = BlockingClient::try_new(Config {
            wire_limit: WireBytes(u64::from(!limited)),
            ..setup()
        })
        .unwrap();
        let mut response = client.get(&url).send().unwrap();
        let error = io::copy(&mut response, &mut Full).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::QuotaExceeded);
        let kind = Error::from(error).kind();
        assert_eq!(
            kind,
            if limited {
                ErrorKind::Limit(LimitKind::WireBody)
            } else {
                ErrorKind::Io
            }
        );
        straumr_test_support::joined("the peer", patience(), peer);
    }
}
