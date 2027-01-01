use super::*;
use straumr_base::time::Timeout;

/// Linux would refuse so many seconds, so the longest it takes is set.
#[test]
fn a_keepalive_of_any_length_works() {
    let cfg = Config {
        dial: straumr_dial::DialOptions {
            keepalive: Timeout::After(Duration::from_secs(40_000)),
            ..Default::default()
        },
        ..setup()
    };
    let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    let body = exchange(cfg, |s| s.write_all(answer).unwrap()).unwrap();
    assert_eq!(body, b"ok");
}

/// Each setting is refused by itself, for both protocols, by its name. The
/// value next to it is accepted.
#[test]
fn driver_refuses_a_setting_that_no_request_can_work_with() {
    type Set = fn(&mut Config, usize) -> std::result::Result<(), InvalidSetting>;
    #[cfg(feature = "h2")]
    fn narrow(n: usize) -> u32 {
        u32::try_from(n).unwrap()
    }
    #[cfg(feature = "h2")]
    const WINDOW: usize = (1 << 31) - 1;
    let cases: &[(&str, Set, &[usize], &[usize])] = &[
        (
            "limits.origins",
            |c, n| {
                c.limits.origins = straumr_http::OriginCount::new(n)?;
                Ok(())
            },
            &[0],
            &[1],
        ),
        (
            "limits.connections",
            |c, n| {
                c.limits.connections = straumr_http::ConnectionCount::new(n)?;
                Ok(())
            },
            &[0],
            &[1],
        ),
        (
            "limits.url_bytes",
            |c, n| {
                c.limits.url_bytes = straumr_http::UrlBytes::new(n)?;
                Ok(())
            },
            &[0, 8],
            &[9],
        ),
        (
            "limits.h1_read_ahead",
            |c, n| {
                c.limits.h1_read_ahead = straumr_http::ReadAheadBytes::new(n)?;
                Ok(())
            },
            &[0],
            &[1],
        ),
        (
            "limits.response_head_bytes",
            |c, n| {
                c.limits
                    .response_head_bytes(straumr_http::ResponseHeadBytes(n))
            },
            &[0, 1, (16 << 20) + 1],
            &[2, 16 << 20],
        ),
        (
            "limits.response_fields",
            |c, n| c.limits.response_fields(straumr_http::ResponseFields(n)),
            &[65_537],
            &[0, 65_536],
        ),
        #[cfg(feature = "h2")]
        (
            "limits.h2_response_header_list_size",
            |c, n| {
                c.limits
                    .h2_response_header_list_size(straumr_http::H2ResponseHeaderListSize(narrow(n)))
            },
            &[0, 41, 54_526_209],
            &[42, 16 << 20, 54_526_208],
        ),
        #[cfg(feature = "h2")]
        (
            "limits.h2_streams",
            |c, n| c.limits.h2_streams(straumr_http::StreamCount(narrow(n))),
            &[0],
            &[1, u32::MAX as usize],
        ),
        #[cfg(feature = "h2")]
        (
            "limits.h2_stream_window",
            |c, n| {
                c.limits
                    .h2_stream_window(straumr_http::StreamWindow(narrow(n)))
            },
            &[65_534, WINDOW + 1],
            &[65_535, WINDOW],
        ),
        #[cfg(feature = "h2")]
        (
            "limits.h2_connection_window",
            |c, n| {
                c.limits
                    .h2_connection_window(straumr_http::ConnectionWindow(narrow(n)))
            },
            &[65_534, WINDOW + 1],
            &[65_535, WINDOW],
        ),
        (
            "max_connections_per_host",
            |c, n| {
                c.max_connections_per_host = straumr_http::ConnectionsPerHost::new(n)?;
                Ok(())
            },
            &[0],
            &[1],
        ),
    ];
    for &protocol in PROTOCOLS {
        for (name, set, refused, accepted) in cases {
            let with = |n| {
                let mut cfg = Config {
                    protocol: spoken(protocol),
                    ..setup()
                };
                set(&mut cfg, n).map(|()| cfg)
            };
            for &n in *refused {
                let setting = with(n).unwrap_err();
                assert_eq!(setting.setting(), *name);
                if name.starts_with("limits.h2_") || name.starts_with("limits.h1_response") {
                    assert_eq!(setting.limit().unwrap().supplied(), n as u64);
                }
            }
            for &n in *accepted {
                with(n).unwrap().validate().unwrap();
                assert!(BlockingClient::try_new(with(n).unwrap()).is_ok());
            }
        }
    }
    let mut pins = AddressPins::default();
    assert_eq!(
        pins.insert("a.test", "127.0.0.1:0".parse().unwrap()),
        Err(InvalidSetting::Port)
    );
    // A pin that no URL can ask for would not be noticed.
    for (host, valid) in [
        ("a.test", true),
        ("a.test.", true),
        ("a.test..", false),
        (".", false),
        ("[::1]", true),
        ("xn--bcher-kva.test", true),
        ("A.test", false),
        ("b\u{fc}cher.test", false),
        ("::1", false),
        ("a.test:80", false),
        ("", false),
    ] {
        let mut cfg = setup();
        let address = "127.0.0.1:1".parse().unwrap();
        let result = cfg.addresses.insert(host, address);
        assert_eq!(result.is_ok(), valid, "{host}");
        if valid {
            cfg.validate().unwrap();
        } else {
            assert_eq!(result, Err(InvalidSetting::Host));
        }
    }
}

/// A zero wait takes effect at the corresponding phase. Only the connect
/// timeout has to leave time for a connection on every request, by its type.
#[test]
fn driver_accepts_immediate_request_timeouts() {
    let never = Arc::new(Never(AtomicUsize::new(0)));
    let client = BlockingClient::try_new(Config {
        connector: straumr_base::Shared::new(Arc::<Never>::clone(&never)),
        head_timeout: Timeout::After(Duration::ZERO),
        idle_timeout: Timeout::After(Duration::ZERO),
        total_timeout: Timeout::After(Duration::ZERO),
        continue_timeout: Timeout::After(Duration::ZERO),
        ..setup()
    })
    .unwrap();
    let error = client
        .send(Request::get("http://a/").build().unwrap())
        .err()
        .unwrap();
    assert_eq!(error.kind(), ErrorKind::TotalTimeout);
    assert_eq!(never.0.load(Ordering::SeqCst), 0);
}

/// Each setting is usable on its own. Admission counts the default field
/// against the request's budget before spending a connection on it.
#[test]
fn driver_checks_combined_field_limits_before_dialing() {
    let never = Arc::new(Never(AtomicUsize::new(0)));
    let mut cfg = Config {
        connector: straumr_base::Shared::new(Arc::<Never>::clone(&never)),
        decode: false,
        user_agent: Some(http::HeaderValue::from_static("agent")),
        ..setup()
    };
    cfg.limits.request_fields = RequestFields(0);
    let client = BlockingClient::try_new(cfg).unwrap();
    let error = client
        .send(Request::get("http://a/").build().unwrap())
        .err()
        .unwrap();
    assert_eq!(error.kind(), ErrorKind::Limit(LimitKind::RequestFields));
    assert_eq!(error.dispatch(), Some(Dispatch::NotSent));
    assert_eq!(never.0.load(Ordering::SeqCst), 0);
}

/// The smallest limits on a response head leave room for the smallest head,
/// and for nothing more.
#[test]
fn driver_smallest_response_heads_fit() {
    use straumr_http_core::{HttpRule, LimitKind as Core};
    let h1 = |bytes: Option<usize>, fields: Option<usize>, response: &'static [u8]| {
        let mut cfg = setup();
        if let Some(n) = bytes {
            cfg.limits
                .response_head_bytes(straumr_http::ResponseHeadBytes(n))
                .unwrap();
        }
        if let Some(n) = fields {
            cfg.limits
                .response_fields(straumr_http::ResponseFields(n))
                .unwrap();
        }
        exchange(cfg, |s| drop(s.write_all(response)))
    };
    let bare = b"HTTP/1.1 200 OK\r\n\r\nhi";
    let field = b"HTTP/1.1 200 OK\r\na: b\r\n\r\nhi";
    assert_eq!(h1(Some(2), Some(0), bare).unwrap(), b"hi");
    assert_eq!(h1(None, None, field).unwrap(), b"hi");
    for (bytes, fields, cause) in [
        (Some(2), None, (Core::HeaderBytes, 2)),
        (None, Some(0), (Core::Headers, 0)),
    ] {
        let error = h1(bytes, fields, field).unwrap_err();
        let source = std::error::Error::source(&error).unwrap();
        let Some(HttpRule::OverLimit(over)) = source.downcast_ref() else {
            panic!("{error:?}");
        };
        assert_eq!((over.limit(), over.max()), cause);
    }

    // `:status: 204`, and then `a: b` beside it.
    #[cfg(feature = "h2")]
    for (block, fits) in [(&b"\x89"[..], true), (b"\x89\x00\x01a\x01b", false)] {
        let (url, peer) = h2_peer(move |s| {
            s.write_all(&frame(1, 5, 1, block)).unwrap();
            drop(io::copy(s, &mut io::sink()));
        });
        let mut cfg = Config {
            protocol: ProtocolPolicy::Http2PriorKnowledgeOnHttp,
            ..setup()
        };
        cfg.limits
            .h2_response_header_list_size(straumr_http::H2ResponseHeaderListSize(42))
            .unwrap();
        let client = BlockingClient::try_new(cfg).unwrap();
        let result = client.send(Request::get(&url).build().unwrap());
        if fits {
            assert_eq!(result.unwrap().status, 204);
        } else {
            let error = result.err().unwrap();
            let source = std::error::Error::source(&error).unwrap();
            let Some(h2::conn::Rejection::OverLimit(over)) = source.downcast_ref() else {
                panic!("{error:?}");
            };
            assert_eq!((over.limit(), over.max()), (Core::HeaderListSize, 42));
        }
        drop(client);
        straumr_test_wait::joined("the peer", patience(), peer);
    }
}

/// The name is that of the setting that has to be larger.
#[test]
fn driver_each_limit_of_a_response_head_has_its_name() {
    let many = "a: b\r\n".repeat(101);
    let wide = "a: 0123456789\r\n".repeat(90);
    let line = format!("a: {}\r\n", "b".repeat(9000));
    let answer = |fields: &str| format!("HTTP/1.1 200 OK\r\n{fields}Content-Length: 0\r\n\r\n");
    let chunked = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
    for (head_bytes, reply, limit) in [
        (1 << 16, answer(&many), LimitKind::ResponseFields),
        (512, answer(&wide), LimitKind::ResponseHeadBytes),
        (1 << 16, answer(&line), LimitKind::ResponseLine),
        // Trailers are held to the same two settings.
        (
            1 << 16,
            format!("{chunked}0\r\n{many}\r\n"),
            LimitKind::ResponseFields,
        ),
        (
            1 << 16,
            format!("{chunked}1;{}\r\nx\r\n", "a".repeat(9000)),
            LimitKind::ResponseLine,
        ),
        (
            512,
            format!("{chunked}{}", "1;aaaaaaaa\r\nx\r\n".repeat(99)),
            LimitKind::ResponseHeadBytes,
        ),
    ] {
        let mut cfg = setup();
        cfg.limits
            .response_head_bytes(straumr_http::ResponseHeadBytes(head_bytes))
            .unwrap();
        let error = exchange(cfg, move |s| {
            drop(s.write_all(reply.as_bytes()));
            until_closed(s);
        })
        .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Limit(limit), "{error:?}");
        assert!(std::error::Error::source(&error).is_some());
    }
}
#[cfg(feature = "h2")]
#[test]
fn driver_http2_response_limits() {
    // `:status: 200` and a field that is indexed as often as it takes.
    let block = |n: usize| {
        let mut block = b"\x88\x40\x01a\x7f\x01".to_vec();
        block.extend_from_slice(&[b'b'; 128]);
        block.resize(block.len() + n, 0xbe);
        block
    };
    let error = h2_result(frame(1, 5, 1, &block(500))).unwrap_err();
    let list = ErrorKind::Limit(LimitKind::ResponseHeaderList);
    assert_eq!(error.kind(), list);
    let source = std::error::Error::source(&error).unwrap();
    assert!(source.is::<h2::conn::Rejection>());
    // Too large before it is decoded, which ends the connection.
    let mut blocks = frame(1, 1, 1, &block(16_000));
    for _ in 0..4 {
        blocks.extend(frame(9, 0, 1, &[0xbe; 16_000]));
    }
    let error = h2_result(blocks).unwrap_err();
    assert_eq!(
        error.kind(),
        ErrorKind::Limit(LimitKind::ResponseHeaderBlock)
    );
    let source = std::error::Error::source(&error)
        .unwrap()
        .downcast_ref::<h2::conn::ConnError>()
        .unwrap();
    assert!(matches!(
        source.budget(),
        Some(h2::conn::ConnectionBudget::BlockBytes { limit: 65536, .. })
    ));

    // Each of these frames is allowed, so the server has broken no rule.
    let mut many = frame(1, 1, 1, b"\x88");
    many.extend(frame(9, 0, 1, &[]).repeat(100));
    let priorities = frame(2, 0, 1, &[0; 5]).repeat(5000);
    for (frames, limit) in [
        (many, LimitKind::H2Continuations),
        (priorities, LimitKind::H2ControlFrames),
    ] {
        let error = h2_result(frames).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::Limit(limit));
        let source = std::error::Error::source(&error).unwrap();
        assert!(source.is::<h2::conn::ConnError>());
    }
}

#[test]
fn rejected_host_is_not_retained() {
    let mut pins = AddressPins::default();
    let setting = pins
        .insert("PRIVATE:80", "127.0.0.1:1".parse().unwrap())
        .unwrap_err();
    assert_eq!(setting.id(), ClientSetting::Addresses);
    assert!(!format!("{setting} {setting:?}").contains("PRIVATE"));
}

/// A loopback URL can bypass the configured connector. Route an ordinary
/// host to the peer instead, leaving the connector and clock at their defaults.
#[test]
fn documented_defaults_reach_the_peer_directly() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let client = BlockingClient::try_new(Config {
        addresses: [("example.test", listener.local_addr().unwrap())]
            .try_into()
            .unwrap(),
        ..Config::default()
    })
    .unwrap();
    let peer = thread::spawn(move || {
        let mut s = accept(&listener);
        assert!(head(&mut s).starts_with("get /here http/1.1\r\n"));
        s.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").unwrap();
    });
    let request = Request::get("http://example.test/here").build().unwrap();
    assert_eq!(client.send(request).unwrap().status, 204);
    straumr_test_wait::joined("the peer", patience(), peer);
}

#[test]
fn failed_replacements_leave_valid_settings_usable() {
    let mut cfg = setup();
    let local = "127.0.0.1:1234".parse().unwrap();
    cfg.addresses.insert("localhost", local).unwrap();
    assert_eq!(
        cfg.addresses
            .insert("localhost", "127.0.0.1:0".parse().unwrap()),
        Err(InvalidSetting::Port)
    );
    assert_eq!(cfg.addresses.get("localhost"), Some(local));
    cfg.scheme_policy = SchemePolicy::HttpsOrLoopback;
    cfg.validate().unwrap();
    for host in [
        "localhost",
        "app.localhost.",
        "127.0.0.1",
        "[::1]",
        "[::ffff:7f00:1]",
    ] {
        cfg.addresses
            .insert(host, "192.0.2.1:80".parse().unwrap())
            .unwrap();
        let error = cfg.validate().unwrap_err();
        assert_eq!(
            std::error::Error::source(&error)
                .unwrap()
                .downcast_ref::<InvalidSetting>(),
            Some(&InvalidSetting::NonlocalPin)
        );
        cfg.addresses.remove(host);
    }
    cfg.validate().unwrap();
}
