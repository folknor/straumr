use super::*;
#[test]
fn driver_auth_and_form() {
    let (url, t) = server(|mut s| {
        let h = head(&mut s);
        assert!(h.contains("authorization: basic dtpw"));
        assert!(h.contains("content-type: application/x-www-form-urlencoded"));
        let mut form = [0; 9];
        s.read_exact(&mut form).unwrap();
        assert_eq!(&form, b"field=a+b");
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ntrue")
            .unwrap();
    });
    let request = Request::builder(Method::POST, &url)
        .basic("u", "p")
        .form(&[("field", "a b")])
        .build()
        .unwrap();
    assert!(
        BlockingClient::try_new(setup())
            .unwrap()
            .send(request)
            .unwrap()
            .json::<bool>()
            .unwrap()
    );
    straumr_test_support::joined("the peer", patience(), t);
}

/// A field that no list of credentials knows can hold one all the same, and so
/// can the path or the query of a URL in it.
#[test]
fn debug_output_has_header_names_and_no_values() {
    let request = Request::get("http://a/path-token?key=query-token")
        .header("referer", "http://b/path-token?key=query-token")
        .bearer("bearer-token")
        .append_header("x-tenant", "first-token")
        .append_header("x-tenant", "second-token")
        .build()
        .unwrap();
    let (url, t) = server(|mut s| {
        head(&mut s);
        s.write_all(
            b"HTTP/1.1 302 Found\r\nLocation: /path-token?key=query-token\r\nX-Tenant: first-token\r\nContent-Length: 0\r\n\r\n",
        )
        .unwrap();
    });
    let response = BlockingClient::try_new(setup())
        .unwrap()
        .send(Request::get(&url).build().unwrap())
        .unwrap();
    straumr_test_support::joined("the peer", patience(), t);
    for shown in [
        format!("{request:?}"),
        format!("{request:#?}"),
        format!("{:?}", *response),
        format!("{:#?}", *response),
    ] {
        assert!(!shown.contains("token"), "{shown}");
        assert!(!shown.contains("127.0.0.1"), "{shown}");
    }
    // Nothing beside the names either, such as a length.
    assert_eq!(
        format!("{request:?}"),
        r#"Request { method: GET, headers: ["referer", "..", "x-tenant", "x-tenant"], .. }"#
    );
    let shown = format!("{:?}", *response);
    let names = r#"headers: ["location", "x-tenant", "content-length"], .. }"#;
    assert!(shown.ends_with(names), "{shown}");
}
#[test]
fn retry_after_accepts_seconds_and_dates() {
    let mut h = HeaderMap::new();
    h.insert("retry-after", "123".parse().unwrap());
    assert_eq!(
        retry_after(&h, SystemTime::UNIX_EPOCH).unwrap(),
        Some(Duration::from_secs(123))
    );
    h.insert(
        "retry-after",
        "Thu, 01 Jan 1970 00:02:03 GMT".parse().unwrap(),
    );
    assert_eq!(
        retry_after(&h, SystemTime::UNIX_EPOCH).unwrap(),
        Some(Duration::from_secs(123))
    );
}
#[test]
fn graph_resumes_at_the_earliest_gap() {
    assert_eq!(
        resume::graph::next_expected(
            &serde_json::json!({"nextExpectedRanges":["10-","2-5"]}),
            resume::CompleteLength(15)
        )
        .unwrap()
        .start,
        resume::ByteOffset(2)
    );
}
#[test]
fn resume_rejects_weak_tags_and_overflow() {
    assert!(
        resume::download("http://localhost", resume::ByteOffset(3), "W/\"x\"")
            .build()
            .is_err()
    );
    assert!(
        resume::upload(
            "http://localhost",
            resume::ByteOffset(u64::MAX),
            resume::CompleteLength(10),
            Body::bytes("a")
        )
        .build()
        .is_err()
    );
}
#[test]
fn multipart_refuses_an_injected_field() {
    let form = Multipart::new().part(
        "file",
        Some("a"),
        "text/plain\r\nInjected: b",
        Body::empty(),
    );
    let request = Request::get("http://localhost").build().unwrap();
    assert!(request.into_builder().multipart(form).build().is_err());
}
#[test]
fn managed_headers_are_reserved() {
    for name in [
        "content-length",
        "transfer-encoding",
        "host",
        "proxy-authorization",
    ] {
        assert!(matches!(
            BlockingClient::default().send(
                Request::get("http://localhost").header(name, "a").build()
                    .unwrap()
            ),
            Err(e) if e.kind() == ErrorKind::Invalid
        ));
    }
}
