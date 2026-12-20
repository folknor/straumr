use straumr_server::{ServerConn, ServerEvent, router::Router};

#[test]
fn test_routes_match_method_and_path_and_report_allow() {
    let mut router = Router::default();
    router.insert("GET", "/bench/:name", "read");
    router.insert("POST", "/bench/:name", "write");
    router.insert("GET", "/bench/latest", "latest");
    for (request, expected) in [
        ("GET /bench/latest?probe=abc", Some(("latest", vec![]))),
        (
            "POST /bench/a%2Fb",
            Some(("write", vec![("name", "a%2Fb")])),
        ),
        ("GET /unknown", None),
        ("PUT /bench/x", None),
    ] {
        let mut conn = ServerConn::new();
        let wire = format!("{request} HTTP/1.1\r\nHost: example\r\n\r\n");
        assert_eq!(conn.feed(wire.as_bytes()), wire.len());
        let ServerEvent::Request(head) = conn.poll().unwrap() else {
            panic!("expected request head")
        };
        match (router.resolve(&head), expected) {
            (Ok(route), Some((value, params))) => {
                assert_eq!(*route.value, value);
                assert_eq!(route.params, params);
            }
            (Err(response), None) if request.starts_with("PUT") => {
                assert_eq!(response.status(), 405);
                assert_eq!(response.header_value("allow"), Some(&b"GET, POST"[..]));
            }
            (Err(response), None) => assert_eq!(response.status(), 404),
            _ => panic!("unexpected route result"),
        }
    }
}

#[test]
fn asterisks_remain_literal_in_the_standalone_router() {
    let mut router = Router::default();
    router.insert("GET", "/files/*", 1);
    router.insert("GET", "/files/*name", 2);
    router.insert("GET", "/files/*/page", 3);
    for (path, value) in [
        ("*", Some(1)),
        ("*name", Some(2)),
        ("*/page", Some(3)),
        ("a", None),
    ] {
        let mut conn = ServerConn::new();
        let wire = format!("GET /files/{path} HTTP/1.1\r\nHost: example\r\n\r\n");
        assert_eq!(conn.feed(wire.as_bytes()), wire.len());
        let ServerEvent::Request(head) = conn.poll().unwrap() else {
            panic!()
        };
        assert_eq!(router.resolve(&head).ok().map(|r| *r.value), value);
    }
}
