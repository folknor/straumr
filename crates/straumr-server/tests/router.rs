use straumr_http_core::{ServerConn, ServerEvent};
use straumr_server::router::Router;

#[test]
fn test_routes_match_method_and_path_and_report_allow() {
    let mut router = Router::default();
    router.insert(straumr_server::Method::GET, "/bench/:name", "read");
    router.insert(straumr_server::Method::POST, "/bench/:name", "write");
    router.insert(straumr_server::Method::GET, "/bench/latest", "latest");
    router.insert(straumr_server::Method::HEAD, "/bench/:name", "metadata");
    router.insert("PROPFIND".parse().unwrap(), "/bench/:name", "properties");
    for (request, expected) in [
        ("GET /bench/latest?probe=abc", Some(("latest", vec![]))),
        (
            "POST /bench/a%2Fb",
            Some(("write", vec![("name", "a%2Fb")])),
        ),
        ("HEAD /bench/latest", Some(("latest", vec![]))),
        ("HEAD /bench/x", Some(("metadata", vec![("name", "x")]))),
        (
            "PROPFIND /bench/x",
            Some(("properties", vec![("name", "x")])),
        ),
        ("GET /unknown", None),
        ("PUT /bench/x", None),
        ("propfind /bench/x", None),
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
            (Err(response), None) if request.ends_with("/bench/x") => {
                assert_eq!(response.status(), 405);
                assert_eq!(
                    response.header_value("allow"),
                    Some(&b"GET, HEAD, POST, PROPFIND"[..])
                );
            }
            (Err(response), None) => assert_eq!(response.status(), 404),
            _ => panic!("unexpected route result"),
        }
    }
}

#[test]
fn asterisks_remain_literal_in_the_standalone_router() {
    let mut router = Router::default();
    router.insert(straumr_server::Method::GET, "/files/*", 1);
    router.insert(straumr_server::Method::GET, "/files/*name", 2);
    router.insert(straumr_server::Method::GET, "/files/*/page", 3);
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

#[test]
fn get_only_route_allows_and_advertises_head() {
    let mut router = Router::default();
    router.insert(straumr_server::Method::GET, "/file", 1);
    for method in ["HEAD", "PUT"] {
        let mut conn = ServerConn::new();
        let wire = format!("{method} /file HTTP/1.1\r\nHost: example\r\n\r\n");
        assert_eq!(conn.feed(wire.as_bytes()), wire.len());
        let ServerEvent::Request(head) = conn.poll().unwrap() else {
            panic!("expected request head");
        };
        match router.resolve(&head) {
            Ok(route) => {
                assert_eq!(method, "HEAD");
                assert_eq!(*route.value, 1);
            }
            Err(response) => {
                assert_eq!(method, "PUT");
                assert_eq!(response.status(), 405);
                assert_eq!(response.header_value("allow"), Some(&b"GET, HEAD"[..]));
            }
        }
    }
}

#[test]
fn replacement_preserves_other_methods_capture_names() {
    use straumr_server::Method;
    let mut router = Router::default();
    router.insert(Method::GET, "/:original", 1);
    router.insert(Method::POST, "/:original", 2);
    router.insert(Method::GET, "/:replacement", 3);
    for (method, name, value) in [("HEAD", "replacement", 3), ("POST", "original", 2)] {
        let mut conn = ServerConn::new();
        let wire = format!("{method} /x HTTP/1.1\r\nHost: example\r\n\r\n");
        assert_eq!(conn.feed(wire.as_bytes()), wire.len());
        let ServerEvent::Request(head) = conn.poll().unwrap() else {
            panic!("request expected")
        };
        let matched = router.resolve(&head).unwrap();
        assert_eq!(*matched.value, value);
        assert_eq!(matched.params, [(name, "x")]);
    }
}
