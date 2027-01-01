#![cfg(feature = "web")]
use straumr_http_core::h1::{ServerConn, ServerEvent};
use straumr_server::router::{Capture, Router};

fn pairs(captures: Vec<Capture<'_>>) -> Vec<(&str, &str)> {
    captures.into_iter().map(|c| (c.name(), c.raw)).collect()
}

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
                assert_eq!(pairs(route.params), params);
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
fn rest_captures_require_a_name_and_take_the_remaining_path() {
    use straumr_server::Method;
    let mut router = Router::default();
    assert!(router.try_insert(Method::GET, "/files/*", ()).is_err());
    assert!(
        router
            .try_insert(Method::GET, "/files/*name/page", ())
            .is_err()
    );
    router.insert(Method::GET, "/files/*name", ());
    let mut conn = ServerConn::new();
    let wire = b"GET /files/a/b HTTP/1.1\r\nHost: example\r\n\r\n";
    assert_eq!(conn.feed(wire), wire.len());
    let ServerEvent::Request(head) = conn.poll().unwrap() else {
        panic!("expected request head")
    };
    assert_eq!(
        pairs(router.resolve(&head).unwrap().params),
        [("name", "a/b")]
    );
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
#[should_panic(expected = "duplicate route")]
fn insert_panics_on_duplicate_shape() {
    let mut router = Router::default();
    router.insert(straumr_server::Method::GET, "/:id", ());
    router.insert(straumr_server::Method::GET, "/:other", ());
}

#[test]
fn duplicate_shape_preserves_the_original_handlers() {
    use straumr_server::Method;
    let mut router = Router::default();
    router.insert(Method::GET, "/:original", 1);
    router.insert(Method::POST, "/:original", 2);
    assert!(router.try_insert(Method::GET, "/:replacement", 3).is_err());
    for (method, name, value) in [("HEAD", "original", 1), ("POST", "original", 2)] {
        let mut conn = ServerConn::new();
        let wire = format!("{method} /x HTTP/1.1\r\nHost: example\r\n\r\n");
        assert_eq!(conn.feed(wire.as_bytes()), wire.len());
        let ServerEvent::Request(head) = conn.poll().unwrap() else {
            panic!("request expected")
        };
        let matched = router.resolve(&head).unwrap();
        assert_eq!(*matched.value, value);
        assert_eq!(pairs(matched.params), [(name, "x")]);
    }
}
