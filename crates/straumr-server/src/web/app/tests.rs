use super::*;
use crate::BodyLimit;

#[test]
fn nested_cors_respects_existing_variation() {
    let mut app = App::default();
    app.permissive_cors();
    for existing in ["*", "Accept, oRiGiN", "Accept"] {
        let response = Response::new(crate::FinalStatus::OK)
            .header("vary", "Accept-Encoding")
            .header("Vary", existing);
        let reply = app.decorate(app.decorate(response.into()));
        let fields: Vec<_> = reply.response().header_list("vary").collect();
        let mut expected = vec![b"Accept-Encoding".as_slice()];
        expected.extend(existing.split(", ").map(str::as_bytes));
        assert_eq!(fields, expected);
    }
}

#[test]
fn a_promise_alone_cannot_supply_get() {
    use crate::{FinalStatus, Method};
    use futures_lite::future::block_on;

    let mut app = App::default();
    app.routes.add(
        Method::GET,
        "/",
        BodyLimit(0),
        crate::web::Handler::future(|_| async { Reply::promised(FinalStatus::OK, 37) }),
    );
    for (method, status) in [(Method::HEAD, 200), (Method::GET, 500)] {
        let request = Request::build(method, "/")
            .header("host", "localhost")
            .body("")
            .unwrap();
        let reply = block_on(app.call(request));
        assert_eq!(reply.response().status(), status);
        if status == 200 {
            assert_eq!(reply.outgoing_body(), crate::OutgoingBody::Length(37));
            assert!(reply.outcome().failure().is_none());
        } else {
            assert!(reply.outcome().failure().is_some());
        }
    }
}

#[test]
fn a_promise_has_no_source_even_if_a_filter_forgets_its_length() {
    use crate::{
        FinalStatus, Method, OutgoingBody,
        web::{BodyFilter, MetadataOnly},
    };
    struct Unknown;
    impl BodyFilter for Unknown {
        fn push(&mut self, _: &[u8], _: &mut Vec<u8>) -> std::io::Result<()> {
            panic!("no source")
        }
        fn finish(&mut self, _: &mut Vec<u8>) -> std::io::Result<()> {
            panic!("no source")
        }
    }
    let mut cached = Reply::promised(FinalStatus::NOT_MODIFIED, 37);
    cached.for_method(&Method::GET);
    assert_eq!(cached.outgoing_body(), OutgoingBody::Length(37));
    assert!(cached.body_bytes().is_none());
    let error = cached.write_to(&mut Vec::new()).unwrap_err();
    assert!(error.get_ref().unwrap().is::<MetadataOnly>());
    for method in [Method::GET, Method::HEAD] {
        let mut reply = Reply::promised(FinalStatus::OK, 37).filter_body(Unknown);
        reply.for_method(&method);
        if method == Method::HEAD {
            assert_eq!(reply.outgoing_body(), OutgoingBody::Empty);
            assert!(reply.body_bytes().is_none());
        } else {
            assert_eq!(reply.response().status(), 500);
            assert!(
                reply
                    .outcome()
                    .failure()
                    .unwrap()
                    .get_ref()
                    .unwrap()
                    .is::<MetadataOnly>()
            );
        }
    }
}

#[test]
fn a_promised_length_ends_at_the_head() {
    use crate::{FinalStatus, Method, web::Config};
    use futures_lite::future::block_on;
    for (method, status) in [
        ("GET", FinalStatus::NOT_MODIFIED),
        ("HEAD", FinalStatus::OK),
    ] {
        let mut app = App::default();
        app.routes.add(
            Method::GET,
            "/",
            BodyLimit(0),
            crate::web::Handler::future(move |_| async move { Reply::promised(status, 37) }),
        );
        let request = format!("{method} / HTTP/1.1\r\nHost: a\r\n\r\n");
        let wire = block_on(app.exchange(request.as_bytes(), Config::default())).unwrap();
        let wire = std::str::from_utf8(&wire).unwrap();
        assert!(
            wire.starts_with(&format!("HTTP/1.1 {} ", status.as_u16())),
            "{wire}"
        );
        assert!(wire.contains("\r\ncontent-length: 37\r\n"), "{wire}");
        assert!(wire.ends_with("\r\n\r\n"), "{wire}");
    }
}
