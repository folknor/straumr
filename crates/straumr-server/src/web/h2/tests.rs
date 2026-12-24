use super::*;
use crate::{BodyLimit, FinalStatus, Method, Response, h2::conn::ClientConn};
use futures_lite::future::block_on;
use straumr_http_core::{
    Authority, OriginForm,
    h2::conn::{RequestMarks, RequestParts, Scheme},
};

/// Only a wait for the peer counts, and a block starts it again.
#[test]
fn a_stall_counts_the_wait_alone_and_until_the_next_block() {
    let start = Instant::now();
    let at = |ms| start + Duration::from_millis(ms);
    let budget = Duration::from_millis(100);
    let mut stall = Stall::default();
    assert_eq!(stall.end(budget), Deadline::NEVER);
    stall.watch(true, at(0));
    assert_eq!(stall.end(budget), Deadline::at(at(100)));
    // Less than a block changes nothing.
    stall.moved(BLOCK - 1);
    stall.watch(true, at(10));
    assert_eq!(stall.end(budget), Deadline::at(at(100)));
    // The application is what holds it up, and that time is not the peer's.
    stall.watch(false, at(40));
    assert_eq!(stall.end(budget), Deadline::NEVER);
    stall.watch(true, at(1000));
    assert_eq!(stall.end(budget), Deadline::at(at(1060)));
    stall.moved(1);
    stall.watch(true, at(1050));
    assert_eq!(stall.end(budget), Deadline::at(at(1150)));
    assert_eq!(stall.end(Duration::MAX), Deadline::NEVER);
}

/// The preface is refused as before unless the application vouches for it.
#[test]
fn an_exchange_in_memory_speaks_what_the_input_does() {
    let mut app = App::default();
    app.route(Method::GET, "/a", BodyLimit(0), |req| async move {
        let host = req.head.view().header("host").unwrap().to_vec();
        Response::new(FinalStatus::OK).body(host)
    });
    let mut client = ClientConn::new(crate::h2::conn::Config::default());
    let mut ask = |path: &str| {
        let parts = RequestParts {
            method: Method::GET,
            scheme: Scheme::Http,
            authority: Authority::parse("example.com").unwrap(),
            path: OriginForm::parse(path),
            fields: &[],
            marks: RequestMarks::default(),
        };
        client.send_request(&parts, true).unwrap()
    };
    let streams = [ask("/a"), ask("/b")];
    let input = client.output().to_vec();
    client.consume_output(input.len());

    let refused = block_on(app.exchange(&input, Config::default())).unwrap();
    assert!(refused.starts_with(b"HTTP/1.1 505 "), "{refused:?}");

    let http2 = Http2 {
        prior_knowledge: true,
        ..Http2::default()
    };
    let config = Config {
        http2: Some(http2),
        ..Config::default()
    };
    let mut output = &block_on(app.exchange(&input, config)).unwrap()[..];
    let (mut statuses, mut body) = (Vec::new(), Vec::new());
    while !output.is_empty() {
        let taken = client.feed(output);
        output = &output[taken..];
        while let Some(event) = client.poll().unwrap() {
            match event {
                Event::Response { stream, status, .. } => {
                    statuses.push((stream, status.status.as_u16()));
                }
                Event::Data { stream, data, .. } if stream == streams[0] => {
                    body.extend_from_slice(data);
                }
                _ => {}
            }
        }
    }
    statuses.sort_unstable_by_key(|(stream, _)| stream.value());
    assert_eq!(statuses, [(streams[0], 200), (streams[1], 404)]);
    assert_eq!(body, b"example.com");
}
