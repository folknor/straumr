use super::*;
use crate::streaming::Trailers;
use crate::{BodyFraming, FinalStatus, Response, time::Deadline};
use std::{
    sync::atomic::{AtomicUsize, Ordering},
    task::Waker,
};
use straumr_base::time::Timeout;

fn get() -> straumr_http_core::h2::conn::ReplyTo {
    use straumr_http_core::h2::conn::{AfterHeaders, ClientConn, ServerConn};
    let mut client = ClientConn::new(Default::default());
    let mut server = ServerConn::new(Default::default());
    let id = client
        .send_request(
            &super::super::tests::parts(crate::Method::GET),
            AfterHeaders::End,
        )
        .unwrap();
    assert_eq!(server.feed(client.output()), client.output().len());
    while server.poll().unwrap().is_some() {}
    server.reply_to(id).unwrap()
}

#[test]
fn a_reset_only_accounts_for_its_own_upload_error() {
    for failed_first in [false, true] {
        let state = UploadState::duplex(
            BodyFraming::Chunked,
            Deadline::Never,
            &crate::clock::system(),
        );
        if failed_first {
            let _first = state.fail(BodyError::Receive(crate::ReceiveError::TooLarge));
        }
        state.lose(&crate::time::Halt::Lost(crate::failure::Kept::new(
            io::ErrorKind::ConnectionReset.into(),
        )));
        assert!(state.lost());
        if failed_first {
            assert!(matches!(
                state.reports.untold(),
                Some(BodyError::Receive(crate::ReceiveError::TooLarge))
            ));
        }
        assert!(state.reports.untold().is_none());
    }
}

/// What the connection gets of a reply that never has to wait for anything else.
fn sent(mut reply: Reply) -> (Result<(), Failed>, Vec<Part>) {
    let clock = crate::clock::system();
    let state = UploadState::duplex(BodyFraming::None, Deadline::Never, &clock);
    let pace = Timeout::Off;
    let mail = Mail::new(
        straumr_http_core::h2::frame::StreamId::new(1).unwrap(),
        Arc::default(),
        Arc::new(state),
        clock,
        pace,
    );
    let mut page = Page {
        terms: Some(crate::streaming::quiet::Patience::terms(&Config::default())),
        mail: &mail,
        cfg: &Config::default(),
    };
    let (app, whose) = (App::default(), Whose::default());
    let mut stage = Stage::default();
    let send = answer(&mut page, &app, &whose, get(), &mut reply, &mut stage);
    let mut send = std::pin::pin!(send);
    let mut cx = Context::from_waker(Waker::noop());
    let mut parts = Vec::new();
    loop {
        let done = send.as_mut().poll(&mut cx);
        parts.extend(mail.collect());
        if let Poll::Ready(done) = done {
            return (done, parts);
        }
    }
}

/// Its heartbeat is always due, on a clock that stands still. The turn goes back to the
/// connection, which comes again without a call from the source.
#[test]
fn a_source_in_the_middle_of_an_event_is_polled_again_and_keeps_nobody() {
    use crate::{clock::hand, streaming::sse};
    let calls = Arc::new(sse::Calls::default());
    let waker = Waker::from(Arc::clone(&calls));
    let mut cx = Context::from_waker(&waker);
    let clock = hand::clock();
    let state = UploadState::duplex(BodyFraming::None, Deadline::Never, &clock);
    let pace = Timeout::Off;
    let mail = Mail::new(
        straumr_http_core::h2::frame::StreamId::new(1).unwrap(),
        Arc::default(),
        Arc::new(state),
        clock,
        pace,
    );
    let mut cfg = Config {
        silence: Timeout::After(std::time::Duration::from_nanos(1)),
        ..Config::default()
    };
    cfg.transport.clocks = hand::clocks();
    let mut page = Page {
        terms: Some(Patience::terms(&cfg)),
        mail: &mail,
        cfg: &cfg,
    };
    let crate::streaming::reply::ReplyBody::Stream(body) =
        Reply::sse(sse::Unfinished::default()).into_body()
    else {
        panic!("just made")
    };
    let crate::streaming::reply::Source::Async(mut source) = body.source else {
        panic!("it is asynchronous")
    };
    let mut out = [0; 64];
    let first = std::pin::pin!(page.source(&mut source, &mut out)).poll(&mut cx);
    assert!(matches!(first, Poll::Ready(Ok(n)) if n > 0));
    let mut next = std::pin::pin!(page.source(&mut source, &mut out));
    for polls in 1..4 {
        assert!(next.as_mut().poll(&mut cx).is_pending());
        assert_eq!(calls.count(), polls);
    }
}

/// The client could not be told of what comes later.
#[test]
fn the_last_block_waits_for_the_source_and_the_trailers() {
    let late = || io::Error::from(io::ErrorKind::InvalidData);
    for (after, trailers, whole) in [
        (None, Ok("0"), true),
        (Some(Err(late())), Ok("0"), false),
        (Some(Ok(&b"d"[..])), Ok("0"), false),
        (None, Err(late()), false),
    ] {
        let pieces = [Ok(&b"ab"[..]), Ok(b"c")].into_iter().chain(after);
        let pieces = futures_lite::stream::iter(pieces);
        let reply = Reply::chunks(FinalStatus::OK, Some(3), pieces)
            .trailers(async { Ok(Trailers::new().field("grpc-status", trailers?)) });
        let (done, mut parts) = sent(reply);
        assert_eq!(done.is_ok(), whole);
        if whole {
            let last = parts.pop().unwrap();
            assert_eq!(last.block, b"c");
            assert!(matches!(last.end, Some(End::Whole(Some(_)))));
        }
        let [head, first] = &parts[..] else {
            panic!("{} parts", parts.len());
        };
        assert!(head.head.is_some() && head.block.is_empty() && head.end.is_none());
        assert!(first.block == b"ab" && first.end.is_none());
    }
}

#[test]
fn chunks_wait_for_the_previous_block_to_pass_flow_control() {
    blocked_producer(false);
}

#[test]
fn a_blocked_producer_can_finish_after_losing_its_connection() {
    blocked_producer(true);
}

fn blocked_producer(disconnect: bool) {
    let polls = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&polls);
    let pieces = futures_lite::stream::poll_fn(move |_| {
        let n = count.fetch_add(1, Ordering::Relaxed);
        Poll::Ready((n == 0).then(|| Ok(vec![1; BLOCK])))
    });
    let mut reply = Reply::chunks(FinalStatus::OK, None, pieces)
        .trailers(async { Ok(Trailers::new().field("grpc-status", "0")) });
    let clock = crate::clock::system();
    let state = UploadState::duplex(BodyFraming::None, Deadline::Never, &clock);
    let mail = Mail::new(
        straumr_http_core::h2::frame::StreamId::new(1).unwrap(),
        Arc::default(),
        Arc::new(state),
        clock,
        Timeout::Off,
    );
    let mut page = Page {
        terms: Some(crate::streaming::quiet::Patience::terms(&Config::default())),
        mail: &mail,
        cfg: &Config::default(),
    };
    let app = App::default();
    let whose = Whose::default();
    let mut stage = Stage::default();
    let send = answer(&mut page, &app, &whose, get(), &mut reply, &mut stage);
    let mut send = std::pin::pin!(send);
    let mut cx = Context::from_waker(Waker::noop());
    assert!(send.as_mut().poll(&mut cx).is_pending());
    assert!(mail.collect().unwrap().head.is_some());
    assert!(send.as_mut().poll(&mut cx).is_pending());
    assert_eq!(mail.collect().unwrap().block, [1; BLOCK]);
    // The connection has the block but the stream window is shut.
    assert!(send.as_mut().poll(&mut cx).is_pending());
    assert_eq!(polls.load(Ordering::Relaxed), 1);
    if disconnect {
        mail.over();
        assert!(matches!(send.as_mut().poll(&mut cx), Poll::Ready(Err(_))));
        assert_eq!(polls.load(Ordering::Relaxed), 1);
        assert!(mail.collect().is_none());
        return;
    }
    // Only after sending all of it does the connection ask for more.
    assert!(mail.collect().is_none());
    assert!(matches!(send.as_mut().poll(&mut cx), Poll::Ready(Ok(()))));
    assert_eq!(polls.load(Ordering::Relaxed), 2);
    assert!(matches!(
        mail.collect().unwrap().end,
        Some(End::Whole(Some(_)))
    ));
}

/// Whatever was found behind pieces that were joined waits until they are out.
#[test]
fn what_ends_a_joined_block_waits_for_flow_control() {
    for fails in [false, true] {
        let asked = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&asked);
        let end = fails.then(|| Err(io::ErrorKind::InvalidData.into()));
        let pieces = [Ok(&b"ab"[..]), Ok(b"cd")].into_iter().chain(end);
        let pieces = futures_lite::stream::iter(pieces);
        let mut reply = Reply::chunks(FinalStatus::OK, None, pieces).trailers(async move {
            count.fetch_add(1, Ordering::Relaxed);
            Ok(Trailers::new().field("grpc-status", "0"))
        });
        let clock = crate::clock::system();
        let state = UploadState::duplex(BodyFraming::None, Deadline::Never, &clock);
        let pace = Timeout::Off;
        let mail = Mail::new(
            straumr_http_core::h2::frame::StreamId::new(1).unwrap(),
            Arc::default(),
            Arc::new(state),
            clock,
            pace,
        );
        let mut page = Page {
            terms: Some(crate::streaming::quiet::Patience::terms(&Config::default())),
            mail: &mail,
            cfg: &Config::default(),
        };
        let (app, whose) = (App::default(), Whose::default());
        let mut stage = Stage::default();
        let send = answer(&mut page, &app, &whose, get(), &mut reply, &mut stage);
        let mut send = std::pin::pin!(send);
        let mut cx = Context::from_waker(Waker::noop());
        assert!(send.as_mut().poll(&mut cx).is_pending());
        assert!(mail.collect().unwrap().head.is_some());
        assert!(send.as_mut().poll(&mut cx).is_pending());
        assert_eq!(mail.collect().unwrap().block, b"abcd");
        // The connection has the block but the stream window is shut.
        assert!(send.as_mut().poll(&mut cx).is_pending());
        assert_eq!(asked.load(Ordering::Relaxed), 0);
        assert!(mail.collect().is_none());
        let Poll::Ready(done) = send.as_mut().poll(&mut cx) else {
            panic!("nothing else is waited for");
        };
        assert_eq!(done.is_err(), fails);
        assert_eq!(asked.load(Ordering::Relaxed), usize::from(!fails));
    }
}

#[test]
fn trailers_of_a_buffered_reply_wait_for_flow_control() {
    let polls = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&polls);
    let response = Response::new(FinalStatus::OK).body(vec![1_u8; BLOCK + 1]);
    let mut reply = Reply::from(response).trailers(async move {
        count.fetch_add(1, Ordering::Relaxed);
        Ok(Trailers::new().field("grpc-status", "0"))
    });
    let clock = crate::clock::system();
    let state = UploadState::duplex(BodyFraming::None, Deadline::Never, &clock);
    let mail = Mail::new(
        straumr_http_core::h2::frame::StreamId::new(1).unwrap(),
        Arc::default(),
        Arc::new(state),
        clock,
        Timeout::Off,
    );
    let mut page = Page {
        terms: Some(crate::streaming::quiet::Patience::terms(&Config::default())),
        mail: &mail,
        cfg: &Config::default(),
    };
    let app = App::default();
    let whose = Whose::default();
    let mut stage = Stage::default();
    let send = answer(&mut page, &app, &whose, get(), &mut reply, &mut stage);
    let mut send = std::pin::pin!(send);
    let mut cx = Context::from_waker(Waker::noop());
    assert!(send.as_mut().poll(&mut cx).is_pending());
    let first = mail.collect().unwrap();
    assert!(first.head.is_some() && first.end.is_none());
    assert_eq!(first.block.len(), BLOCK);
    // The connection has the block but the stream window is shut.
    assert!(send.as_mut().poll(&mut cx).is_pending());
    assert_eq!(polls.load(Ordering::Relaxed), 0);
    assert!(mail.collect().is_none());
    assert!(matches!(send.as_mut().poll(&mut cx), Poll::Ready(Ok(()))));
    assert_eq!(polls.load(Ordering::Relaxed), 1);
    let last = mail.collect().unwrap();
    assert_eq!(last.block, [1]);
    assert!(matches!(last.end, Some(End::Whole(Some(_)))));
}

#[cfg(test)]
use crate::web::App;
