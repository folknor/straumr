//! Output that a read finds to be lost, as TLS does when it answers the peer in a read.
use super::*;
use io::ErrorKind::BrokenPipe;
use straumr_base::time::Timeout;

const REFUSAL: &[u8] = b"HTTP/1.1 413 Content Too Large\r\nContent-Length: 2\r\n\r\nno";
const EMPTY: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";

/// The reads of the script say it from now on.
fn lose(p: &Pumped) {
    p.script.0.lock().unwrap().loses = Some(BrokenPipe);
}
/// An upload that never gets to its end.
fn stuck() -> Body {
    Body::stream(Gated(Arc::default(), b"~~~"), None)
}
/// The error of the write that was lost.
fn is_the_loss(error: &Error) {
    assert_eq!(error.kind(), ErrorKind::Transport, "{error:?}");
    let cause = std::error::Error::source(error).unwrap();
    assert_eq!(
        cause.downcast_ref::<io::Error>().unwrap().kind(),
        BrokenPipe
    );
}

/// The time is that after a failed write, however often the loss is said.
#[test]
fn an_answer_is_waited_for_after_a_read_that_found_a_loss() {
    for answered in [true, false] {
        for put_off in [false, true] {
            let (mut p, mut call) = pumped(h1, Timeout::Off, stuck());
            p.run();
            lose(&p);
            p.put_off(if put_off { 3 } else { 0 });
            p.run();
            assert!(!p.done && !call.pipe.finished());
            let almost = LAST_ANSWER_TIME - Duration::from_nanos(1);
            p.script.0.lock().unwrap().now += almost;
            p.run();
            assert!(!p.done);
            if answered {
                p.push(REFUSAL);
                p.run();
                let (head, reader) = call.answer().unwrap();
                assert_eq!(head.status.as_u16(), 413);
                assert_eq!(read(reader).0, b"no");
            } else {
                p.script.0.lock().unwrap().now += Duration::from_nanos(1);
                p.run();
                is_the_loss(&call.answer().err().unwrap());
            }
            assert!(p.done);
        }
    }
    #[cfg(feature = "h2")]
    {
        // A transport that never says anything else.
        let (mut p, mut call) = pumped(h2, Timeout::Off, Body::empty());
        p.run();
        lose(&p);
        p.put_off(usize::MAX);
        for _ in 0..PUMP_STEPS_PER_POLL * 3 {
            assert!(p.turn());
        }
        p.script.0.lock().unwrap().now += LAST_ANSWER_TIME;
        p.run();
        is_the_loss(&call.answer().err().unwrap());
    }
}

/// The answer comes in the very read that finds the loss, with its length or up to the end of the
/// connection. It is known by then why the upload goes no further.
#[test]
fn an_answer_beside_a_loss_knows_why_the_upload_was_cut_short() {
    for parts in [&[EMPTY][..], &[b"HTTP/1.1 200 OK\r\n\r\n", b""]] {
        let (mut p, mut call) = pumped(h1, Timeout::Off, stuck());
        p.run();
        if let [head, _] = parts {
            p.push(head);
            p.run();
        }
        lose(&p);
        p.push(parts[parts.len() - 1]);
        p.run();
        let (head, reader) = call.answer().unwrap();
        assert_eq!(head.status.as_u16(), 200);
        let error = Error::from_body(read(reader).1.unwrap_err());
        assert_eq!(error.kind(), ErrorKind::UploadCutShort);
        is_the_loss(source(&error).unwrap());
        assert!(p.done);
    }
}

/// What comes with the loss is wrong as well, and that is not the first failure.
#[test]
fn a_fault_beside_a_loss_does_not_hide_it() {
    let (mut p, mut call) = pumped(h1, Timeout::Off, Body::empty());
    p.run();
    lose(&p);
    p.push(&[EMPTY, b"X"].concat());
    p.run();
    let error = Error::from_body(read(call.answer().unwrap().1).1.unwrap_err());
    is_the_loss(&error);
    assert!(p.done);
}

/// Nobody waits for an answer, so there is no time to wait for one either.
#[test]
fn an_idle_connection_that_finds_a_loss_is_over_at_once() {
    for waiting in [false, true] {
        let (mut p, mut call) = pumped(h1, Timeout::Off, Body::empty());
        p.run();
        p.push(b"HTTP/1.1 204 No Content\r\n\r\n");
        p.run();
        drop(call.answer().unwrap());
        let sent = p.output();
        let next = waiting.then(|| {
            let place = p.entry.reserve(p.script.time()).unwrap();
            queued(place, Deadline::Never, Body::empty())
        });
        lose(&p);
        p.run();
        assert!(p.done);
        assert_eq!(p.output(), sent);
        assert!(p.entry.reserve(p.script.time()).is_none());
        if let Some(mut next) = next {
            let error = next.answer().err().unwrap();
            assert_eq!(error.kind(), ErrorKind::ConnectionClosed);
            is_the_loss(source(&error).unwrap());
            assert_eq!(evidence(&next).dispatch, Dispatch::NotSent);
        }
    }
}

/// The caller of the one that is answered can send again there and then.
#[test]
fn a_connection_that_lost_its_output_is_retired_before_its_answer_is_told() {
    struct Looks(Arc<Capacity>, std::sync::OnceLock<bool>);
    impl std::task::Wake for Looks {
        fn wake(self: Arc<Self>) {
            self.1.get_or_init(|| self.0.drained());
        }
    }
    let (mut p, mut call) = pumped(h1, Timeout::Off, Body::empty());
    p.run();
    let caller = Arc::new(Looks(p.entry.capacity(), std::sync::OnceLock::new()));
    let waker = Arc::clone(&caller).into();
    let mut cx = Context::from_waker(&waker);
    assert!(call.sending.as_mut().poll(&mut cx).is_pending());
    lose(&p);
    p.push(EMPTY);
    p.run();
    assert_eq!(caller.1.get(), Some(&true));
    assert_eq!(call.answer().unwrap().0.status.as_u16(), 200);
}

/// Nothing of the preface and the request, which wait to go out, is offered any more, and that the
/// reads never say anything else does not put off the end.
#[test]
#[cfg(feature = "h2")]
fn a_loss_beside_an_interrupted_read_counts() {
    let (mut p, mut call) = pumped(h2, Timeout::Off, Body::empty());
    lose(&p);
    p.interrupt(Interruptions {
        read: usize::MAX,
        ..Default::default()
    });
    for _ in 0..3 {
        assert!(p.turn());
    }
    assert!(!call.pipe.finished());
    p.script.0.lock().unwrap().now += LAST_ANSWER_TIME;
    for _ in 0..3 {
        p.turn();
    }
    assert!(p.done && p.output().is_empty());
    let error = call.answer().err().unwrap();
    assert_eq!(error.kind(), ErrorKind::ConnectionClosed);
    is_the_loss(source(&error).unwrap());
    assert_eq!(evidence(&call).dispatch, Dispatch::NotSent);
}

/// One read ends an exchange whose upload is not over and another one, while a third waits.
#[test]
#[cfg(feature = "h2")]
fn every_stream_knows_of_a_loss_that_came_beside_its_answer() {
    let (mut p, mut first) = pumped_with(h2, Timeout::Off, stuck(), |cfg| {
        cfg.limits.h2_streams(crate::StreamCount(3)).unwrap();
    });
    p.push(&SETTINGS);
    p.run();
    let [second, late] = [(); 2].map(|()| p.entry.reserve(p.script.time()).unwrap());
    let mut second = queued(second, Deadline::Never, Body::empty());
    p.run();
    let mut late = queued(late, Deadline::Never, Body::empty());
    let sent = p.output();
    lose(&p);
    // `:status: 200` and `:status: 404`, each with the end of its stream.
    let answers = [
        [0, 0, 1, 1, 5, 0, 0, 0, 1, 0x88],
        [0, 0, 1, 1, 5, 0, 0, 0, 3, 0x8d],
    ];
    p.push(&answers.concat());
    p.run();
    let error = Error::from_body(read(first.answer().unwrap().1).1.unwrap_err());
    assert_eq!(error.kind(), ErrorKind::UploadCutShort);
    is_the_loss(source(&error).unwrap());
    let (head, reader) = second.answer().unwrap();
    assert_eq!(head.status.as_u16(), 404);
    assert!(read(reader).1.is_ok());
    assert_eq!(late.refusal(), ErrorKind::ConnectionClosed);
    assert_eq!(evidence(&late).dispatch, Dispatch::NotSent);
    assert_eq!(evidence(&late).reused(), None, "it never began");
    assert!(p.done);
    assert_eq!(p.output(), sent);
}
