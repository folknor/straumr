//! A forward proxy can want another login while a head waits for its socket.
use super::*;
use crate::{BeforeWrite, UnsentHead};
use std::sync::Mutex;

/// The login that the proxy wants now, and what the exchange was asked.
#[derive(Default)]
struct Wanted {
    login: Mutex<Option<HeaderValue>>,
    first: std::sync::atomic::AtomicUsize,
    rest: std::sync::atomic::AtomicUsize,
    asked: std::sync::OnceLock<Dispatch>,
}
impl Wanted {
    fn set(&self, login: &str) {
        let login = (!login.is_empty()).then(|| HeaderValue::from_str(login).unwrap());
        *self.login.lock().unwrap() = login;
    }
    fn now(&self) -> Option<HeaderValue> {
        self.login.lock().unwrap().clone()
    }
    fn heard(&self, asked: Dispatch) {
        self.asked.set(asked).expect("one answer");
    }
}
#[derive(Clone)]
struct Hook {
    wanted: Arc<Wanted>,
    login: Option<HeaderValue>,
}
impl ForwardRequest for Hook {
    fn authorize(&mut self, _: &http::Method, _: &str) -> ConnectResult<PreparedForward> {
        self.login = self.wanted.now();
        Ok(PreparedForward {
            header: self.login.clone(),
            exchange: straumr_base::panics::Contained::new(Box::new(self.clone())),
        })
    }
}
impl ForwardExchange for Hook {
    fn before_first_write(&mut self, head: UnsentHead<'_>) -> ConnectResult<BeforeWrite> {
        assert_eq!(head.method, Method::POST);
        assert_eq!(head.uri, "http://example.test/");
        self.wanted.first.fetch_add(1, SeqCst);
        let wanted = self
            .wanted
            .now()
            .filter(|now| self.login.as_ref() != Some(now));
        Ok(wanted.map_or(BeforeWrite::Go, |login| {
            self.login = Some(login.clone());
            BeforeWrite::Replace(login)
        }))
    }
    fn before_write(&mut self) -> ConnectResult<()> {
        self.wanted.rest.fetch_add(1, SeqCst);
        Ok(())
    }
    fn response(
        &mut self,
        _: straumr_http_core::Status,
        _: &[&[u8]],
        asked: Dispatch,
    ) -> ConnectResult<()> {
        self.wanted.heard(asked);
        Ok(())
    }
}

/// A request whose connection takes nothing yet.
fn waiting(login: &str, body: Body, expect: bool) -> (Arc<Wanted>, Pumped, Call) {
    let wanted = Arc::<Wanted>::default();
    wanted.set(login);
    let hook = Box::new(Hook {
        wanted: Arc::clone(&wanted),
        login: None,
    });
    let (w, first) = wired(|cfg, _, _| {
        http1::H1Engine::new(
            cfg,
            Some(straumr_base::panics::Contained::new(forwards_one(hook))),
        )
    });
    let call = queued_as(first, Deadline::Never, body, expect);
    let mut p = pump_of(w);
    p.script.0.lock().unwrap().room = 0;
    p.run();
    (wanted, p, call)
}
impl Pumped {
    fn room(&self, bytes: usize) {
        self.script.0.lock().unwrap().room = bytes;
    }
}

/// One part at once and the other when the gate opens.
struct Parts(Option<&'static [u8]>, Gated);
impl AsyncRead for Parts {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        if let Some(mut part) = self.0.take() {
            return Poll::Ready(io::Read::read(&mut part, out));
        }
        Pin::new(&mut self.1).poll_read(cx, out)
    }
}

/// Whatever the logins were before, the request is the one that would have been made with the last
/// one, body and all.
#[test]
fn a_new_login_leaves_all_else_of_the_request_as_it_was() {
    const LAST: &str = "Digest last";
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Upload {
        Nothing,
        Measured,
        /// All of it lies behind the head, with the end.
        Chunked,
        /// The rest comes when the head is out.
        Open,
        /// It began without the 100 that it waited for.
        Unasked,
    }
    let sends = |upload: Upload, logins: &[&str]| {
        let gate = Arc::new(AtomicBool::new(upload != Upload::Open));
        let parts = Parts(Some(b"one"), Gated(Arc::clone(&gate), b"two"));
        let body = match upload {
            Upload::Nothing => Body::empty(),
            Upload::Measured | Upload::Unasked => Body::bytes("onetwo"),
            Upload::Chunked | Upload::Open => Body::stream(parts, None),
        };
        let (wanted, mut p, mut call) = waiting(logins[0], body, upload == Upload::Unasked);
        if upload == Upload::Unasked {
            p.pass(CONTINUE);
            p.run();
        }
        for login in &logins[1..] {
            wanted.set(login);
            p.run();
            assert!(p.output().is_empty());
        }
        p.room(usize::MAX);
        p.run();
        gate.store(true, SeqCst);
        p.run();
        assert_eq!(evidence(&call).dispatch, Dispatch::Sent, "{upload:?}");
        assert_eq!(wanted.rest.load(SeqCst), 0, "the head went out at once");
        p.push(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        p.run();
        assert!(read(call.answer().unwrap().1).1.is_ok(), "{upload:?}");
        assert!(call.pipe.progress.upload_complete(), "{upload:?}");
        assert_eq!(wanted.asked.get(), Some(&Dispatch::Sent));
        String::from_utf8(p.output()).unwrap()
    };
    for upload in [
        Upload::Nothing,
        Upload::Measured,
        Upload::Chunked,
        Upload::Open,
        Upload::Unasked,
    ] {
        let expected = sends(upload, &[LAST]);
        assert_eq!(expected.matches(LAST).count(), 1);
        assert_eq!(expected.contains("100-continue"), upload == Upload::Unasked);
        let long = format!("Digest {}", "x".repeat(5000));
        for logins in [
            &["Basic dTpw", LAST][..],
            &["", LAST],
            &["Basic dTpw", &long, LAST],
        ] {
            assert_eq!(sends(upload, logins), expected, "{upload:?}");
        }
    }
}

/// The transport stops around the ends of a head that has taken the place of another, and of the
/// body behind it. The proxy is asked for as long as a part of this head is left, and the
/// request has gone with its own last byte.
#[test]
fn a_new_head_ends_where_it_ends() {
    let long = format!("Digest {}", "x".repeat(500));
    for login in ["B", &long] {
        let (_, mut p, _call) = waiting(login, Body::bytes("body"), false);
        p.room(usize::MAX);
        p.run();
        let whole = p.output();
        let head = whole.len() - "body".len();
        for taken in [head - 1, head, whole.len() - 1, whole.len()] {
            let (wanted, mut p, call) = waiting("Basic dTpw", Body::bytes("body"), false);
            wanted.set(login);
            p.run();
            p.room(taken);
            p.run();
            assert_eq!(p.output(), whole[..taken]);
            let all = taken == whole.len();
            let dispatch = if all {
                Dispatch::Sent
            } else {
                Dispatch::MaybeSent
            };
            assert_eq!(evidence(&call).dispatch, dispatch, "{taken} of {head}");
            assert_eq!(call.pipe.progress.upload_complete(), all);
            assert_eq!(wanted.rest.load(SeqCst) > 0, taken < head, "{taken}");
            p.room(usize::MAX);
            p.run();
            assert_eq!(p.output(), whole);
            assert_eq!(evidence(&call).dispatch, Dispatch::Sent);
        }
    }
}

/// From its first byte on the head stays what it is.
#[test]
fn a_head_that_has_begun_is_not_replaced() {
    let (wanted, mut p, call) = waiting("Basic dTpw", Body::empty(), false);
    p.room(1);
    p.run();
    let first = wanted.first.load(SeqCst);
    assert!(first >= 2 && wanted.rest.load(SeqCst) >= 1);
    assert_eq!(evidence(&call).dispatch, Dispatch::MaybeSent);
    wanted.set("Digest late");
    p.room(usize::MAX);
    p.run();
    assert_eq!(wanted.first.load(SeqCst), first);
    let output = String::from_utf8(p.output()).unwrap();
    assert!(output.contains("Basic dTpw") && !output.contains("late"));
}

/// The proxy began to answer before it had the head, so that says nothing of the login in it,
/// also of one that has replaced another meanwhile.
#[test]
fn an_answer_that_began_too_early_is_none_to_the_new_login() {
    let (wanted, mut p, mut call) = waiting("Basic dTpw", Body::empty(), false);
    p.push(b"HTTP/1.1 407 No\r\n");
    p.run();
    wanted.set("Digest new");
    p.room(usize::MAX);
    p.run();
    assert!(p.output().windows(10).any(|w| w == b"Digest new"));
    p.push(b"Content-Length: 0\r\n\r\n");
    p.run();
    assert_eq!(call.answer().unwrap().0.status.as_u16(), 407);
    assert_eq!(wanted.asked.get(), Some(&Dispatch::MaybeSent));
}

/// The caller goes while the head waits. Nothing of either head goes out.
#[test]
fn a_request_that_is_given_up_sends_neither_head() {
    let (wanted, mut p, call) = waiting("Basic dTpw", Body::bytes("body"), false);
    wanted.set("Digest new");
    p.run();
    let pipe = Arc::clone(&call.pipe);
    drop(call);
    p.room(usize::MAX);
    p.run();
    assert!(p.output().is_empty());
    assert_eq!(pipe.progress.dispatch(), Dispatch::NotSent);
    assert_eq!(Arc::strong_count(&wanted), 1, "it holds a turn");
}
