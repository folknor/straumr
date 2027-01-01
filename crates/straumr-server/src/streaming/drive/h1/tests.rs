use super::{memory::Memory, *};
use crate::clock::hand;
use crate::{
    BodyError, EventSink,
    blocking::transport::Conn,
    streaming::{link::Link, quiet::Patience},
};
use crate::{BodyLimit, FailureCause, FinalStatus, ListenerEvent, Method, Response};
#[cfg(test)]
use std::time::Duration;

#[test]
fn parser_failure_reaches_the_body_and_stays_internal() {
    for phase in [Phase::Continue, Phase::Body] {
        let state = UploadState::wire(
            crate::BodyFraming::Length(std::num::NonZeroU64::new(1).unwrap()),
            Deadline::Never,
            &crate::clock::system(),
        );
        let state = Arc::new(state);
        let (reading, writing) = crate::reports::Reading::new(Some(Arc::clone(&state.reports)));
        let (mut upload, mut body) =
            UploadRelay::new(&Config::default(), Arc::clone(&state)).unwrap();
        let mut wire = Memory(&[], Vec::new(), Life::default());
        let mut conn = ServerConn::new();
        let failed = if phase == Phase::Continue {
            // No head has been parsed, so the parser refuses 100 Continue.
            block_on(upload.interim(&mut wire, &mut conn, Deadline::Never)).unwrap_err()
        } else {
            let full = block_on(receive(
                &mut wire,
                &mut conn,
                Wait(Deadline::Never, Budget::Body(crate::UploadLimit::Total)),
                0,
            ))
            .unwrap_err();
            upload.astray(full.at(phase))
        };
        drop(upload);
        assert_eq!(failed.cause, FailureCause::Internal);
        assert_eq!(failed.phase, Some(phase));
        assert!(matches!(
            block_on(body.read(&mut [0], crate::streaming::body::ReadMode::Async)),
            Err(BodyError::Receive(crate::ReceiveError::Invariant))
        ));
        // The workers of the reply hear what the listener does, also one that comes late.
        let (late, another) = crate::reports::Reading::new(Some(Arc::clone(&state.reports)));
        drop((reading, late));
        for writing in [writing, another] {
            assert!(BodyError::of(&writing.error()).is_none());
            assert_eq!(writing.error().kind(), io::ErrorKind::Other);
        }
    }
}

/// The head promises a body, so whoever writes that has to be there first.
#[test]
fn a_body_whose_thread_cannot_be_started_is_a_503() {
    let mut app = App::default();
    app.max_workers(1);
    let (tx, events) = std::sync::mpsc::sync_channel(16);
    let sink = EventSink::new(tx);
    let threads = Threads::of_server(
        straumr_base::time::Timeout::After(Duration::ZERO),
        sink.weak(),
    );
    threads.set_barren(true);
    let later = threads.clone();
    app.routes.add(
        Method::GET,
        "/:nth",
        BodyLimit(0),
        crate::web::Handler::future(move |req| {
            // For the third request there is a thread again, and the only
            // place under the limit has to be free for it.
            later.set_barren(req.param("nth").unwrap().as_str() == "1");
            async { Reply::writer(FinalStatus::OK, Some(2), |out| out.write_all(b"ok")) }
        }),
    );
    let get = |nth| format!("GET /{nth} HTTP/1.1\r\nHost: a\r\n\r\n");
    let gets = [1, 1, 2, 1].map(get).concat();
    let mut bytes = Vec::new();
    let wire = Memory(
        gets.as_bytes(),
        &mut bytes,
        Life::own(
            &Default::default(),
            straumr_base::time::Reading::system(),
            Whose {
                events: sink.weak(),
                ..Default::default()
            },
            Default::default(),
        ),
    );
    let mut info = ContextInfo::default();
    block_on(drive(
        wire,
        Begin::Http1 { prior: None },
        &app,
        &Config::default(),
        &mut info,
        &threads,
    ))
    .unwrap();
    let out = String::from_utf8(bytes).unwrap();
    let statuses: Vec<_> = out.split("HTTP/1.1 ").skip(1).map(|r| &r[..3]).collect();
    assert_eq!(statuses, ["503", "503", "200", "503"], "{out}");
    assert_eq!(out.matches("\r\n\r\nok").count(), 1, "{out}");
    // That the system has none is told once for as long as that is so, and each of
    // those that it has cost their answer.
    let told: Vec<_> = events
        .try_iter()
        .map(|event| match event {
            ListenerEvent::Recovered {
                from: crate::Streak::Worker,
                ..
            } => u64::MAX,
            ListenerEvent::NoThread { kind } => {
                assert_eq!(kind, io::ErrorKind::OutOfMemory.into());
                0
            }
            ListenerEvent::Refused {
                refusal: Refusal::Worker(NoWorker::NoThread(_)),
                total,
                ..
            } => total,
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(told, [0, 1, 2, u64::MAX, 0, 3]);
    assert_eq!(sink.refused(), 3);
}

/// A driver can be dropped where it only lets others run as well.
#[test]
fn web_driver_a_yield_during_an_upload_is_the_bodys_if_it_is_wanted() {
    for (wanted, phase) in [(true, Phase::Body), (false, Phase::Handler)] {
        let mut app = App::default();
        app.routes.add(
            Method::POST,
            "/",
            BodyLimit(9),
            crate::web::Handler::future(move |mut req| async move {
                if wanted {
                    drop(futures_lite::AsyncReadExt::read(req.reader(), &mut [0; 9]).await);
                } else {
                    drop(req);
                }
                std::future::pending::<Response>().await
            }),
        );
        let cfg = Config {
            upload_events: NonZeroUsize::MIN,
            ..Config::default()
        };
        let post = b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 9\r\n\r\nabcd";
        let observed = Life::default();
        let wire = Memory(post, Vec::new(), observed.clone());
        let mut info = ContextInfo::default();
        let threads = Threads::shared();
        let served = Box::pin(drive(
            wire,
            Begin::Http1 { prior: None },
            &app,
            &cfg,
            &mut info,
            &threads,
        ));
        assert!(block_on(futures_lite::future::poll_once(served)).is_none());
        assert_eq!(observed.current(), phase);
    }
}

#[test]
fn web_driver_a_late_success_is_still_silence() {
    struct Late;
    impl futures_lite::AsyncRead for Late {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut task::Context<'_>,
            _: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            hand::pass(Duration::from_secs(1));
            Poll::Ready(Ok(0))
        }
    }
    let cfg = Config {
        silence: straumr_base::time::Timeout::After(Duration::from_secs(1)),
        ..Config::default()
    };
    let mut transport = cfg.transport.clone();
    transport.clocks = hand::clocks();
    let mut socket = Link {
        stream: (),
        io: Conn::standalone(
            transport.clocks.blocking().unwrap(),
            transport,
            hand::now(),
            Whose::default(),
            Default::default(),
        ),
        patience: Patience::of(&cfg),
        on_disconnect: OnDisconnect::Ignore,
        ahead: Ahead::default(),
    };
    let mut source = Reader::plain(Late);
    let failed = socket
        .pull(&mut source, &mut [0], |_, _, _, _| {
            panic!("it was not asked to")
        })
        .unwrap_err();
    assert_eq!(failed.cause, FailureCause::Application);
    assert_eq!(failed.error.kind(), io::ErrorKind::TimedOut);
}

/// The clock can pass both times in one go, or with the very poll that
/// gives the heartbeat.
#[test]
fn web_driver_a_late_heartbeat_is_still_silence() {
    const SECOND: Duration = Duration::from_secs(1);
    /// Has nothing, and takes so long to say so.
    struct Slow(std::vec::IntoIter<u32>);
    impl futures_lite::AsyncRead for Slow {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut task::Context<'_>,
            _: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            hand::pass(SECOND * self.0.next().unwrap());
            Poll::Pending
        }
    }
    for (takes, beats) in [(vec![1, 0], true), (vec![1, 4], false), (vec![5], false)] {
        let cfg = Config {
            silence: straumr_base::time::Timeout::After(SECOND * 5),
            heartbeat: straumr_base::time::Timeout::After(
                crate::NonZeroDuration::new(SECOND).unwrap(),
            ),
            ..Config::default()
        };
        let mut transport = cfg.transport.clone();
        transport.clocks = hand::clocks();
        let mut socket = Link {
            stream: (),
            io: Conn::standalone(
                transport.clocks.blocking().unwrap(),
                transport,
                hand::now(),
                Whose::default(),
                Default::default(),
            ),
            patience: Patience::of(&cfg),
            on_disconnect: OnDisconnect::Ignore,
            ahead: Ahead::default(),
        };
        let crate::streaming::reply::ReplyBody::Stream(body) =
            Reply::sse(Slow(takes.into_iter())).into_body()
        else {
            panic!("just made")
        };
        let reply::Source::Async(mut source) = body.source else {
            panic!("it is asynchronous")
        };
        let mut out = [0; 64];
        let read = socket.pull(&mut source, &mut out, |_, _, _, _| {
            panic!("it was not asked to")
        });
        match read {
            Ok(n) => assert!(beats && out[..n] == *sse::HEARTBEAT),
            Err(failed) => {
                assert!(!beats);
                assert_eq!(failed.error.kind(), io::ErrorKind::TimedOut);
            }
        }
    }
}

/// Has some input, and then nothing for now, its end or a failure.
#[cfg(feature = "tokio")]
struct Sends {
    input: std::io::Cursor<Vec<u8>>,
    then: Option<io::ErrorKind>,
    /// Reads that found no input any more.
    past: Arc<std::sync::atomic::AtomicUsize>,
}
#[cfg(feature = "tokio")]
impl tokio::io::AsyncRead for Sends {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let n = io::Read::read(&mut self.input, buf.initialize_unfilled())?;
        buf.advance(n);
        if n > 0 {
            return Poll::Ready(Ok(()));
        }
        self.past.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        match self.then {
            // Whoever serves it is dropped.
            None => Poll::Pending,
            Some(kind) => Poll::Ready(Err(kind.into())),
        }
    }
}
#[cfg(feature = "tokio")]
impl tokio::io::AsyncWrite for Sends {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut task::Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(data.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut task::Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut task::Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// A thread that sleeps until it gets some of an upload gets all there is, up to a limit. A
/// handler in the task of the connection sleeps on nothing, and gets it as it comes.
#[cfg(feature = "tokio")]
#[tokio::test]
async fn a_synchronous_reader_gets_what_has_arrived_in_one_go() {
    const MOST: usize = tuning::HANDED_OVER;
    let mut app = App::default();
    let (tx, mut reads) = tokio::sync::mpsc::unbounded_channel();
    let also = tx.clone();
    app.routes.add(
        Method::POST,
        "/sync",
        BodyLimit(u64::MAX),
        crate::web::Handler::blocking(move |req| {
            let n = io::Read::read(&mut req.body().blocking(), &mut vec![0; 2 * MOST]);
            tx.send(n.unwrap()).unwrap();
            FinalStatus::OK
        }),
    );
    app.routes.add(
        Method::POST,
        "/async",
        BodyLimit(u64::MAX),
        crate::web::Handler::future(move |mut req| {
            let also = also.clone();
            async move {
                also.send(
                    futures_lite::AsyncReadExt::read(req.reader(), &mut vec![0; 2 * MOST])
                        .await
                        .unwrap(),
                )
                .unwrap();
                FinalStatus::OK
            }
        }),
    );
    let mut first = async |path: &str, size: usize| {
        let head = format!("POST {path} HTTP/1.1\r\nHost: a\r\nContent-Length: 999999\r\n\r\n");
        let stream = Sends {
            input: std::io::Cursor::new([head.as_bytes(), &vec![b'x'; size]].concat()),
            then: None,
            past: Arc::default(),
        };
        let own = (Config::default(), ContextInfo::default());
        let served = runtime::serve_connection(
            runtime::Opening::new(own.0).cleartext(stream),
            &app,
            own.1,
            Default::default(),
        );
        tokio::select! {
            biased;
            read = reads.recv() => read.unwrap(),
            // It has been told of before the answer.
            _ = served => reads.recv().await.unwrap(),
        }
    };
    assert_eq!(first("/sync", MOST - 9).await, MOST - 9);
    let read = first("/sync", 4 * MOST).await;
    assert!((MOST..2 * MOST).contains(&read), "{read}");
    assert!(first("/async", 4 * MOST).await < MOST);
}

/// A failure that shows while more is gathered ends the exchange as one that a demand
/// comes upon, and nobody reads the connection after it.
#[cfg(feature = "tokio")]
#[tokio::test]
async fn a_connection_that_fails_behind_some_of_an_upload_is_not_read_again() {
    for on_disconnect in [OnDisconnect::Ignore, OnDisconnect::EndRequest] {
        let mut app = App::default();
        app.routes.add(
            Method::POST,
            "/",
            BodyLimit(u64::MAX),
            crate::web::Handler::blocking(|req| {
                // It would have been content with this.
                drop(io::Read::read(&mut req.body().blocking(), &mut [0; 9]));
                FinalStatus::OK
            }),
        );
        let past = Arc::<std::sync::atomic::AtomicUsize>::default();
        let post = b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 9999\r\n\r\n";
        let stream = Sends {
            input: std::io::Cursor::new([&post[..], &[b'x'; 6000]].concat()),
            then: Some(io::ErrorKind::ConnectionReset),
            past: Arc::clone(&past),
        };
        let cfg = Config {
            on_disconnect,
            ..Config::default()
        };
        let info = ContextInfo::default();
        let served = runtime::serve_connection(
            runtime::Opening::new(cfg).cleartext(stream),
            &app,
            info,
            Default::default(),
        )
        .await;
        let Err(error) = served else {
            panic!("the upload was cut off");
        };
        // A look at the peer may have come upon it before the handler asked for anything.
        let looked = on_disconnect == OnDisconnect::EndRequest && error.phase == Phase::Handler;
        assert!(looked || error.phase == Phase::Body, "{error:?}");
        if !looked {
            assert_eq!(error.error.kind(), io::ErrorKind::ConnectionReset);
        }
        assert_eq!(past.load(std::sync::atomic::Ordering::Relaxed), 1);
    }
}

#[test]
fn no_upload_thread_counts_once_even_without_a_reply() {
    let cause = straumr_base::Shared::from(io::Error::other("no upload thread"));
    let failure = BodyError::NoThread(cause.clone());
    for (reply, status) in [
        (None, 0),
        (Some(Reply::from(FinalStatus::OK)), 503),
        (Some(Reply::from(failure.clone())), 503),
        (Some(Reply::from(FinalStatus::FORBIDDEN)), 403),
    ] {
        let (tx, events) = std::sync::mpsc::sync_channel(8);
        let sink = EventSink::new(tx);
        let state = Arc::new(UploadState::wire(
            crate::BodyFraming::Length(std::num::NonZeroU64::new(1).unwrap()),
            Deadline::Never,
            &crate::clock::system(),
        ));
        let whose = Whose {
            reports: Some(Arc::clone(&state.reports)),
            events: sink.weak(),
            ..Whose::default()
        };
        drop(state.fail(failure.clone()));
        let settle = Settle::new(&state, &whose, Life::default().limits().clone());
        if let Some(reply) = reply {
            reply.report_refusal(&whose);
            let mut reply = match Body::empty(Arc::clone(&state)).answer().finish(reply) {
                Ok(reply) => reply,
                Err(task) => block_on(task),
            };
            assert_eq!(reply.response().status(), status);
            assert!(reply.response().closes());
            assert!(matches!(
                reply.outcome().upload,
                Some(BodyError::NoThread(_))
            ));
            if status == 503 {
                assert!(matches!(
                    reply.outcome().refusal(),
                    Some(Refusal::Upload(_))
                ));
            } else {
                assert!(reply.outcome().refusal().is_none());
            }
            assert!(reply.outcome().failure().is_none());
            settle.answered();
            reply.report(&whose, |_| false);
        } else {
            drop(settle);
        }
        assert!(state.reports.untold().is_none());
        assert_eq!(sink.refused(), 1);
        assert!(matches!(
            events.try_recv().unwrap(),
            ListenerEvent::Refused {
                refusal: Refusal::Upload(error),
                total: 1,
                ..
            } if straumr_base::Shared::ptr_eq(&error, &cause)
        ));
        assert!(events.try_recv().is_err());
    }
}

#[test]
fn only_the_wire_plan_can_promise_room_for_trailers() {
    let mut app = App::default();
    app.routes.add(
        Method::GET,
        "/",
        BodyLimit(0),
        crate::web::Handler::future(|_| async {
            Reply::stream(FinalStatus::OK, None, &b"rows"[..])
                .trailers(async { panic!("no room for trailers") })
        }),
    );
    let wire = block_on(app.exchange(b"GET / HTTP/1.0\r\n\r\n", Config::default())).unwrap();
    assert!(wire.ends_with(b"\r\n\r\nrows"));
    let wire =
        block_on(app.exchange(b"HEAD / HTTP/1.1\r\nHost: a\r\n\r\n", Config::default())).unwrap();
    assert!(wire.ends_with(b"\r\n\r\n"));
}

#[cfg(test)]
use crate::web::App;
