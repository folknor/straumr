//! What this layer tells the diagnostics besides what the events of a server say.
use crate::telemetry::Event;
#[cfg(feature = "tokio")]
use crate::web::App;
#[cfg(unix)]
use std::io;
#[cfg(feature = "tokio")]
use std::{sync::Arc, time::Duration};

straumr_test_wait::isolated_test!(
    web_diagnostics_reach_the_observer,
    run_web_diagnostics_reach_the_observer
);

fn run_web_diagnostics_reach_the_observer() {
    thread_local! {
        static EVENTS: std::cell::RefCell<Vec<Event>> =
            const { std::cell::RefCell::new(Vec::new()) };
    }
    straumr_diagnostics::set_observer(|event| {
        let Some(event) = event.get::<Event>() else {
            return;
        };
        match event {
            Event::ServerPathLockUnavailable { .. }
            | Event::ServerSocketCleanupFailed { .. }
            | Event::ServerEvicted { .. } => {
                EVENTS.with(|events| events.borrow_mut().push(event));
            }
            #[cfg(feature = "tokio")]
            Event::ServerRequestTimeout { .. } => {
                EVENTS.with(|events| events.borrow_mut().push(event));
            }
            _ => {}
        }
    })
    .expect("only observer in the unit test binary");
    let mut expected = Vec::new();
    #[cfg(feature = "tokio")]
    let connection = |id, listener| crate::model::ServerConnection {
        server: None,
        id,
        listener: crate::ListenerId(listener),
    };
    #[cfg(unix)]
    {
        let error = io::Error::from(io::ErrorKind::WouldBlock);
        let scratch = straumr_test_base::Scratch::new("unlocked");
        // It cannot be opened as a file.
        let lock = crate::local::lock_name(&scratch.path().join("s.sock")).unwrap();
        std::fs::create_dir(&lock).unwrap();
        let error_code = io::Error::from(rustix::io::Errno::ISDIR);
        assert_eq!(error_code.kind(), io::ErrorKind::IsADirectory);
        let kind = (&error_code).into();
        let bound = crate::local::bind(scratch.path().join("s.sock")).unwrap();
        let binding = bound.1.binding;
        drop(bound);
        crate::local::cleanup_failed(binding, &error);
        // Once to bind the path and once to remove it.
        use crate::model::PathOperation;
        expected.extend(
            [PathOperation::Bind, PathOperation::Cleanup].map(|operation| {
                Event::ServerPathLockUnavailable {
                    binding,
                    operation,
                    kind,
                }
            }),
        );
        expected.push(Event::ServerSocketCleanupFailed {
            binding,
            kind: (&error).into(),
        });
    }
    #[cfg(feature = "tokio")]
    {
        let mut app = App::default();
        app.routes.layer(|_, next| async move {
            let replacement = crate::web::Request::build(crate::Method::GET, "/")
                .header("host", "a")
                .body("")
                .unwrap();
            next.run(replacement).await
        });
        app.request_timeout(straumr_base::time::Timeout::After(Duration::ZERO));
        let request = crate::web::Request::build(crate::Method::GET, "/")
            .header("host", "a")
            .info(super::ContextInfo {
                connection: crate::test_key(7, 2).info(crate::Peer::InProcess),
                ..Default::default()
            })
            .body("")
            .unwrap();
        let reply = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap()
            .block_on(app.call(request));
        assert!(reply.outcome().timed_out());
        assert_eq!(reply.response().status(), 503);
        expected.push(Event::ServerRequestTimeout {
            connection: connection(Some(crate::test_id(7)), 2),
            stream: None,
        });
        // Even with the same listener number and no connection id, the
        // owning server is known. A replacement request cannot change it.
        for _ in 0..2 {
            let counts = Arc::new(crate::events::Counts::of_server());
            let server = counts.server();
            let sink = crate::EventSink::counting(counts);
            let owner = super::Whose {
                events: sink.weak(),
                ..Default::default()
            };
            let info = super::ContextInfo {
                connection: crate::ConnectionInfo {
                    listener: crate::ListenerId(2),
                    ..Default::default()
                },
                ..Default::default()
            };
            let driver = super::request::Connection {
                info: &info,
                threads: &super::Threads::shared(),
                cfg: &super::Config::default(),
            };
            let head = crate::web::Request::build(crate::Method::GET, "/")
                .header("host", "a")
                .body("")
                .unwrap()
                .into_head();
            let (state, mut whose) = driver.start(
                crate::BodyFraming::None,
                super::request::Mode::Duplex(Arc::default()),
                &owner,
            );
            whose.stream = crate::StreamId::new(3);
            let request = driver
                .prepare(head, &whose, Some(straumr_http_core::Scheme::Http), false)
                .attach(super::Body::empty(state));
            assert!(
                futures_lite::future::block_on(app.call(crate::web::Request::delivered(request)))
                    .outcome()
                    .timed_out()
            );
            expected.push(Event::ServerRequestTimeout {
                connection: crate::model::ServerConnection {
                    server,
                    ..connection(None, 2)
                },
                stream: crate::StreamId::new(3),
            });
        }
        super::runtime::evict_idle_connection();
        expected.push(Event::ServerEvicted {
            connection: connection(Some(crate::test_id(1)), 3),
        });
    }
    EVENTS.with(|events| assert_eq!(*events.borrow(), expected));
}
