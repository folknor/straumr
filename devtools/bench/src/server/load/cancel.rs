//! One ordinary response and one cancelled handler per in-memory connection.
//! Both endpoints run on one thread. No socket, external target or peer process.
use crate::common::{Args, Markers, Outcome, Phases, Report};
use std::sync::{Arc, mpsc};
use straumr_http_core::{
    Authority, OriginForm, Scheme,
    h2::{
        ErrorCode,
        conn::{self, ClientConn, Event, RequestMarks, RequestParts, RequestTarget},
    },
};
use straumr_server::{
    BodyLimit, Cancelled, EventSink, FailureCause, FinalStatus, Http2Error, ListenerEvent, Method,
    Response,
    web::{App, Config, Http2, runtime},
};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    sync::Notify,
};

async fn cycle(stage: &mut &'static str) -> Outcome {
    let mut app = App::default();
    let ready = Arc::new(Notify::new());
    let started = std::sync::Arc::clone(&ready);
    app.route(Method::GET, "/", BodyLimit(0), |_| async {
        Response::new(FinalStatus::OK)
    });
    app.route(Method::GET, "/wait", BodyLimit(0), move |_| {
        started.notify_one();
        std::future::pending::<Response>()
    });
    let cfg = Config {
        on_disconnect: straumr_server::web::OnDisconnect::EndRequest,
        http2: Some(
            Http2::default()
                .with_prior_knowledge(true)
                .reset_budget(0, 0),
        ),
        ..Config::default()
    };
    let (tx, rx) = mpsc::sync_channel(16);
    let (mut io, other) = tokio::io::duplex(65536);
    let serving = runtime::serve_connection(
        other,
        &app,
        cfg,
        Default::default(),
        EventSink::new(tx).into(),
    );
    let client = async {
        let mut c = ClientConn::new(conn::Config::default().auto_release(true));
        let get = |c: &mut ClientConn, path: &'static str| {
            c.send_request(
                &RequestParts {
                    target: RequestTarget::origin(
                        Method::GET,
                        Scheme::Http,
                        Authority::parse("localhost").unwrap(),
                        OriginForm::parse(path).unwrap(),
                    )
                    .unwrap(),
                    fields: &[],
                    marks: RequestMarks::default(),
                },
                straumr_http_core::h2::conn::AfterHeaders::End,
            )
            .map_err(|e| format!("request: {e:?}"))
        };
        *stage = "response";
        let first = get(&mut c, "/")?;
        let mut ok = false;
        let mut ended = false;
        let mut retired = false;
        let mut buf = [0; 4096];
        for phase in 0..2 {
            if phase == 1 {
                let held = get(&mut c, "/wait")?;
                while !c.output().is_empty() {
                    io.write_all(c.output()).await.map_err(|e| e.to_string())?;
                    c.consume_output(c.output().len());
                }
                *stage = "handler start";
                ready.notified().await;
                *stage = "retirement";
                c.reset(held, ErrorCode::CANCEL);
            }
            loop {
                while !c.output().is_empty() {
                    io.write_all(c.output()).await.map_err(|e| e.to_string())?;
                    c.consume_output(c.output().len());
                }
                let n = io.read(&mut buf).await.map_err(|e| e.to_string())?;
                if n == 0 && retired {
                    return Ok(());
                }
                if n == 0 {
                    return Err("missing HTTP/2 response or GOAWAY".to_owned());
                }
                let mut input = &buf[..n];
                while !input.is_empty() {
                    let used = c.feed(input);
                    input = &input[used..];
                    let mut progress = used > 0;
                    while let Some(event) = c.poll().map_err(|e| format!("poll: {e:?}"))? {
                        progress = true;
                        match event {
                            Event::Response {
                                stream,
                                status,
                                end_stream,
                                ..
                            } if stream == first && status.status.as_u16() == 200 => {
                                ok = true;
                                ended = end_stream;
                            }
                            Event::Data {
                                stream,
                                data,
                                end_stream,
                                ..
                            } if stream == first && data.is_empty() => ended = end_stream,
                            Event::GoAway {
                                code: ErrorCode::NO_ERROR,
                            } if phase == 1 => retired = true,
                            Event::Response { .. }
                            | Event::Data { .. }
                            | Event::GoAway { .. }
                            | Event::Reset { .. } => return Err("unexpected server reply".into()),
                            _ => {}
                        }
                    }
                    if !progress {
                        return Err("stalled HTTP/2 client".into());
                    }
                }
                // GOAWAY is followed by a confirmation exchange. Keep driving
                // the client through EOF so its acknowledgement reaches the server.
                if retired {
                    *stage = "shutdown confirmation";
                }
                if phase == 0 && ok && ended {
                    break;
                }
            }
        }
        Err("connection did not retire".to_owned())
    };
    let (result, ()) = tokio::try_join!(
        async { serving.await.map_err(|e| format!("serve: {e:?}")) },
        client
    )?;
    if result.is_some() {
        return Err("unexpected handoff".into());
    }
    let mut counts = (0, 0);
    for event in rx.try_iter() {
        if let ListenerEvent::Failure { cause, .. } = event {
            match cause {
                FailureCause::Cancelled(Cancelled::PeerReset(ErrorCode::CANCEL)) => counts.0 += 1,
                FailureCause::Http2(Http2Error::ResetsSpent) => counts.1 += 1,
                other => return Err(format!("unexpected failure: {other:?}")),
            }
        }
    }
    if counts != (1, 1) {
        return Err(format!("cancellations and retirements: {counts:?}"));
    }
    Ok(())
}

async fn checked_cycle() -> Outcome {
    let mut stage = "setup";
    tokio::time::timeout(straumr_test_support::patience(), cycle(&mut stage))
        .await
        .map_err(|_| format!("server cancellation timed out during {stage}"))?
}

pub fn run(args: &mut Args, report: &mut Report, markers: &Markers) -> Outcome {
    let count = args.bounded("count", 1, 100000)?;
    args.finish()?;
    let mut phases = Phases::start(markers);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .map_err(|e| e.to_string())?;
    rt.block_on(async {
        checked_cycle().await?;
        phases.open_window();
        for _ in 0..count {
            checked_cycle().await?;
        }
        phases.close_window();
        Ok::<_, String>(())
    })?;
    drop(rt);
    phases.finish(report);
    for field in ["connections", "completed", "cancelled", "retired"] {
        report.put(field, count);
    }
    Ok(())
}

#[tokio::test]
async fn peer_cancel_retires_only_after_a_real_handler_started() {
    checked_cycle().await.unwrap();
}
