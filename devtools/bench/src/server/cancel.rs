//! One ordinary response and one cancelled handler per in-memory connection.
//! Both endpoints run on one thread. No socket, external target or peer process.
use crate::common::{Args, Report};
use crate::common::{Origin, Unit};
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

async fn cycle(stage: &mut &'static str) -> Result<(u64, u64), String> {
    let mut app = App::default();
    let ready = Arc::new(Notify::new());
    let started = std::sync::Arc::clone(&ready);
    app.routes.add(
        Method::GET,
        "/",
        BodyLimit(0),
        straumr_server::web::Handler::future(|_| async { Response::new(FinalStatus::OK) }),
    );
    app.routes.add(
        Method::GET,
        "/wait",
        BodyLimit(0),
        straumr_server::web::Handler::future(move |_| {
            started.notify_one();
            std::future::pending::<Response>()
        }),
    );
    let cfg = Config {
        on_disconnect: straumr_server::web::OnDisconnect::EndRequest,
        http2: Some(Http2::default().with_prior_knowledge(true).reset_budget(
            straumr_server::h2::conn::ResetBudget {
                burst: 0,
                per_response: 0,
            },
        )),
        ..Config::default()
    };
    let (tx, rx) = mpsc::sync_channel(16);
    let (mut io, other) = tokio::io::duplex(65536);
    let serving = runtime::serve_connection(
        runtime::Opening::new(cfg).cleartext(other),
        &app,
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
                    c.consume_output(c.output().len())
                        .map_err(|e| e.to_string())?;
                }
                *stage = "handler start";
                ready.notified().await;
                *stage = "retirement";
                c.reset(held, ErrorCode::CANCEL);
            }
            loop {
                while !c.output().is_empty() {
                    io.write_all(c.output()).await.map_err(|e| e.to_string())?;
                    c.consume_output(c.output().len())
                        .map_err(|e| e.to_string())?;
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
    Ok(counts)
}

async fn checked_cycle() -> Result<(u64, u64), String> {
    let mut stage = "setup";
    tokio::time::timeout(crate::process::Step::Drain.limit(), cycle(&mut stage))
        .await
        .map_err(|_| format!("server cancellation timed out during {stage}"))?
}

pub fn run(
    args: &mut Args,
    report: &mut Report,
    setup: straumr_bench::window::Setup,
) -> straumr_bench::window::Completed {
    let count = args.u64("count")?;
    args.finish()?;

    let rt = crate::runtime::current()
        .enable_time()
        .build()
        .map_err(|e| e.to_string())?;
    let mut completed = 0_u64;
    let mut cancelled = 0;
    let mut retired = 0;
    let measured = rt.block_on(async {
        checked_cycle().await?;
        let measuring = setup.open();
        for _ in 0..count {
            let (resets, exhausted) = checked_cycle().await?;
            completed += 1;
            cancelled += resets;
            retired += exhausted;
        }
        let measured = measuring.close();
        Ok::<_, String>(measured)
    })?;
    drop(rt);
    let finished = measured.finish(report);
    for (field, n) in [
        ("connections", completed),
        ("completed", completed),
        ("cancelled", cancelled),
        ("retired", retired),
    ] {
        report.number(field, Origin::Observed, Unit::Count, n);
    }
    Ok(finished)
}

#[tokio::test]
async fn cancel_retires_only_after_a_real_handler_started() {
    checked_cycle().await.unwrap();
}
