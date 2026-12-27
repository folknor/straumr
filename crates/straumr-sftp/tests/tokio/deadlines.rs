use super::*;

#[test]
fn time_limits_hold() {
    run(async {
        let options = SessionOptions {
            connect_timeout: straumr_sftp::SessionTimeout::new(Duration::from_millis(200)).unwrap(),
            ..quick()
        };
        let started = Instant::now();
        let mut command = straumr_test_support::require_peer("sleep");
        command.arg("30");
        let error = Sftp::from_command(command, options).await.unwrap_err();
        assert!(matches!(error, Error::TimedOut { .. }), "{error}");

        let mut sftp = connect().await;
        sftp.set_deadline(Duration::from_millis(200));
        let error = sftp
            .download_with(
                common::remote("/dev/zero"),
                tokio::io::sink(),
                &DownloadOptions {
                    length: straumr_sftp::Length::UntilEof,
                    ..DownloadOptions::default()
                },
                &mut DownloadCheckpoint::default(),
            )
            .await
            .unwrap_err();
        assert!(matches!(error, Error::TimedOut { .. }), "{error}");
        assert!(matches!(
            sftp.stat(common::remote("/")).await,
            Err(Error::Disconnected)
        ));
        assert!(started.elapsed() < Duration::from_secs(3));
    });
}

#[test]
fn the_deadline_wakes_an_upload_that_waits_for_its_source() {
    run(async {
        let mut sftp = connect().await;
        let dir = Scratch::new();
        let (source, _writer) = tokio::io::duplex(10);
        sftp.set_deadline(Duration::from_millis(100));
        let path = dir.remote("f");
        let (sftp, result) = in_a_task(async move {
            let result = sftp.upload(path, source).await;
            (sftp, result)
        })
        .await;
        assert!(matches!(result, Err(Error::TimedOut { .. })));
        assert!(!sftp.is_usable());
    });
}

/// A deadline no timer can be set for is still only a distant one, for a source
/// and a sink that both make the session wait.
#[test]
fn the_last_instant_of_the_clock_is_a_usable_deadline() {
    run(async {
        let mut sftp = connect().await;
        let dir = Scratch::new();
        sftp.set_deadline(Duration::MAX - Duration::from_nanos(1));
        let content = pattern(1000);

        let (source, mut writer) = tokio::io::duplex(10);
        let late = content.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(10)).await;
            writer.write_all(&late).await.unwrap();
        });
        assert_eq!(sftp.upload(dir.remote("f"), source).await.unwrap(), 1000);

        let (sink, mut reader) = tokio::io::duplex(10);
        let got = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(10)).await;
            let mut got = Vec::new();
            reader.read_to_end(&mut got).await.unwrap();
            got
        });
        sftp.download_with(
            dir.remote("f"),
            sink,
            &DownloadOptions::default(),
            &mut DownloadCheckpoint::default(),
        )
        .await
        .unwrap();
        assert!(got.await.unwrap() == content);
        sftp.close().await.unwrap();
    });
}

/// Never has anything, and notes when it is asked.
struct Silent<'a>(&'a mut Vec<tokio::time::Instant>);

impl AsyncRead for Silent<'_> {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.get_mut().0.push(tokio::time::Instant::now());
        Poll::Pending
    }
}

/// The timer goes no further than a day at a time. A wake in between is not the
/// deadline, and the source is asked again.
#[test]
fn a_deadline_days_away_is_met_when_it_comes() {
    let now = || tokio::time::Instant::now().into_std();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .unwrap();
    runtime.block_on(async {
        let mut sftp = scripted(&[], |r| async move {
            Some(match r.kind {
                OPEN => handle(r.id, b"h"),
                _ => status(r.id, StatusCode::OpUnsupported.as_raw()),
            })
        })
        .await;
        let day = straumr_time::MAX_WAIT;
        let start = now();
        let end = start + day * 5 / 2;
        sftp.set_deadline(end - start);
        let mut asked = Vec::new();
        let upload = sftp.upload(common::remote("/a"), Silent(&mut asked));
        let error = tokio::time::timeout(day * 4, upload)
            .await
            .expect("woken for the deadline")
            .unwrap_err();
        assert!(
            matches!(
                error,
                Error::TimedOut {
                    limit: straumr_sftp::Timeout::Deadline,
                    ..
                }
            ),
            "{error}"
        );
        let slack = Duration::from_millis(5);
        assert!(now() >= end && now() < end + slack);
        for step in [start + day, start + day * 2] {
            let near = |at: &tokio::time::Instant| {
                let at = at.into_std();
                at >= step && at < step + slack
            };
            assert!(asked.iter().any(near), "{asked:?}");
        }
    });
}

/// Opens files, and never answers a STAT.
async fn mute(options: SessionOptions) -> Sftp {
    scripted_with(options, &[], |r| async move {
        match r.kind {
            OPEN => Some(handle(r.id, b"h")),
            STAT => std::future::pending().await,
            _ => Some(status(r.id, StatusCode::OpUnsupported.as_raw())),
        }
    })
    .await
}

/// Run an operation as a task of its own. A time limit around the operation
/// itself would poll it once more when it ends, and hide a wake that was lost.
async fn in_a_task<T: Send + 'static>(operation: impl Future<Output = T> + Send + 'static) -> T {
    tokio::time::timeout(straumr_test_support::patience(), tokio::spawn(operation))
        .await
        .expect("woken by the clock")
        .unwrap()
}

#[test]
fn a_moved_clock_wakes_an_upload_that_waits_for_its_source() {
    run(async {
        let clock = HandClock::new();
        let mut sftp = mute(on(&clock)).await;
        let hour = Duration::from_secs(3600);
        sftp.set_deadline(hour);
        let (source, _writer) = tokio::io::duplex(10);
        // Everything before the source waits no longer than the idle timeout.
        clock.run_out(hour, || true);
        let error = in_a_task(async move { sftp.upload(common::remote("/a"), source).await })
            .await
            .unwrap_err();
        assert!(
            matches!(
                error,
                Error::TimedOut {
                    limit: Timeout::Deadline,
                    ..
                }
            ),
            "{error}"
        );
        assert_eq!(clock.sleeps(), 0);
    });
}

#[test]
fn a_moved_clock_wakes_every_wait_for_the_server() {
    let second = Duration::from_secs(1);
    run(async {
        let clock = HandClock::new();
        clock.run_out(5 * second, || true);
        let (client, _server) = tokio::io::duplex(100);
        let (read, write) = tokio::io::split(client);
        let options = on(&clock);
        let error = in_a_task(async move { Sftp::from_io(read, write, options).await })
            .await
            .unwrap_err();
        assert!(
            matches!(
                error,
                Error::TimedOut {
                    limit: Timeout::Connect,
                    ..
                }
            ),
            "{error}"
        );

        let clock = HandClock::new();
        let mut sftp = mute(on(&clock)).await;
        clock.run_out(5 * second, || true);
        let error = in_a_task(async move { sftp.stat(common::remote("/a")).await })
            .await
            .unwrap_err();
        assert!(
            matches!(
                error,
                Error::TimedOut {
                    limit: Timeout::Idle,
                    ..
                }
            ),
            "{error}"
        );

        let dir = Scratch::new();
        let marker = dir.path("marker");
        let clock = HandClock::new();
        let command = common::process(common::STAYS, &marker);
        let sftp = Sftp::from_command(command, on(&clock)).await.unwrap();
        let begun = clock.time();
        let input_ended = marker.clone();
        clock.run_out(5 * second, move || input_ended.exists());
        in_a_task(sftp.close()).await.unwrap();
        assert!(marker.exists());
        assert_eq!(clock.time() - begun, 5 * second);

        let clock = HandClock::new();
        let command = common::process(common::HANGS_UP, &marker);
        let mut sftp = Sftp::from_command(command, on(&clock)).await.unwrap();
        let begun = clock.time();
        clock.run_out(2 * second, || true);
        let error = in_a_task(async move { sftp.stat(common::remote("/a")).await })
            .await
            .unwrap_err();
        assert!(matches!(error, Error::Closed(_)), "{error}");
        assert_eq!(clock.time() - begun, 2 * second);
        assert_eq!(clock.sleeps(), 0);

        // The same while connecting.
        let clock = HandClock::new();
        let begun = clock.time();
        clock.run_out(2 * second, || true);
        let command = common::shell(common::NEVER_SPEAKS, &marker);
        let options = on(&clock);
        let error = in_a_task(async move { Sftp::from_command(command, options).await })
            .await
            .unwrap_err();
        assert!(
            matches!(&error, Error::Connect(failure) if failure.exit_code.is_none()),
            "{error}"
        );
        assert_eq!(clock.time() - begun, 2 * second);
        assert_eq!(clock.sleeps(), 0);
    });
}

/// Lets the time run out as it is asked, and wakes nobody.
struct Slow(Arc<HandClock>, Arc<AtomicUsize>);

impl AsyncRead for Slow {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.0.slip(Duration::from_secs(1));
        self.1.fetch_add(1, Ordering::Relaxed);
        Poll::Pending
    }
}

#[test]
fn time_that_runs_out_while_the_source_is_asked_is_noticed_at_once() {
    run(async {
        let clock = HandClock::new();
        let mut sftp = mute(on(&clock)).await;
        sftp.set_deadline(Duration::from_secs(1));
        let asked = Arc::new(AtomicUsize::new(0));
        let source = Slow(Arc::clone(&clock), Arc::clone(&asked));
        let mut upload = std::pin::pin!(sftp.upload(common::remote("/a"), source));
        let result = std::future::poll_fn(|cx| {
            let polled = upload.as_mut().poll(cx);
            let asked = asked.load(Ordering::Relaxed) != 0;
            assert_eq!(asked, polled.is_ready(), "in the same poll");
            polled
        });
        assert!(matches!(
            result.await,
            Err(Error::TimedOut {
                limit: Timeout::Deadline,
                ..
            })
        ));
    });
}

fn paused<T>(future: impl Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .unwrap()
        .block_on(future)
}

#[test]
fn without_a_clock_a_session_runs_on_the_time_of_its_runtime() {
    paused(async {
        let mut sftp = mute(quick()).await;
        // Real time that passes means nothing.
        std::thread::sleep(Duration::from_millis(20));
        // The time stands still until all wait, so this ends together with the
        // idle timeout, which is then the one that is told.
        sftp.set_deadline(Duration::from_secs(5));
        let begun = tokio::time::Instant::now();
        let error = sftp.stat(common::remote("/a")).await.unwrap_err();
        assert!(
            matches!(
                error,
                Error::TimedOut {
                    limit: Timeout::Idle,
                    ..
                }
            ),
            "{error}"
        );
        let took = begun.elapsed();
        let idle = Duration::from_secs(5);
        assert!(took >= idle && took < idle + Duration::from_millis(5));
    });
}

#[test]
fn dropped_operations_add_up_to_the_idle_timeout() {
    let second = Duration::from_secs(1);
    paused(async {
        let mut sftp = mute(quick()).await;
        let stat = sftp.stat(common::remote("/a"));
        tokio::time::timeout(4 * second, stat).await.unwrap_err();
        // Time between operations is free.
        tokio::time::sleep(3600 * second).await;
        let begun = tokio::time::Instant::now();
        let error = sftp.stat(common::remote("/a")).await.unwrap_err();
        assert!(
            matches!(
                error,
                Error::TimedOut {
                    limit: Timeout::Idle,
                    ..
                }
            ),
            "{error}"
        );
        let took = begun.elapsed();
        assert!(took > second / 2 && took < second * 3 / 2, "{took:?}");
    });
    // Bytes that make no whole reply give nothing back.
    paused(async {
        let (client, mut server) = tokio::io::duplex(100);
        let (read, write) = tokio::io::split(client);
        tokio::spawn(async move {
            let mut init = [0; 9];
            server.read_exact(&mut init).await.unwrap();
            server.write_all(&version(&[])).await.unwrap();
            for byte in attrs(0, 1, 1) {
                tokio::time::sleep(second).await;
                if server.write_all(&[byte]).await.is_err() {
                    return;
                }
            }
        });
        let mut sftp = Sftp::from_io(read, write, quick()).await.unwrap();
        let begun = tokio::time::Instant::now();
        let stat = sftp.stat(common::remote("/a"));
        tokio::time::timeout(3 * second, stat).await.unwrap_err();
        let error = sftp.stat(common::remote("/a")).await.unwrap_err();
        assert!(
            matches!(
                error,
                Error::TimedOut {
                    limit: Timeout::Idle,
                    ..
                }
            ),
            "{error}"
        );
        let took = begun.elapsed();
        assert!(took >= 5 * second && took < second * 11 / 2, "{took:?}");
    });
}

/// Without anything being sent in between.
#[test]
fn a_reply_alone_gives_the_idle_time_back() {
    let second = Duration::from_secs(1);
    paused(async {
        let options = SessionOptions {
            chunk_size: straumr_sftp::ChunkSize::new(10).unwrap(),
            ..quick()
        };
        // One request after the other, and four and a half seconds for a write.
        let mut sftp = scripted_with(options, &[], move |r| async move {
            Some(match r.kind {
                OPEN => handle(r.id, b"h"),
                WRITE => {
                    tokio::time::sleep(second * 9 / 2).await;
                    status(r.id, StatusCode::Ok.as_raw())
                }
                STAT => attrs(r.id, 1, 1),
                _ => status(r.id, StatusCode::Ok.as_raw()),
            })
        })
        .await;
        let upload = sftp.upload(common::remote("/a"), &[7; 20][..]);
        tokio::time::timeout(second, upload).await.unwrap_err();
        // This one sends the close, the last there is to send for now. Two of
        // five seconds are left when it is dropped.
        let stat = sftp.stat(common::remote("/a"));
        tokio::time::timeout(3 * second, stat).await.unwrap_err();
        // The first reply comes in half a second, the next takes longer than
        // what was left.
        sftp.stat(common::remote("/a")).await.unwrap();
    });
}

#[test]
fn a_dropped_operation_leaves_no_sleep_and_its_time_is_spent() {
    run(async {
        let clock = HandClock::new();
        let mut sftp = mute(on(&clock)).await;
        assert_eq!(clock.sleeps(), 0, "the connection is made");
        let mut stat = Box::pin(sftp.stat(common::remote("/a")));
        let started = Instant::now();
        while clock.sleeps() == 0 {
            assert!(
                started.elapsed() < straumr_test_support::patience(),
                "no sleep"
            );
            let polled = std::future::poll_fn(|cx| Poll::Ready(stat.as_mut().poll(cx))).await;
            assert!(polled.is_pending());
            tokio::task::yield_now().await;
        }
        // Dropped before it sees that its time is up.
        clock.advance(Duration::from_secs(5));
        assert_eq!(clock.sleeps(), 1, "it is there until it is dropped");
        drop(stat);
        assert_eq!(clock.sleeps(), 0);
        let mut next = Box::pin(sftp.stat(common::remote("/a")));
        let polled = std::future::poll_fn(|cx| Poll::Ready(next.as_mut().poll(cx))).await;
        assert!(matches!(
            polled,
            Poll::Ready(Err(Error::TimedOut {
                limit: Timeout::Idle,
                ..
            }))
        ));
    });
}

#[test]
fn connecting_respects_the_connect_timeout_after_sending_init() {
    let second = Duration::from_secs(1);
    paused(async {
        let options = SessionOptions {
            idle_timeout: straumr_sftp::SessionTimeout::new(second).unwrap(),
            ..quick()
        };
        let (client, mut server) = tokio::io::duplex(100);
        let (read, write) = tokio::io::split(client);
        tokio::spawn(async move {
            server.read_exact(&mut [0; 9]).await.unwrap();
            tokio::time::sleep(2 * second).await;
            server.write_all(&version(&[])).await.unwrap();
            std::future::pending::<()>().await;
        });
        let mut sftp = Sftp::from_io(read, write, options).await.unwrap();
        let begun = tokio::time::Instant::now();
        assert!(matches!(
            sftp.stat(common::remote("/a")).await,
            Err(Error::TimedOut {
                limit: Timeout::Idle,
                ..
            })
        ));
        assert!(begun.elapsed() >= second && begun.elapsed() < 2 * second);
    });
}
