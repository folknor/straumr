use super::*;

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
    with_peers_paused(async move |peers| {
        let mut sftp = scripted(peers, &[], |r| async move {
            Some(match r.kind {
                OPEN => handle(r.id, b"h"),
                _ => status(r.id, StatusCode::OpUnsupported),
            })
        })
        .await;
        let day = straumr_base::time::MAX_WAIT;
        let start = now();
        let end = start + day * 5 / 2;
        sftp.set_deadline(end - start);
        let mut asked = Vec::new();
        let upload = sftp.upload(common::remote("/a"), Silent(&mut asked));
        let error = paused::within(day * 4, upload)
            .await
            .expect("woken for the deadline")
            .unwrap_err();
        assert!(
            matches!(
                error,
                Error::TimedOut {
                    limit: straumr_sftp::Expired::Deadline,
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
async fn mute(peers: &Peers, options: SessionOptions) -> Sftp {
    scripted_with(peers, options, &[], |r| async move {
        Some(match r.kind {
            OPEN => handle(r.id, b"h"),
            STAT => Vec::new(),
            _ => status(r.id, StatusCode::OpUnsupported),
        })
    })
    .await
}

/// Whatever the operation has to wait for, the clock wakes it at the end.
pub(super) async fn is_woken<T>(operation: impl Future<Output = T>) -> T {
    straumr_test_wait::woken_within(straumr_test_wait::patience(), operation)
        .await
        .expect("woken by the clock")
}

#[test]
fn a_moved_clock_wakes_an_upload_that_waits_for_its_source() {
    with_peers(async |peers| {
        let clock = HandClock::new();
        let mut sftp = mute(peers, on(&clock)).await;
        let hour = Duration::from_secs(3600);
        sftp.set_deadline(hour);
        let (source, _writer) = tokio::io::duplex(10);
        // Everything before the source waits no longer than the idle timeout.
        let _mover = clock.run_out(straumr_test_support::Wait::One(hour), || true);
        let error = is_woken(async move { sftp.upload(common::remote("/a"), source).await })
            .await
            .unwrap_err();
        assert!(
            matches!(
                error,
                Error::TimedOut {
                    limit: straumr_sftp::Expired::Deadline,
                    ..
                }
            ),
            "{error}"
        );
        assert_eq!(clock.pending().len(), 0);
    });
}

#[test]
fn a_moved_clock_wakes_every_wait_for_the_server() {
    with_peers(async |peers| {
        let clock = HandClock::new();
        let _mover = clock.run_out(
            straumr_test_support::Wait::One(quick().connect_timeout.get()),
            || true,
        );
        let (client, _server) = tokio::io::duplex(100);
        let (read, write) = tokio::io::split(client);
        let options = on(&clock);
        let error =
            is_woken(async move { straumr_sftp::test_peer::tokio(read, write, options).await })
                .await
                .unwrap_err();
        assert!(
            matches!(
                error,
                Error::TimedOut {
                    limit: straumr_sftp::Expired::Connect(_),
                    ..
                }
            ),
            "{error}"
        );

        let clock = HandClock::new();
        let mut sftp = mute(peers, on(&clock)).await;
        let _mover = clock.run_out(
            straumr_test_support::Wait::One(quick().idle_timeout.get()),
            || true,
        );
        let error = is_woken(async move { sftp.stat(common::remote("/a")).await })
            .await
            .unwrap_err();
        assert!(
            matches!(
                error,
                Error::TimedOut {
                    limit: straumr_sftp::Expired::Idle(_),
                    ..
                }
            ),
            "{error}"
        );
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
    with_peers(async |peers| {
        let clock = HandClock::new();
        let mut sftp = mute(peers, on(&clock)).await;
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
                limit: straumr_sftp::Expired::Deadline,
                ..
            })
        ));
    });
}

#[test]
fn without_a_clock_a_session_runs_on_the_time_of_its_runtime() {
    with_peers_paused(async |peers| {
        let mut sftp = mute(peers, quick()).await;
        #[expect(
            clippy::disallowed_methods,
            reason = "real time that passes means nothing here"
        )]
        std::thread::sleep(Duration::from_millis(20));
        // The time stands still until all wait, so this ends together with the
        // idle timeout, which is then the one that is told.
        sftp.set_deadline(quick().idle_timeout.get());
        let begun = tokio::time::Instant::now();
        let error = sftp.stat(common::remote("/a")).await.unwrap_err();
        assert!(
            matches!(
                error,
                Error::TimedOut {
                    limit: straumr_sftp::Expired::Idle(_),
                    ..
                }
            ),
            "{error}"
        );
        let took = begun.elapsed();
        let idle = quick().idle_timeout.get();
        assert!(took >= idle && took < idle + Duration::from_millis(5));
    });
}

#[test]
fn dropped_operations_add_up_to_the_idle_timeout() {
    let second = Duration::from_secs(1);
    with_peers_paused(async move |peers| {
        let mut sftp = mute(peers, quick()).await;
        let stat = sftp.stat(common::remote("/a"));
        paused::within(4 * second, stat).await.unwrap_err();
        // Time between operations is free.
        paused::pass(3600 * second).await;
        let begun = tokio::time::Instant::now();
        let error = sftp.stat(common::remote("/a")).await.unwrap_err();
        assert!(
            matches!(
                error,
                Error::TimedOut {
                    limit: straumr_sftp::Expired::Idle(_),
                    ..
                }
            ),
            "{error}"
        );
        let took = begun.elapsed();
        assert!(took > second / 2 && took < second * 3 / 2, "{took:?}");
    });
    // Bytes that make no whole reply give nothing back.
    with_peers_paused(async move |peers| {
        let (client, mut server) = tokio::io::duplex(100);
        let (read, write) = tokio::io::split(client);
        peers.start(async move {
            common::take_opening_async(&mut server).await?;
            common::send_async(&mut server, &version(&[])).await?;
            for byte in attrs(0, 1, 1) {
                paused::pass(second).await;
                if !common::send_async(&mut server, &[byte]).await? {
                    break;
                }
            }
            common::until_gone(&mut server).await
        });
        let mut sftp = straumr_sftp::test_peer::tokio(read, write, quick())
            .await
            .unwrap();
        let begun = tokio::time::Instant::now();
        let stat = sftp.stat(common::remote("/a"));
        paused::within(3 * second, stat).await.unwrap_err();
        let error = sftp.stat(common::remote("/a")).await.unwrap_err();
        assert!(
            matches!(
                error,
                Error::TimedOut {
                    limit: straumr_sftp::Expired::Idle(_),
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
    with_peers_paused(async move |peers| {
        let options = SessionOptions {
            chunk_size: straumr_sftp::ChunkSize::new(10).unwrap(),
            ..quick()
        };
        // One request after the other, and four and a half seconds for a write.
        let mut sftp = scripted_with(peers, options, &[], move |r| async move {
            Some(match r.kind {
                OPEN => handle(r.id, b"h"),
                WRITE => {
                    paused::pass(second * 9 / 2).await;
                    status(r.id, StatusCode::Ok)
                }
                STAT => attrs(r.id, 1, 1),
                _ => status(r.id, StatusCode::Ok),
            })
        })
        .await;
        let upload = sftp.upload(common::remote("/a"), &[7; 20][..]);
        paused::within(second, upload).await.unwrap_err();
        // This one sends the close, the last there is to send for now. Two of
        // five seconds are left when it is dropped.
        let stat = sftp.stat(common::remote("/a"));
        paused::within(3 * second, stat).await.unwrap_err();
        // The first reply comes in half a second, the next takes longer than
        // what was left.
        sftp.stat(common::remote("/a")).await.unwrap();
    });
}

#[test]
fn a_dropped_operation_leaves_no_sleep_and_its_time_is_spent() {
    with_peers(async |peers| {
        let clock = HandClock::new();
        let mut sftp = mute(peers, on(&clock)).await;
        assert_eq!(clock.pending().len(), 0, "the connection is made");
        let stat = straumr_test_wait::when_woken(sftp.stat(common::remote("/a")));
        let mut stat = Box::pin(stat);
        eventually_async("a sleep", async || {
            assert!(once(stat.as_mut()).await.is_pending());
            !clock.pending().is_empty()
        })
        .await;
        // Dropped before it sees that its time is up.
        clock.advance(quick().idle_timeout.get());
        assert_eq!(clock.pending().len(), 1, "it is there until it is dropped");
        drop(stat);
        assert_eq!(clock.pending().len(), 0);
        let mut next = std::pin::pin!(sftp.stat(common::remote("/a")));
        let polled = once(next.as_mut()).await;
        assert!(matches!(
            polled,
            Poll::Ready(Err(Error::TimedOut {
                limit: straumr_sftp::Expired::Idle(_),
                ..
            }))
        ));
    });
}

#[test]
fn connecting_respects_the_connect_timeout_after_sending_init() {
    let second = Duration::from_secs(1);
    with_peers_paused(async move |peers| {
        let options = SessionOptions {
            idle_timeout: straumr_sftp::SessionTimeout::new(second).unwrap(),
            ..quick()
        };
        let (client, mut server) = tokio::io::duplex(100);
        let (read, write) = tokio::io::split(client);
        peers.start(async move {
            common::take_opening_async(&mut server).await?;
            paused::pass(2 * second).await;
            common::send_async(&mut server, &version(&[])).await?;
            // Nobody answers what comes then.
            common::until_gone(&mut server).await
        });
        let mut sftp = straumr_sftp::test_peer::tokio(read, write, options)
            .await
            .unwrap();
        let begun = tokio::time::Instant::now();
        assert!(matches!(
            sftp.stat(common::remote("/a")).await,
            Err(Error::TimedOut {
                limit: straumr_sftp::Expired::Idle(_),
                ..
            })
        ));
        assert!(begun.elapsed() >= second && begun.elapsed() < 2 * second);
    });
}
