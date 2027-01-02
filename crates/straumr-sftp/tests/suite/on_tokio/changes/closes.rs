use super::super::once;
use super::*;

#[test]
fn a_dropped_open_closes_its_file_once() {
    with_peers(async |peers| {
        let (mut sftp, stage) = staged(peers, Act::Answer).await;
        let new = OpenOptions::write().create_new();
        let file = AttrPatch::default();
        drop_at_request(&stage, sftp.open(remote("/a"), new, &file)).await;
        stage.go.notify_one();
        stat(&mut sftp).await.unwrap();
        stat(&mut sftp).await.unwrap();
        assert_eq!(*stage.requests.lock().unwrap(), [OPEN, CLOSE, STAT, STAT]);
        assert_eq!(only(sftp.take_dropped_changes()).outcome(), &Outcome::Done);
    });
}

/// Refuses every close and says how many there were.
async fn refuses_closes(peers: &Peers) -> (Sftp, Arc<Mutex<Vec<u8>>>) {
    let log = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&log);
    let sftp = scripted_async(peers, &[], move |r| {
        seen.lock().unwrap().push(r.kind);
        async move {
            Some(match r.kind {
                CLOSE => status(r.id, StatusCode::Failure),
                kind => done(kind, r.id),
            })
        }
    })
    .await;
    (sftp, log)
}

#[test]
fn closes_dropped_before_they_were_sent_are_made_up_for_and_told() {
    with_peers(async |peers| {
        let (mut sftp, log) = refuses_closes(peers).await;
        let one = open_for_writing(&mut sftp).await;
        let two = open_for_writing(&mut sftp).await;
        // Never polled, and polled once.
        drop(sftp.close_file(one));
        let mut polled = Box::pin(sftp.close_file(two));
        let first = std::future::poll_fn(|cx| Poll::Ready(polled.as_mut().poll(cx))).await;
        assert!(first.is_pending());
        drop(polled);
        assert_eq!(sftp.take_dropped_changes().changes.len(), 2);
        let result = sftp.close().await;
        let Err(Error::Unsettled { dropped, source }) = result else {
            panic!("{result:?}");
        };
        assert!(source.is_none(), "{source:?}");
        assert_eq!(dropped.changes.len(), 2);
        assert!(dropped.changes[0].id < dropped.changes[1].id);
        for change in dropped.changes {
            assert_eq!(change.change().operation(), Op::Close);
            assert!(matches!(change.outcome(), Outcome::Refused { .. }));
        }
        let closes = log.lock().unwrap().iter().filter(|&&k| k == CLOSE).count();
        assert_eq!(closes, 2);
    });
}

#[test]
fn a_close_on_a_dead_session_is_not_sent() {
    with_peers(async |peers| {
        let (mut sftp, stage) = staged(peers, Act::HangUp).await;
        let one = open_for_writing(&mut sftp).await;
        let two = open_for_writing(&mut sftp).await;
        let three = open_for_writing(&mut sftp).await;
        // This one waits for its turn while the session ends.
        drop(sftp.close_file(one));
        stage.armed.store(true, Ordering::SeqCst);
        stage.go.notify_one();
        let result = stat(&mut sftp).await;
        assert!(matches!(result, Err(Error::Closed(_))), "{result:?}");
        // These come too late altogether.
        drop(sftp.close_file(two));
        let result = sftp.close_file(three).await;
        assert!(matches!(result, Err(Error::Disconnected)), "{result:?}");
        let outcomes: Vec<_> = sftp
            .take_dropped_changes()
            .changes
            .into_iter()
            .map(DroppedChange::into_outcome)
            .collect();
        // The first was sent: a close is what the server hung up on.
        assert_eq!(outcomes, [Outcome::Unknown, Outcome::NotSent]);
    });
}

/// A source that is asked once for all it has.
struct Once<F>(Option<F>);

fn tokio_fn<F: FnMut() -> Vec<u8> + Unpin>(make: F) -> Once<F> {
    Once(Some(make))
}

impl<F: FnMut() -> Vec<u8> + Unpin> AsyncRead for Once<F> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if let Some(mut make) = self.0.take() {
            buf.put_slice(&make());
        }
        Poll::Ready(Ok(()))
    }
}

/// The refusal of the last close is known, and the upload is dropped while it
/// still cleans up after something else.
#[test]
fn an_outcome_survives_until_its_call_has_returned() {
    with_peers(async |peers| {
        let cleaning = Arc::new(Notify::new());
        let at_cleanup = Arc::clone(&cleaning);
        let mut opened = 0;
        let mut sftp = scripted_async(peers, &[], move |r| {
            opened += u32::from(r.kind == OPEN);
            let name = if opened == 1 { b"x" } else { b"y" };
            let of_first = r.kind == CLOSE && r.field().0 == b"x";
            let cleaning = Arc::clone(&cleaning);
            async move {
                if of_first {
                    cleaning.notify_one();
                    return Some(Vec::new());
                }
                Some(match r.kind {
                    OPEN => handle(r.id, name),
                    CLOSE => status(r.id, StatusCode::Failure),
                    kind => done(kind, r.id),
                })
            }
        })
        .await;
        let mut other = Some(open_for_writing(&mut sftp).await);
        // Dropped in the middle of the upload, so that its close is cleaned up
        // at the end of it.
        let source = tokio_fn(move || {
            drop(other.take());
            Vec::new()
        });
        tokio::select! {
            biased;
            result = sftp.upload(remote("/a"), source) => panic!("{result:?}"),
            () = at_cleanup.notified() => {}
        }
        let changes = sftp.take_dropped_changes().changes;
        let outcomes: Vec<_> = changes
            .iter()
            .map(|c| (c.change().operation(), c.outcome()))
            .collect();
        assert!(
            matches!(
                outcomes.as_slice(),
                [
                    (Op::Open, Outcome::Done),
                    (Op::Close, Outcome::Refused { .. }),
                    // Of the other file.
                    (Op::Close, Outcome::Unknown)
                ]
            ),
            "{outcomes:?}"
        );
    });
}

async fn open_named(sftp: &mut Sftp, path: &str) -> RemoteFile {
    let none = AttrPatch::default();
    let file = sftp.open(remote(path), OpenOptions::write(), &none).await;
    file.unwrap()
}

/// Every file has its path for a handle, and `close` answers for it.
async fn closing(
    peers: &Peers,
    mut close: impl FnMut(u32, &[u8]) -> Option<Vec<u8>> + Send + 'static,
) -> Sftp {
    scripted_async(peers, &[], move |r| {
        let reply = match r.kind {
            OPEN => Some(handle(r.id, r.field().0)),
            CLOSE => close(r.id, r.field().0),
            kind => Some(done(kind, r.id)),
        };
        async move { reply }
    })
    .await
}

fn closes(dropped: &DroppedChanges) -> Vec<(String, Outcome)> {
    assert_eq!((dropped.uploads.len(), dropped.forgotten.get()), (0, 0));
    let told = |change: &DroppedChange| {
        assert_eq!(change.change().operation(), Op::Close);
        (change.change().path().to_string(), change.outcome().clone())
    };
    dropped.changes.iter().map(told).collect()
}

/// The closes go out together, so the answer to one is known while the server
/// still owes that to another, and stays known if the call that waits for both
/// is dropped or the session ends.
#[test]
fn closes_of_dropped_files_are_told_one_by_one() {
    with_peers_paused(async |peers| {
        for last in ["/fine", "/end"] {
            let mut sftp = closing(peers, |id, name| match name {
                b"/late" => Some(Vec::new()),
                b"/refused" => Some(status(id, StatusCode::Failure)),
                b"/end" => None,
                _ => Some(status(id, StatusCode::Ok)),
            })
            .await;
            let mut files = Vec::new();
            for path in ["/late", "/refused", last] {
                files.push(open_named(&mut sftp, path).await);
            }
            drop(files);
            // Everything that is answered has come long before that.
            let waiting = paused::within(Duration::from_millis(50), stat(&mut sftp));
            let ends = last == "/end";
            match waiting.await {
                Ok(result) => {
                    assert!(
                        ends && matches!(result, Err(Error::Closed(_))),
                        "{result:?}"
                    );
                }
                Err(_) => assert!(!ends, "the session has not ended"),
            }
            let mut known = closes(&sftp.take_dropped_changes());
            if ends {
                assert_eq!(known.pop(), Some((last.to_owned(), Outcome::Unknown)));
            }
            let [(late, Outcome::Unknown), (refused, Outcome::Refused { .. })] = &known[..] else {
                panic!("{known:?}");
            };
            assert_eq!((late.as_str(), refused.as_str()), ("/late", "/refused"));
            // Told once, but for one that can still get its answer.
            let again = closes(&sftp.take_dropped_changes());
            let open = [("/late".to_owned(), Outcome::Unknown)];
            assert_eq!(again, if ends { &[][..] } else { &open[..] });
        }
    });
}

#[test]
fn a_close_batch_straddles_the_last_byte_sent() {
    use tokio::io::AsyncWriteExt;
    run(async {
        for shutdown in [false, true] {
            // Each CLOSE has a one-byte handle. Leave the final byte of the
            // fourth in the session when the reader reports EOF.
            let (write, mut requests) = tokio::io::duplex(4 * 14 - 1);
            let (read, mut replies) = tokio::io::duplex(256);
            replies.write_all(&common::version(&[])).await.unwrap();
            let mut sftp = straumr_sftp::test_peer::tokio(read, write, quick())
                .await
                .unwrap();
            common::take_opening_async(&mut requests).await.unwrap();
            let mut files = Vec::new();
            for (id, path) in (0..).zip(["/lost", "/ok", "/no", "/short"]) {
                let serve = async {
                    let open = common::read_request_async(&mut requests).await;
                    assert_eq!(open.unwrap().unwrap().kind, OPEN);
                    replies.write_all(&handle(id, b"h")).await.unwrap();
                };
                let open = open_named(&mut sftp, path);
                files.push(straumr_test_wait::join_woken!(open, serve).0);
            }
            drop(files);
            // Once the closes are in the pipe, as far as they fit.
            let answer = async {
                let answers = [status(6, StatusCode::Failure), status(5, StatusCode::Ok)];
                replies.write_all(&answers.concat()).await.unwrap();
                drop(replies);
            };
            let dropped = if shutdown {
                let mut closed = Box::pin(sftp.close());
                assert!(once(closed.as_mut()).await.is_pending());
                answer.await;
                let Err(Error::Unsettled { dropped, .. }) = closed.await else {
                    panic!("unsettled closes");
                };
                dropped
            } else {
                let mut next = Box::pin(stat(&mut sftp));
                assert!(once(next.as_mut()).await.is_pending());
                answer.await;
                assert!(matches!(next.await, Err(Error::Closed(_))));
                let dropped = sftp.take_dropped_changes();
                assert_eq!(sftp.take_dropped_changes(), DroppedChanges::default());
                dropped
            };
            let outcomes = closes(&dropped);
            assert!(
                matches!(&outcomes[..], [(a, Outcome::Unknown),
                (b, Outcome::Refused { .. }), (c, Outcome::NotSent)]
                if a == "/lost" && b == "/no" && c == "/short"),
                "{outcomes:?}"
            );
        }
    });
}

#[test]
fn file_capacity_returns_after_queued_closes_settle() {
    with_peers(async |peers| {
        let mut sftp = closing(peers, |id, _| Some(status(id, StatusCode::Ok))).await;
        let mut files = Vec::new();
        for _ in 0..straumr_sftp::session::MAX_OPEN_FILES {
            files.push(open_named(&mut sftp, "/held").await);
        }
        assert!(matches!(
            sftp.open(remote("/more"), OpenOptions::write(), &AttrPatch::default())
                .await,
            Err(Error::LimitExceeded(straumr_sftp::Limit::OpenFiles(_)))
        ));
        drop(files.pop());
        drop(open_named(&mut sftp, "/again").await);
        drop(files);
        sftp.close().await.unwrap();
    });
}

#[test]
fn many_files_that_close_well_hide_no_refusal_and_are_no_failure() {
    with_peers(async |peers| {
        for refuses in [true, false] {
            let mut sftp = closing(peers, move |id, name| {
                let refused = refuses && name == b"/3";
                let code = if refused {
                    StatusCode::Failure
                } else {
                    StatusCode::Ok
                };
                Some(status(id, code))
            })
            .await;
            let mut files = Vec::new();
            for n in 0..2500 {
                files.push(open_named(&mut sftp, &format!("/{n}")).await);
            }
            drop(files);
            match sftp.close().await {
                Ok(()) => assert!(!refuses),
                Err(Error::Unsettled { dropped, source }) => {
                    assert!(refuses && source.is_none(), "{source:?}");
                    let known = closes(&dropped);
                    assert!(
                        matches!(&known[..], [(path, Outcome::Refused { .. })] if path == "/3"),
                        "{known:?}"
                    );
                }
                Err(error) => panic!("{error}"),
            }
        }
    });
}

/// The other file is dropped after the close of the first was asked for, and its
/// refusal is neither blamed on that nor lost with it.
#[test]
fn a_file_dropped_while_another_is_closed_is_told_by_itself() {
    with_peers(async |peers| {
        for refused in ["/one", "/two"] {
            let mut sftp = closing(peers, move |id, name| {
                let code = if name == refused.as_bytes() {
                    StatusCode::Failure
                } else {
                    StatusCode::Ok
                };
                Some(status(id, code))
            })
            .await;
            let one = open_named(&mut sftp, "/one").await;
            let two = open_named(&mut sftp, "/two").await;
            let closing = sftp.close_file(one);
            drop(two);
            let result = closing.await;
            let known = closes(&sftp.take_dropped_changes());
            if refused == "/one" {
                assert_eq!(result.unwrap_err().status(), Some(StatusCode::Failure));
                assert_eq!(known, []);
            } else {
                result.unwrap();
                assert!(
                    matches!(&known[..], [(path, Outcome::Refused { .. })] if path == "/two"),
                    "{known:?}"
                );
            }
            sftp.close().await.unwrap();
        }
    });
}
