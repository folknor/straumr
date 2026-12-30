use super::*;

/// Poll `future` until it has been pending `times` times, then drop it.
/// Returns its output if it ended before that.
async fn drop_after<T>(times: usize, future: impl Future<Output = T>) -> Option<T> {
    let mut future = std::pin::pin!(future);
    let mut left = times;
    straumr_test_support::woken_within(
        straumr_test_support::patience(),
        std::future::poll_fn(|cx| {
            if left == 0 {
                return Poll::Ready(None);
            }
            match future.as_mut().poll(cx) {
                Poll::Ready(value) => Poll::Ready(Some(value)),
                Poll::Pending => {
                    left -= 1;
                    if left == 0 {
                        Poll::Ready(None)
                    } else {
                        Poll::Pending
                    }
                }
            }
        }),
    )
    .await
    .expect("transfer wakes after each pending poll")
}

#[test]
fn a_dropped_download_resumes_exactly() {
    run(async {
        let dir = Scratch::new();
        let content = pattern(3_000_000);
        fs::write(dir.path("f"), &content).unwrap();
        let options = DownloadOptions::default();
        let mut sftp = connect().await;
        let mut dropped = 0;
        for times in 0..40 {
            let mut got = Vec::new();
            let mut checkpoint = DownloadCheckpoint::default();
            let path = dir.remote("f");
            let download = sftp.download_with(&path, &mut got, &options, &mut checkpoint);
            let ended = drop_after(times, download).await;
            assert_eq!(got.len() as u64, checkpoint.offset().get());
            if ended.is_none() {
                dropped += 1;
                sftp.download_with(&path, &mut got, &options, &mut checkpoint)
                    .await
                    .unwrap();
            }
            assert!(got == content, "dropped after {times}");
        }
        assert!(dropped > 10, "{dropped}");
        sftp.close().await.unwrap();
    });
}

#[test]
fn a_dropped_upload_resumes_exactly() {
    run(async {
        let dir = Scratch::new();
        let content = pattern(3_000_000);
        let options = UploadOptions::default();
        let mut sftp = connect().await;
        for times in 0..40 {
            let name = format!("f{times}");
            let path = dir.remote(&name);
            let mut checkpoint = UploadCheckpoint::default();
            let upload = sftp.upload_with(&path, &content[..], &options, &mut checkpoint);
            if drop_after(times, upload).await.is_none() {
                let rest = &content[usize::try_from(checkpoint.offset().get())
                    .expect("the offset is within the content")..];
                sftp.upload_with(&path, rest, &options, &mut checkpoint)
                    .await
                    .unwrap();
            }
            assert!(
                fs::read(dir.path(&name)).unwrap() == content,
                "dropped after {times}"
            );
        }
        sftp.close().await.unwrap();
    });
}

#[test]
fn a_dropped_atomic_upload_is_cleaned_up_and_accounted_for() {
    run(async {
        let dir = Scratch::new();
        let new = pattern(200_000);
        let options = UploadOptions::default();
        let mut sftp = connect().await;
        let (mut published, mut not) = (0, 0);
        for times in 1..60 {
            fs::write(dir.path("f"), "old").unwrap();
            let upload = sftp.upload_atomic(dir.remote("f"), &new[..], &options);
            let ended = drop_after(times, upload).await;
            // The next operation cleans up, and here it is dropped a few times
            // itself.
            for times in 0..3 {
                drop_after(times, sftp.stat(common::remote("/"))).await;
            }
            let entries = sftp.read_dir(dir.remote("")).await.unwrap();
            assert_eq!(entries.len(), 1, "dropped after {times}: {entries:?}");
            let content = fs::read(dir.path("f")).unwrap();
            if let Some(result) = ended {
                result.unwrap();
                assert!(content == new);
                continue;
            }
            let record = sftp.interrupted_upload().unwrap();
            assert_eq!(record.leftover(), Leftover::None);
            match record.publication() {
                Publication::Published => {
                    published += 1;
                    assert!(content == new);
                }
                Publication::NotPublished => {
                    not += 1;
                    assert!(content == b"old");
                }
                Publication::Unknown => panic!("dropped after {times}"),
            }
        }
        assert!(not > 0, "{published} {not}");
        sftp.close().await.unwrap();
    });
}

#[test]
fn a_rename_outlives_the_future_that_asked_for_it() {
    for (reply, expected) in [
        (Some(StatusCode::Ok), Publication::Published),
        (Some(StatusCode::Failure), Publication::NotPublished),
        (None, Publication::Unknown),
    ] {
        with_peers(async |peers| {
            let asked = Arc::new(Notify::new());
            let gate = Arc::new(Notify::new());
            let (at_rename, go) = (Arc::clone(&asked), Arc::clone(&gate));
            let mut sftp = scripted(peers, &[Extension::POSIX_RENAME], move |r| {
                let (asked, gate) = (Arc::clone(&asked), Arc::clone(&gate));
                async move {
                    match r.kind {
                        OPEN => Some(handle(r.id, b"h")),
                        FSTAT => Some(status(r.id, StatusCode::OpUnsupported)),
                        STAT => Some(attrs(r.id, 1, 1)),
                        EXTENDED => {
                            asked.notify_one();
                            gate.notified().await;
                            reply.map(|code| status(r.id, code))
                        }
                        _ => Some(status(r.id, StatusCode::Ok)),
                    }
                }
            })
            .await;
            let options = UploadOptions::default();
            tokio::select! {
                result = sftp.upload_atomic(common::remote("/a"), &b"x"[..], &options) => panic!("{result:?}"),
                () = at_rename.notified() => {}
            }
            let before = sftp.interrupted_upload().unwrap();
            assert_eq!(before.publication(), Publication::Unknown);
            go.notify_one();
            assert_eq!(
                sftp.stat(common::remote("/a")).await.is_ok(),
                reply.is_some()
            );
            let record = sftp.interrupted_upload().unwrap();
            assert_eq!(record.publication(), expected);
            assert_eq!(record.temporary, before.temporary);
        });
    }
}

/// The server's end of a session, for a test that does one thing after the other.
struct Wire {
    requests: DuplexStream,
    replies: DuplexStream,
    /// The start of a request whose rest is still to come.
    begun: Vec<u8>,
    /// The kinds of all requests, in the order in which they came.
    came: Vec<u8>,
}

impl Wire {
    /// The pipe for the requests holds only so much.
    async fn connected(room: usize) -> (Sftp, Self) {
        let (write, mut requests) = tokio::io::duplex(room);
        let (read, mut replies) = tokio::io::duplex(1000);
        replies.write_all(&version(&[])).await.unwrap();
        let (sftp, opening) = straumr_test_support::join_woken!(
            Sftp::from_io(read, write, quick()),
            common::take_opening_async(&mut requests)
        );
        opening.unwrap();
        let wire = Self {
            requests,
            replies,
            begun: Vec::new(),
            came: Vec::new(),
        };
        (sftp.unwrap(), wire)
    }

    /// Whatever of the next request is there.
    async fn part(&mut self, most: usize) -> usize {
        let mut part = vec![0; most];
        let count = self.requests.read(&mut part).await.unwrap();
        self.begun.extend_from_slice(&part[..count]);
        count
    }

    /// The next request, or nothing if the client has hung up.
    async fn next(&mut self) -> Option<common::Seen> {
        loop {
            let length = self.begun.first_chunk::<4>();
            let whole = length.map_or(4, |length| 4 + common::body_length(*length).unwrap());
            let missing = whole - self.begun.len();
            if missing == 0 {
                break;
            }
            if self.part(missing).await == 0 {
                assert_eq!(self.begun, [], "the end of a request is missing");
                return None;
            }
        }
        let packet = std::mem::take(&mut self.begun);
        let request = common::Seen::parse(&packet).unwrap();
        self.came.push(request.kind);
        Some(request)
    }

    /// Returns once all of the answer is in the pipe.
    async fn answer(&mut self, request: &common::Seen) {
        let id = request.id;
        let answer = match request.kind {
            OPEN => handle(id, b"h"),
            STAT => attrs(id, 1, 1),
            _ => status(id, StatusCode::Ok),
        };
        self.replies.write_all(&answer).await.unwrap();
    }
}

/// How far a close has come when its future is dropped.
#[derive(Clone, Copy, Debug, PartialEq, PartialOrd)]
enum Came {
    NeverPolled,
    BehindAnotherRequest,
    HalfWritten,
    ToTheServer,
    ToItsAnswer,
}

#[test]
fn a_file_whose_close_is_dropped_is_closed_by_the_next_operation() {
    // The length, the kind, the ID and a handle of one byte.
    const CLOSE_BYTES: usize = 4 + 1 + 4 + (4 + 1);
    for came in [
        Came::NeverPolled,
        Came::BehindAnotherRequest,
        Came::HalfWritten,
        Came::ToTheServer,
        Came::ToItsAnswer,
    ] {
        paused::run(move || async move {
            let (mut sftp, mut wire) = Wire::connected(CLOSE_BYTES - 1).await;
            let (path, none) = (common::remote("/a"), AttrPatch::default());
            let (file, ()) = straumr_test_support::join_woken!(
                sftp.open(path, straumr_sftp::OpenOptions::read(), &none),
                async {
                    let open = wire.next().await.unwrap();
                    wire.answer(&open).await;
                }
            );
            let earlier = tokio::select! {
                biased;
                result = sftp.stat(common::remote("/b")) => panic!("{result:?}"),
                earlier = wire.next() => earlier.unwrap(),
            };
            let mut owed = Some(earlier);
            let mut close = Box::pin(sftp.close_file(file.unwrap()));
            if came >= Came::BehindAnotherRequest {
                assert!(once(close.as_mut()).await.is_pending());
            }
            if came >= Came::HalfWritten {
                wire.answer(&owed.take().unwrap()).await;
                assert!(once(close.as_mut()).await.is_pending());
            }
            if came >= Came::ToTheServer {
                let request = tokio::select! {
                    biased;
                    result = close.as_mut() => panic!("{result:?}"),
                    request = wire.next() => request.unwrap(),
                };
                assert_eq!(request.kind, CLOSE);
                owed = Some(request);
            }
            if came >= Came::ToItsAnswer {
                wire.answer(&owed.take().unwrap()).await;
            }
            drop(close);
            if came == Came::HalfWritten {
                assert_eq!(wire.part(CLOSE_BYTES).await, CLOSE_BYTES - 1);
                assert_eq!(wire.begun[4], CLOSE);
            }
            // To the end of the session, so that a second close cannot come later.
            let client = async {
                sftp.stat(common::remote("/c")).await.unwrap();
                sftp.close().await.unwrap();
            };
            let server = async {
                if let Some(request) = owed {
                    wire.answer(&request).await;
                }
                while let Some(request) = wire.next().await {
                    wire.answer(&request).await;
                }
            };
            straumr_test_support::join_woken!(client, server);
            assert_eq!(wire.came, [OPEN, STAT, CLOSE, STAT], "{came:?}");
        });
    }
}
