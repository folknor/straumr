use super::*;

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
        let (sftp, opening) = straumr_test_wait::join_woken!(
            straumr_sftp::test_peer::tokio(read, write, quick()),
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
            let (file, ()) = straumr_test_wait::join_woken!(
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
            straumr_test_wait::join_woken!(client, server);
            assert_eq!(wire.came, [OPEN, STAT, CLOSE, STAT], "{came:?}");
        });
    }
}
