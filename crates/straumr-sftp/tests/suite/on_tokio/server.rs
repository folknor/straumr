//! Transfers over an in-memory stream and waits for a child process.

use std::fs;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use super::deadlines::is_woken;
use super::run;
use crate::common::{self, HandClock, Peer, Scratch, filesystem, on, pattern, quick, with_peers};
use straumr_sftp::tokio::Sftp;
use straumr_sftp::{
    DownloadCheckpoint, DownloadOptions, Error, Leftover, Publication, SessionOptions, SshConfig,
    UploadCheckpoint, UploadOptions,
};
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub(super) async fn connect() -> (Peer, Sftp) {
    filesystem::asynchronous(quick()).await
}

#[test]
fn futures_can_move_between_threads() {
    fn check<T: Send>(value: T) -> T {
        value
    }
    let config = SshConfig::new("h").unwrap();
    drop(check(Sftp::connect(&config)));
    run(async {
        let (_peer, mut sftp) = check(connect().await);
        drop(check(
            sftp.read(common::remote("/a"), straumr_sftp::ByteCount::new(1)),
        ));
        drop(check(sftp.read_dir(common::remote("/a"))));
        let options = UploadOptions::default();
        drop(check(sftp.upload_atomic(
            common::remote("/a"),
            tokio::io::empty(),
            &options,
        )));
    });
}

#[test]
fn the_round_trip_works() {
    run(async {
        let dir = Scratch::new();
        let (_peer, mut sftp) = connect().await;
        let content = pattern(10_000_000);
        for size in [0, 1, 32_768, 10_000_000] {
            let content = &content[..size];
            sftp.upload(dir.remote("f"), content).await.unwrap();
            assert!(
                sftp.read(dir.remote("f"), straumr_sftp::ByteCount::new(u64::MAX))
                    .await
                    .unwrap()
                    == content
            );
        }
        let options = UploadOptions::default();
        sftp.upload_atomic(dir.remote("g"), &content[..], &options)
            .await
            .unwrap();
        assert_eq!(sftp.read_dir(dir.remote("")).await.unwrap().len(), 2);
        assert!(sftp.stat(dir.remote("x")).await.unwrap_err().is_not_found());
        sftp.close().await.unwrap();
    });
}

#[test]
fn any_stream_will_do() {
    with_peers(async |peers| {
        let (client, mut server) = tokio::io::duplex(100);
        let (read, write) = tokio::io::split(client);
        let (peer, input, output) = filesystem::pipes();
        let mut pipes = tokio::io::join(input, output);
        peers.start(async move {
            let copied = tokio::io::copy_bidirectional(&mut server, &mut pipes).await;
            copied.map(drop)
        });
        let mut sftp = Sftp::from_io(read, write, quick()).await.unwrap();
        let dir = Scratch::new();
        let content = pattern(300_000);
        sftp.upload(dir.remote("f"), &content[..]).await.unwrap();
        assert!(
            sftp.read(dir.remote("f"), straumr_sftp::ByteCount::new(u64::MAX))
                .await
                .unwrap()
                == content
        );
        sftp.close().await.unwrap();
        peer
    });
}

/// Poll `future` until it has been pending `times` times, then drop it.
/// Returns its output if it ended before that.
async fn drop_after<T>(times: usize, future: impl Future<Output = T>) -> Option<T> {
    let mut future = std::pin::pin!(future);
    let mut left = times;
    straumr_test_wait::woken_within(
        straumr_test_wait::patience(),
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

/// Even a peer that keeps the pipe full must give the caller a chance
/// to cancel. Accept at most 32 KiB between consecutive yields.
struct Sink<'a> {
    bytes: &'a mut Vec<u8>,
    room: usize,
}

impl AsyncWrite for Sink<'_> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if self.room == 0 {
            self.room = 32 * 1024;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        let n = input.len().min(self.room);
        self.bytes.extend_from_slice(&input[..n]);
        self.room -= n;
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.poll_flush(cx)
    }
}

#[test]
fn a_dropped_download_resumes_exactly() {
    run(async {
        let dir = Scratch::new();
        let content = pattern(3_000_000);
        fs::write(dir.path("f"), &content).unwrap();
        let options = DownloadOptions::default();
        let (_peer, mut sftp) = connect().await;
        for times in 0..40 {
            let mut got = Vec::new();
            let mut checkpoint = DownloadCheckpoint::default();
            let path = dir.remote("f");
            let sink = Sink {
                bytes: &mut got,
                room: 0,
            };
            let download = sftp.download_with(&path, sink, &options, &mut checkpoint);
            assert!(
                drop_after(times, download).await.is_none(),
                "ended before poll {times}"
            );
            assert_eq!(got.len() as u64, checkpoint.offset().get());
            sftp.download_with(&path, &mut got, &options, &mut checkpoint)
                .await
                .unwrap();
            assert!(got == content, "dropped after {times}");
        }
        sftp.close().await.unwrap();
    });
}

#[test]
fn a_dropped_upload_resumes_exactly() {
    run(async {
        let dir = Scratch::new();
        let content = pattern(3_000_000);
        let options = UploadOptions::default();
        let (_peer, mut sftp) = connect().await;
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
        let (_peer, mut sftp) = connect().await;
        let (mut published, mut not) = (0, 0);
        for times in 1..60 {
            fs::write(dir.path("f"), "old").unwrap();
            let upload = sftp.upload_atomic(dir.remote("f"), &new[..], &options);
            let ended = drop_after(times, upload).await;
            // The next operation cleans up, and here it is dropped a few times
            // itself.
            for times in 0..3 {
                drop_after(times, sftp.stat(dir.remote(""))).await;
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
fn time_limits_hold() {
    with_peers(async |peers| {
        let options = SessionOptions {
            connect_timeout: straumr_sftp::SessionTimeout::new(Duration::from_millis(200)).unwrap(),
            ..quick()
        };
        let started = Instant::now();
        let (client, _silent) = tokio::io::duplex(100);
        let (read, write) = tokio::io::split(client);
        let error = Sftp::from_io(read, write, options).await.unwrap_err();
        assert!(matches!(error, Error::TimedOut { .. }), "{error}");

        let (client, mut server) = tokio::io::duplex(65536);
        let (read, write) = tokio::io::split(client);
        peers.start(async move {
            common::take_opening_async(&mut server).await?;
            server.write_all(&common::version(&[])).await?;
            while let Some(request) = common::read_request_async(&mut server).await? {
                use straumr_sftp::proto::kinds::*;
                let reply = match request.kind {
                    OPEN => common::handle(request.id, b"h"),
                    FSTAT => common::attrs(request.id, 0, 1),
                    READ => common::data(request.id, &vec![0; request.range().1 as usize]),
                    _ => panic!("{request:?}"),
                };
                if !common::send_async(&mut server, &reply).await? {
                    break;
                }
            }
            Ok(())
        });
        let mut sftp = Sftp::from_io(read, write, quick()).await.unwrap();
        sftp.set_deadline(Duration::from_millis(200));
        let error = sftp
            .download_with(
                common::remote("/infinite"),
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
        let (_peer, mut sftp) = connect().await;
        let dir = Scratch::new();
        let (source, _writer) = tokio::io::duplex(10);
        sftp.set_deadline(Duration::from_millis(100));
        let path = dir.remote("f");
        let (sftp, result) = is_woken(async move {
            let result = sftp.upload(path, source).await;
            (sftp, result)
        })
        .await;
        assert!(matches!(result, Err(Error::TimedOut { .. })));
        assert!(!sftp.is_usable());
    });
}

/// A deadline no timer can be set for is still only a distant one, for a source
/// and a sink that both make the session wait: their pipes hold ten bytes of the
/// thousand, and whoever has the other end runs only while the session waits.
#[test]
fn the_last_instant_of_the_clock_is_a_usable_deadline() {
    run(async {
        let (_peer, mut sftp) = connect().await;
        let dir = Scratch::new();
        sftp.set_deadline(Duration::MAX - Duration::from_nanos(1));
        let content = pattern(1000);

        let (source, mut writer) = tokio::io::duplex(10);
        // The end of the source comes with the end of this.
        let write = async {
            let written = writer.write_all(&content).await;
            drop(writer);
            written
        };
        let upload = sftp.upload(dir.remote("f"), source);
        let (sent, written) = straumr_test_wait::join_woken!(upload, write);
        written.unwrap();
        assert_eq!(sent.unwrap().end.get(), 1000);

        let (sink, mut reader) = tokio::io::duplex(10);
        let mut got = Vec::new();
        let (options, mut checkpoint) = (DownloadOptions::default(), DownloadCheckpoint::default());
        let (received, read) = straumr_test_wait::join_woken!(
            sftp.download_with(dir.remote("f"), sink, &options, &mut checkpoint),
            reader.read_to_end(&mut got)
        );
        received.unwrap();
        read.unwrap();
        assert!(got == content);
        sftp.close().await.unwrap();
    });
}

#[test]
fn a_moved_clock_wakes_every_wait_for_a_process() {
    run(async {
        let dir = Scratch::new();
        let marker = dir.path("marker");
        let clock = HandClock::new();
        let command = common::process(common::STAYS, &marker);
        let sftp = Sftp::from_command(command, on(&clock)).await.unwrap();
        let begun = clock.time();
        let input_ended = marker.clone();
        let _mover = clock.run_out(
            straumr_test_support::Wait::One(quick().shutdown_timeout.get()),
            move || input_ended.exists(),
        );
        is_woken(sftp.close()).await.unwrap();
        assert!(marker.exists());
        assert_eq!(
            (clock.time() - begun).unwrap(),
            quick().shutdown_timeout.get()
        );

        let clock = HandClock::new();
        let command = common::process(common::HANGS_UP, &marker);
        let mut sftp = Sftp::from_command(command, on(&clock)).await.unwrap();
        let begun = clock.time();
        let _mover = clock.run_out(
            straumr_test_support::Wait::One(quick().last_words_timeout.get()),
            || true,
        );
        let error = is_woken(async move { sftp.stat(common::remote("/a")).await })
            .await
            .unwrap_err();
        assert!(matches!(error, Error::Closed(_)), "{error}");
        assert_eq!(
            (clock.time() - begun).unwrap(),
            quick().last_words_timeout.get()
        );
        assert_eq!(clock.pending().len(), 0);

        // The same while connecting.
        let clock = HandClock::new();
        let begun = clock.time();
        let _mover = clock.run_out(
            straumr_test_support::Wait::One(quick().last_words_timeout.get()),
            || true,
        );
        let command = common::shell(common::NEVER_SPEAKS, &marker);
        let options = on(&clock);
        let error = is_woken(async move { Sftp::from_command(command, options).await })
            .await
            .unwrap_err();
        assert!(
            matches!(&error, Error::Connect(failure) if failure.exit_code().is_none()),
            "{error}"
        );
        assert_eq!(
            (clock.time() - begun).unwrap(),
            quick().last_words_timeout.get()
        );
        assert_eq!(clock.pending().len(), 0);
    });
}
