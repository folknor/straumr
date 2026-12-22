//! The Tokio driver, and futures dropped at every point.
#![cfg(all(unix, feature = "tokio"))]

mod common;

use straumr_sftp::proto::StatusCode;

use std::fs;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker, ready};
use std::time::{Duration, Instant};

use common::{
    Scratch, Seen, attrs, handle, pattern, quick, read_request, sftp_server, status, version,
};
use straumr_sftp::Attrs;
use straumr_sftp::proto::kinds::{CLOSE, EXTENDED, FSTAT, OPEN, STAT, WRITE};
use straumr_sftp::tokio::Sftp;
use straumr_sftp::{
    DownloadCheckpoint, DownloadOptions, Error, Leftover, Publication, SessionOptions, SshConfig,
    UploadCheckpoint, UploadOptions,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, ReadBuf};
use tokio::sync::Notify;

fn run<T>(future: impl Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

async fn connect() -> Sftp {
    Sftp::from_command(sftp_server(), quick()).await.unwrap()
}

/// Poll `future` until it has been pending `times` times, then drop it.
/// Returns its output if it ended before that.
async fn drop_after<T>(times: usize, future: impl Future<Output = T>) -> Option<T> {
    let mut future = Box::pin(future);
    for _ in 0..times {
        let polled = std::future::poll_fn(|cx| Poll::Ready(future.as_mut().poll(cx))).await;
        if let Poll::Ready(value) = polled {
            return Some(value);
        }
        // Let the runtime and the server move.
        tokio::time::sleep(Duration::from_micros(200)).await;
    }
    None
}

#[test]
fn futures_can_move_between_threads() {
    fn check<T: Send>(value: T) -> T {
        value
    }
    let config = SshConfig::new("h");
    drop(check(Sftp::connect(&config)));
    run(async {
        let mut sftp = check(connect().await);
        drop(check(sftp.read(common::remote("/a"), 1)));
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
        let mut sftp = connect().await;
        let content = pattern(10_000_000);
        for size in [0, 1, 32_768, 10_000_000] {
            let content = &content[..size];
            sftp.upload(dir.remote("f"), content).await.unwrap();
            assert!(sftp.read(dir.remote("f"), u64::MAX).await.unwrap() == content);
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
            assert_eq!(got.len() as u64, checkpoint.offset);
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
                let rest = &content[usize::try_from(checkpoint.offset)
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
            assert_eq!(record.leftover, Leftover::None);
            match record.publication {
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
    run(async {
        let options = SessionOptions {
            connect_timeout: straumr_sftp::SessionTimeout::new(Duration::from_millis(200)).unwrap(),
            ..quick()
        };
        let started = Instant::now();
        let mut command = straumr_test_support::require_peer("sleep");
        command.arg("30");
        let error = Sftp::from_command(command, options).await.unwrap_err();
        assert!(matches!(error, Error::TimedOut(_)), "{error}");

        let mut sftp = connect().await;
        sftp.set_deadline(Some(Instant::now() + Duration::from_millis(200)));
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
        assert!(matches!(error, Error::TimedOut(_)), "{error}");
        assert!(matches!(
            sftp.stat(common::remote("/")).await,
            Err(Error::Disconnected)
        ));
        assert!(started.elapsed() < Duration::from_secs(3));
    });
}

#[test]
fn a_process_that_fails_says_why() {
    run(async {
        let mut command = straumr_test_support::require_peer("sh");
        command.args(["-c", "echo went wrong >&2; exit 7"]);
        match Sftp::from_command(command, quick()).await.unwrap_err() {
            Error::Connect(failure) => {
                assert_eq!(failure.message, "went wrong");
                assert!(failure.exit_code == Some(7));
            }
            error => panic!("{error}"),
        }
    });
}

#[test]
fn any_stream_will_do() {
    run(async {
        let (client, server) = tokio::io::duplex(100);
        let (read, write) = tokio::io::split(client);
        let mut child = tokio::process::Command::from(sftp_server())
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut pipes = tokio::io::join(child.stdout.take().unwrap(), child.stdin.take().unwrap());
        tokio::spawn(async move {
            let mut server = server;
            drop(tokio::io::copy_bidirectional(&mut server, &mut pipes).await);
        });
        let mut sftp = Sftp::from_io(read, write, quick()).await.unwrap();
        let dir = Scratch::new();
        let content = pattern(300_000);
        sftp.upload(dir.remote("f"), &content[..]).await.unwrap();
        assert!(sftp.read(dir.remote("f"), u64::MAX).await.unwrap() == content);
        sftp.close().await.unwrap();
        // The relay cannot pass the end of the stream on: Tokio closes a
        // child's input only when it is dropped.
        child.kill().await.unwrap();
    });
}

/// A server on the other end of a small in-memory pipe. `answer` gets each
/// request, and returns the reply, or `None` to hang up.
async fn scripted<F: Future<Output = Option<Vec<u8>>> + Send>(
    extensions: &'static [(&'static str, &'static str)],
    answer: impl FnMut(Seen) -> F + Send + 'static,
) -> Sftp {
    scripted_with(quick(), extensions, answer).await
}

async fn scripted_with<F: Future<Output = Option<Vec<u8>>> + Send>(
    options: SessionOptions,
    extensions: &'static [(&'static str, &'static str)],
    mut answer: impl FnMut(Seen) -> F + Send + 'static,
) -> Sftp {
    let (client, mut server) = tokio::io::duplex(100);
    let (read, write) = tokio::io::split(client);
    tokio::spawn(async move {
        let mut init = [0; 9];
        server.read_exact(&mut init).await.unwrap();
        server.write_all(&version(extensions)).await.unwrap();
        loop {
            let mut length = [0; 4];
            if server.read_exact(&mut length).await.is_err() {
                return;
            }
            let mut packet = length.to_vec();
            packet.resize(4 + u32::from_be_bytes(length) as usize, 0);
            server.read_exact(&mut packet[4..]).await.unwrap();
            let request = read_request(&mut packet.as_slice()).unwrap();
            let Some(reply) = answer(request).await else {
                return;
            };
            if server.write_all(&reply).await.is_err() {
                return;
            }
        }
    });
    Sftp::from_io(read, write, options).await.unwrap()
}

#[test]
fn a_rename_outlives_the_future_that_asked_for_it() {
    for (reply, expected) in [
        (Some(0), Publication::Published),
        (Some(4), Publication::NotPublished),
        (None, Publication::Unknown),
    ] {
        run(async {
            let asked = Arc::new(Notify::new());
            let gate = Arc::new(Notify::new());
            let (at_rename, go) = (Arc::clone(&asked), Arc::clone(&gate));
            let mut sftp = scripted(&[("posix-rename@openssh.com", "1")], move |r| {
                let (asked, gate) = (Arc::clone(&asked), Arc::clone(&gate));
                async move {
                    match r.kind {
                        OPEN => Some(handle(r.id, b"h")),
                        FSTAT => Some(status(r.id, StatusCode::OpUnsupported.as_raw())),
                        STAT => Some(attrs(r.id, 1, 1)),
                        EXTENDED => {
                            asked.notify_one();
                            gate.notified().await;
                            reply.map(|code| status(r.id, code))
                        }
                        _ => Some(status(r.id, StatusCode::Ok.as_raw())),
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
            assert_eq!(before.publication, Publication::Unknown);
            go.notify_one();
            assert_eq!(
                sftp.stat(common::remote("/a")).await.is_ok(),
                reply.is_some()
            );
            let record = sftp.interrupted_upload().unwrap();
            assert_eq!(record.publication, expected);
            assert_eq!(record.temporary, before.temporary);
        });
    }
}

#[test]
fn a_file_whose_close_is_dropped_is_closed_by_the_next_operation() {
    // The close is dropped at each point, beginning with the wait for an
    // earlier dropped request.
    for times in 1..12 {
        run(async {
            let closes = Arc::new(AtomicUsize::new(0));
            let count = Arc::clone(&closes);
            let mut sftp = scripted(&[], move |r| {
                if r.kind == CLOSE {
                    count.fetch_add(1, Ordering::Relaxed);
                }
                async move {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                    Some(match r.kind {
                        OPEN => handle(r.id, b"h"),
                        STAT => attrs(r.id, 1, 1),
                        _ => status(r.id, StatusCode::Ok.as_raw()),
                    })
                }
            })
            .await;
            let file = sftp
                .open(
                    common::remote("/a"),
                    straumr_sftp::OpenOptions::read(),
                    &Attrs::default(),
                )
                .await
                .unwrap();
            assert!(
                drop_after(1, sftp.stat(common::remote("/b")))
                    .await
                    .is_none()
            );
            drop_after(times, sftp.close_file(file)).await;
            sftp.stat(common::remote("/c")).await.unwrap();
            assert_eq!(closes.load(Ordering::Relaxed), 1, "dropped after {times}");
        });
    }
}

/// Is ready once for each time the server has received a chunk.
struct InStep(tokio::sync::mpsc::UnboundedReceiver<()>, u32);

impl AsyncRead for InStep {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.1 == 0 {
            return Poll::Ready(Ok(()));
        }
        ready!(self.0.poll_recv(cx));
        self.1 -= 1;
        let room = buf.remaining();
        buf.put_slice(&vec![1; room]);
        Poll::Ready(Ok(()))
    }
}

#[test]
fn chunks_are_sent_while_the_source_waits() {
    // The pipe takes a hundred bytes at a time, so each chunk needs many
    // turns of the writer while the upload waits for its source.
    run(async {
        let (sender, arrived) = tokio::sync::mpsc::unbounded_channel();
        sender.send(()).unwrap();
        let mut sftp = scripted(&[], move |r| {
            if r.kind == WRITE {
                let _sent = sender.send(());
            }
            async move {
                Some(match r.kind {
                    OPEN => handle(r.id, b"h"),
                    FSTAT => status(r.id, StatusCode::OpUnsupported.as_raw()),
                    // Far more than the pipe holds: the server takes the next
                    // chunk only once this has been read.
                    _ => {
                        let body = common::fields().u32(r.id).u32(0);
                        body.bytes(&[b'.'; 10_000])
                            .bytes(b"")
                            .message(straumr_sftp::proto::kinds::STATUS)
                    }
                })
            }
        })
        .await;
        let upload = sftp.upload(common::remote("/a"), InStep(arrived, 5));
        let sent = tokio::time::timeout(Duration::from_secs(5), upload).await;
        assert_eq!(sent.unwrap().unwrap(), 5 * 32 * 1024);
    });
}

#[test]
fn the_process_is_killed_even_if_its_last_words_are_not_awaited() {
    run(async {
        let dir = Scratch::new();
        let mut command = straumr_test_support::require_peer("sh");
        // Speaks SFTP, then closes its output and stays.
        command
            .args([
                "-c",
                "echo $$ > \"$1\"; printf '\\0\\0\\0\\5\\2\\0\\0\\0\\3'; exec sleep 30 >&-",
                "sh",
            ])
            .arg(dir.path("pid"));
        let mut sftp = Sftp::from_command(command, quick()).await.unwrap();
        let pid = fs::read_to_string(dir.path("pid")).unwrap();
        let pid = rustix::process::Pid::from_raw(pid.trim().parse().unwrap()).unwrap();
        // A process that has ended can still be asked for until it is reaped.
        let alive = || match rustix::process::test_kill_process(pid) {
            Ok(()) => true,
            Err(rustix::io::Errno::SRCH) => false,
            Err(error) => panic!("{error}"),
        };
        assert!(alive());
        let stat = tokio::time::timeout(Duration::from_millis(200), sftp.stat(common::remote("/")));
        assert!(stat.await.is_err(), "still waiting for the process to end");
        for _ in 0..100 {
            tokio::time::sleep(Duration::from_millis(10)).await;
            if !alive() {
                break;
            }
        }
        assert!(!alive(), "neither killed nor reaped");
        assert!(matches!(
            sftp.stat(common::remote("/")).await,
            Err(Error::Disconnected)
        ));
    });
}

#[test]
fn a_later_waker_replaces_an_earlier_one() {
    run(async {
        let gate = Arc::new(Notify::new());
        let go = Arc::clone(&gate);
        let mut sftp = scripted(&[], move |r| {
            let gate = Arc::clone(&gate);
            async move {
                gate.notified().await;
                Some(attrs(r.id, 1, 1))
            }
        })
        .await;
        let mut stat = Box::pin(sftp.stat(common::remote("/")));
        // Polled with a waker that does nothing, until everything is sent.
        for _ in 0..10 {
            let mut idle = Context::from_waker(Waker::noop());
            assert!(stat.as_mut().poll(&mut idle).is_pending());
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        // The reply can come only after a poll with the real one.
        let polled = std::future::poll_fn(|cx| Poll::Ready(stat.as_mut().poll(cx))).await;
        assert!(polled.is_pending());
        go.notify_one();
        tokio::time::timeout(Duration::from_secs(2), stat)
            .await
            .unwrap()
            .unwrap();
    });
}

#[test]
fn the_deadline_wakes_an_upload_that_waits_for_its_source() {
    run(async {
        let mut sftp = connect().await;
        let dir = Scratch::new();
        let (source, _writer) = tokio::io::duplex(10);
        sftp.set_deadline(Some(Instant::now() + Duration::from_millis(100)));
        let upload = sftp.upload(dir.remote("f"), source);
        let result = tokio::time::timeout(Duration::from_secs(5), upload).await;
        assert!(matches!(result.unwrap(), Err(Error::TimedOut(_))));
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
        let nearly = Duration::MAX - Duration::from_nanos(1);
        let last = straumr_time::Deadline::after(Instant::now(), nearly).instant();
        assert!(last.is_some());
        sftp.set_deadline(last);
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
    fn now() -> Instant {
        tokio::time::Instant::now().into_std()
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .unwrap();
    runtime.block_on(async {
        let options = SessionOptions {
            clock: now,
            ..quick()
        };
        let mut sftp = scripted_with(options, &[], |r| async move {
            Some(match r.kind {
                OPEN => handle(r.id, b"h"),
                _ => status(r.id, StatusCode::OpUnsupported.as_raw()),
            })
        })
        .await;
        let day = straumr_time::MAX_WAIT;
        let start = now();
        let end = start + day * 5 / 2;
        sftp.set_deadline(Some(end));
        let mut asked = Vec::new();
        let upload = sftp.upload(common::remote("/a"), Silent(&mut asked));
        let error = tokio::time::timeout(day * 4, upload)
            .await
            .expect("woken for the deadline")
            .unwrap_err();
        assert!(
            matches!(error, Error::TimedOut(straumr_sftp::Timeout::Deadline)),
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

#[test]
fn a_lost_connection_ends_an_upload_that_waits_for_its_source() {
    run(async {
        let mut sftp = scripted(&[], move |r| async move {
            (r.kind == OPEN).then(|| handle(r.id, b"h"))
        })
        .await;
        let (source, mut writer) = tokio::io::duplex(100_000);
        // One chunk and a bit, then silence. The server hangs up on the chunk.
        writer.write_all(&pattern(40_000)).await.unwrap();
        let upload = sftp.upload(common::remote("/a"), source);
        let result = tokio::time::timeout(Duration::from_secs(5), upload).await;
        assert!(matches!(result.unwrap(), Err(Error::Closed(_))));
    });
}

#[test]
fn local_files_resume_and_preserve_unopened_destination() {
    run(async {
        let scratch = Scratch::new();
        let mut sftp = connect().await;
        let remote = scratch.remote("remote");
        let source = scratch.path("source");
        let target = scratch.path("target");
        fs::write(&source, b"abcdef").unwrap();
        sftp.upload(&remote, &b"abc"[..]).await.unwrap();
        let mut upload = UploadCheckpoint {
            path: Some(remote.clone()),
            offset: 3,
            ..UploadCheckpoint::default()
        };
        assert_eq!(
            sftp.upload_file(&source, &remote, &UploadOptions::default(), &mut upload)
                .await
                .unwrap(),
            6
        );
        fs::write(&source, b"ab").unwrap();
        let before = upload.clone();
        let error = sftp
            .upload_file(&source, &remote, &UploadOptions::default(), &mut upload)
            .await
            .unwrap_err();
        assert!(matches!(error, Error::LocalFile { source, .. }
            if source.kind() == std::io::ErrorKind::InvalidData));
        assert_eq!(upload, before);
        fs::write(&target, b"abc stale bytes").unwrap();
        let mut download = DownloadCheckpoint::default();
        sftp.download_file(&remote, &target, &DownloadOptions::default(), &mut download)
            .await
            .unwrap();
        download.offset = 3;
        fs::write(&target, b"abc stale bytes").unwrap();
        sftp.download_file(&remote, &target, &DownloadOptions::default(), &mut download)
            .await
            .unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"abcdef");
        assert!(
            sftp.download_file(
                scratch.remote("missing"),
                &target,
                &DownloadOptions::default(),
                &mut DownloadCheckpoint::default()
            )
            .await
            .is_err()
        );
        assert_eq!(fs::read(&target).unwrap(), b"abcdef");
    });
}

#[test]
fn inherited_stderr_does_not_delay_process_failure() {
    run(async {
        let scratch = Scratch::new();
        let marker = scratch.path("stderr-probe");
        let command = common::inherited_stderr_command(&marker);
        let started = Instant::now();
        let error = Sftp::from_command(
            command,
            SessionOptions {
                last_words_timeout: straumr_sftp::SessionTimeout::new(Duration::from_millis(100))
                    .unwrap(),
                ..quick()
            },
        )
        .await
        .unwrap_err();
        assert!(started.elapsed() < Duration::from_secs(1));
        assert!(matches!(error, Error::Connect(failure) if failure.message == "final"));
        loop {
            let status = fs::read_to_string(&marker).unwrap_or_default();
            if !status.is_empty() {
                assert_eq!(status, "closed");
                break;
            }
            assert!(
                started.elapsed() < Duration::from_secs(3),
                "stderr probe did not run"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    });
}
