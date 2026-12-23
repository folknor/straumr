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
    HandClock, Scratch, attrs, handle, on, pattern, quick, scripted_async as scripted,
    scripted_async_with as scripted_with, sftp_server, status, version,
};
use straumr_sftp::Attrs;
use straumr_sftp::proto::kinds::{CLOSE, EXTENDED, FSTAT, OPEN, STAT, WRITE};
use straumr_sftp::tokio::{Sftp, local_file_at_rest};
use straumr_sftp::{
    DownloadCheckpoint, DownloadOptions, Error, Leftover, Publication, SessionOptions, SshConfig,
    Timeout, UploadCheckpoint, UploadOptions,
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
                let rest = &content[usize::try_from(checkpoint.offset())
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

/// The process ID is there before anything is read, and the verdict when the process
/// has ended.
#[cfg(unix)]
#[test]
fn only_the_process_started_here_says_how_the_login_went() {
    use std::os::unix::fs::PermissionsExt;
    run(async {
        let dir = Scratch::new();
        let program = dir.path("ssh");
        for (pid, refused) in [("$$", true), ("1$$", false)] {
            let line =
                format!("sshconnect2.c:userauth():1 (pid={pid}): u@h: Permission denied (x).");
            fs::write(
                &program,
                format!("#!/bin/sh\necho \"{line}\" >&2\nexit 255\n"),
            )
            .unwrap();
            fs::set_permissions(&program, fs::Permissions::from_mode(0o700)).unwrap();
            let config = straumr_sftp::SshConfig::new("h.invalid").program(&program);
            let error = Sftp::connect_with(&config, quick()).await.unwrap_err();
            match error {
                Error::Authentication(failure) if refused => {
                    assert_eq!(failure.message, "u@h: Permission denied (x).");
                }
                Error::Connect(_) if !refused => {}
                error => panic!("{pid}: {error}"),
            }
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
        // Nobody has been told yet that the session has ended.
        assert!(matches!(
            sftp.stat(common::remote("/")).await,
            Err(Error::Closed(_))
        ));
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
        let mut upload = UploadCheckpoint::resume(remote.clone(), 3, false);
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
        let command = common::inherited_pipe_command(&marker, 2);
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

/// As the test of the same name in `interop.rs`.
#[test]
fn the_file_for_stderr_is_not_kept() {
    let (scratch, mut stderr, command, file) = common::closes_stderr();
    let marker = scratch.path("closed");
    let seen = std::thread::spawn(move || {
        assert_eq!(io::Read::read(&mut stderr, &mut [0]).unwrap(), 0);
        fs::write(marker, "").unwrap();
    });
    run(async {
        let sftp = Sftp::from_command_with_stderr(command, file, quick()).await;
        sftp.unwrap().close().await.unwrap();
    });
    seen.join().unwrap();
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
    tokio::time::timeout(Duration::from_secs(10), tokio::spawn(operation))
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
        clock.run_out(60 * second, move || input_ended.exists());
        in_a_task(sftp.close()).await.unwrap();
        assert!(marker.exists());
        assert_eq!(clock.time() - begun, 60 * second);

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
            chunk_size: std::num::NonZeroU32::new(10).unwrap(),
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
            assert!(started.elapsed() < Duration::from_secs(10), "no sleep");
            let polled = std::future::poll_fn(|cx| Poll::Ready(stat.as_mut().poll(cx))).await;
            assert!(polled.is_pending());
            tokio::task::yield_now().await;
        }
        // Dropped before it sees that its time is up.
        clock.advance(Duration::from_secs(5));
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

/// Lets go of whoever is stuck in opening the FIFO, or will be: both ends stay
/// open in here, which outlives the runtime.
struct Unblock<'a>(std::path::PathBuf, &'a mut Option<fs::File>);

impl Drop for Unblock<'_> {
    fn drop(&mut self) {
        // Opening both ends never blocks.
        let both = fs::OpenOptions::new().read(true).write(true).open(&self.0);
        *self.1 = Some(both.unwrap());
    }
}

#[test]
fn the_deadline_ends_the_wait_for_a_local_file_to_open() {
    let dir = Scratch::new();
    let path = dir.path("fifo");
    let made = straumr_test_support::require_peer("mkfifo")
        .arg(&path)
        .status()
        .unwrap();
    assert!(made.success());
    let mut both_ends = None;
    run(async {
        let _unblock = Unblock(path.clone(), &mut both_ends);
        let clock = HandClock::new();
        let mut sftp = mute(on(&clock)).await;
        let minute = Duration::from_secs(60);
        sftp.set_deadline(minute);
        clock.run_out(minute, || true);
        let (mut sftp, checkpoint, error) = in_a_task(async move {
            let mut checkpoint = UploadCheckpoint::default();
            let options = UploadOptions::default();
            let error = sftp
                .upload_file(&path, common::remote("/a"), &options, &mut checkpoint)
                .await
                .unwrap_err();
            (sftp, checkpoint, error)
        })
        .await;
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
        // The remote file was not touched, and nothing more can be.
        assert_eq!(checkpoint, UploadCheckpoint::default());
        let result = in_a_task(async move {
            sftp.upload_file(
                "/there/is/no/such/file",
                common::remote("/a"),
                &UploadOptions::default(),
                &mut UploadCheckpoint::default(),
            )
            .await
        })
        .await;
        assert!(matches!(result, Err(Error::Disconnected)));
    });
    drop(both_ends);
}

/// A runtime with so many threads for blocking jobs.
fn with_blocking_threads(count: usize) -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(count)
        .build()
        .unwrap()
}

/// Keep the only blocking thread of `runtime` busy, from the return on and until
/// the sender is dropped.
fn occupy(runtime: &tokio::runtime::Runtime) -> std::sync::mpsc::Sender<()> {
    let (hold, held) = std::sync::mpsc::channel::<()>();
    let (begun, has_begun) = std::sync::mpsc::channel();
    drop(runtime.spawn_blocking(move || {
        begun.send(()).unwrap();
        held.recv().is_err()
    }));
    has_begun.recv().unwrap();
    hold
}

/// Return once every job handed over before has ended.
fn drain(runtime: &tokio::runtime::Runtime) {
    runtime.block_on(runtime.spawn_blocking(|| {})).unwrap();
}

const HOUR: Duration = Duration::from_secs(3600);

/// A session for `stuck`.
async fn on_hand(clock: &Arc<HandClock>) -> Sftp {
    let mut sftp = Sftp::from_command(sftp_server(), on(clock)).await.unwrap();
    sftp.set_deadline(HOUR);
    sftp
}

/// Poll `future` until it waits for something local that it got to after `ready`
/// said so. Only that wait is as long as the deadline: one for the server ends
/// with the idle timeout.
async fn stuck<F: Future>(
    clock: &HandClock,
    future: F,
    mut ready: impl FnMut() -> bool,
) -> Pin<Box<F>> {
    let mut future = Box::pin(future);
    let begun = Instant::now();
    loop {
        let ready = ready();
        let polled = std::future::poll_fn(|cx| Poll::Ready(future.as_mut().poll(cx))).await;
        assert!(polled.is_pending(), "not stuck");
        if ready && clock.waits(HOUR) {
            return future;
        }
        assert!(begun.elapsed() < Duration::from_secs(20), "not there");
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}

/// Drop the call, or let its deadline pass.
async fn give_up<T: std::fmt::Debug>(
    clock: &HandClock,
    call: Pin<Box<impl Future<Output = straumr_sftp::Result<T>>>>,
    late: bool,
) {
    if late {
        clock.advance(HOUR);
        assert!(matches!(
            call.await,
            Err(Error::TimedOut {
                limit: Timeout::Deadline,
                ..
            })
        ));
    }
}

#[test]
fn a_write_of_a_call_given_up_does_not_land_in_the_next_one() {
    for late in [false, true] {
        let dir = Scratch::new();
        let (remote, local) = (dir.remote("remote"), dir.path("local"));
        let content = pattern(3_000_000);
        fs::write(dir.path("remote"), &content).unwrap();
        let first = with_blocking_threads(1);
        let mut hold = None;
        first.block_on(async {
            let clock = HandClock::new();
            let mut sftp = on_hand(&clock).await;
            let options = DownloadOptions::default();
            let mut checkpoint = DownloadCheckpoint::default();
            let download = sftp.download_file(&remote, &local, &options, &mut checkpoint);
            let begun = || {
                let begun = fs::metadata(&local).is_ok_and(|meta| meta.len() > 0);
                if begun && hold.is_none() {
                    hold = Some(occupy(&first));
                }
                begun
            };
            let download = stuck(&clock, download, begun).await;
            give_up(&clock, download, late).await;
            assert!(checkpoint.offset < content.len() as u64);
        });
        // Another file by now, in another session, on another runtime.
        let content = vec![b'x'; 100_000];
        fs::write(dir.path("remote"), &content).unwrap();
        run(async {
            let mut checkpoint = DownloadCheckpoint::default();
            let options = DownloadOptions::default();
            connect()
                .await
                .download_file(&remote, &local, &options, &mut checkpoint)
                .await
                .unwrap();
        });
        drop(hold);
        drain(&first);
        assert!(fs::read(&local).unwrap() == content);
    }
}

#[test]
fn a_download_given_up_does_not_make_its_file_later() {
    for late in [false, true] {
        let dir = Scratch::new();
        let (remote, local) = (dir.remote("remote"), dir.path("local"));
        fs::write(dir.path("remote"), "content").unwrap();
        let runtime = with_blocking_threads(1);
        let hold = occupy(&runtime);
        runtime.block_on(async {
            let clock = HandClock::new();
            let mut sftp = on_hand(&clock).await;
            let options = DownloadOptions::default();
            let mut checkpoint = DownloadCheckpoint::default();
            let download = sftp.download_file(&remote, &local, &options, &mut checkpoint);
            let download = stuck(&clock, download, || true).await;
            give_up(&clock, download, late).await;
            // It has no thread yet, and is not waited for.
            local_file_at_rest(&local).await.unwrap();
        });
        drop(hold);
        drain(&runtime);
        assert!(!local.exists());
    }
}

async fn is_busy(path: &std::path::Path) -> bool {
    let wait = Duration::from_millis(20);
    tokio::time::timeout(wait, local_file_at_rest(path))
        .await
        .is_err()
}

#[test]
fn a_file_that_hangs_costs_one_thread_however_often_it_is_tried() {
    let dir = Scratch::new();
    let (remote, path) = (dir.remote("remote"), dir.path("fifo"));
    fs::write(dir.path("remote"), "content").unwrap();
    let made = straumr_test_support::require_peer("mkfifo")
        .arg(&path)
        .status()
        .unwrap();
    assert!(made.success());
    let mut both_ends = None;
    with_blocking_threads(2).block_on(async {
        let unblock = Unblock(path.clone(), &mut both_ends);
        let clock = HandClock::new();
        let mut sftp = on_hand(&clock).await;
        let options = DownloadOptions::default();
        let mut checkpoint = DownloadCheckpoint::default();
        let mut hanging = connect().await;
        let mut download =
            Box::pin(hanging.download_file(&remote, &path, &options, &mut checkpoint));
        // Without a reader the FIFO does not open.
        let begun = Instant::now();
        while !is_busy(&path).await {
            let polled = std::future::poll_fn(|cx| Poll::Ready(download.as_mut().poll(cx))).await;
            assert!(polled.is_pending(), "{polled:?}");
            assert!(begun.elapsed() < Duration::from_secs(20), "never opened");
            // Let the runtime and the server move.
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        // It is kept: without it a step that has only just begun does nothing.
        for _ in 0..3 {
            let mut checkpoint = DownloadCheckpoint::default();
            let again = sftp.download_file(&remote, &path, &options, &mut checkpoint);
            drop(stuck(&clock, again, || true).await);
        }
        let (upload, mut checkpoint) = (UploadOptions::default(), UploadCheckpoint::default());
        let up = sftp.upload_file(&path, dir.remote("up"), &upload, &mut checkpoint);
        drop(stuck(&clock, up, || true).await);
        // There is a thread left for another file.
        let mut checkpoint = DownloadCheckpoint::default();
        let other = sftp.download_file(&remote, dir.path("other"), &options, &mut checkpoint);
        let other = tokio::time::timeout(Duration::from_secs(20), other).await;
        assert_eq!(other.expect("no thread left").unwrap(), 7);
        assert!(is_busy(&path).await);

        drop(download);
        drop(unblock);
        local_file_at_rest(&path).await.unwrap();
    });
    drop(both_ends);
}

/// The step that was dropped still has no thread, and the one that opens the file
/// next has the only one.
#[test]
fn a_step_without_a_thread_is_not_waited_for() {
    let dir = Scratch::new();
    let (remote, path) = (dir.remote("remote"), dir.path("local"));
    fs::write(dir.path("remote"), "content").unwrap();
    let runtime = with_blocking_threads(1);
    let (go, wait) = std::sync::mpsc::channel();
    let (from, to) = (remote.clone(), path.clone());
    let blocking = runtime.spawn_blocking(move || {
        wait.recv().unwrap();
        let mut sftp = straumr_sftp::Sftp::from_command(sftp_server(), quick()).unwrap();
        let options = DownloadOptions::default();
        sftp.download_file(from, to, &options, &mut DownloadCheckpoint::default())
            .unwrap()
    });
    runtime.block_on(async {
        let clock = HandClock::new();
        let mut sftp = on_hand(&clock).await;
        let (options, mut checkpoint) = (DownloadOptions::default(), DownloadCheckpoint::default());
        let download = sftp.download_file(&remote, &path, &options, &mut checkpoint);
        drop(stuck(&clock, download, || true).await);
        go.send(()).unwrap();
        let ended = tokio::time::timeout(Duration::from_secs(20), blocking).await;
        assert_eq!(ended.expect("a deadlock").unwrap(), 7);
    });
    drain(&runtime);
    assert_eq!(fs::read(&path).unwrap(), b"content");
}

#[test]
fn a_local_path_is_opened_as_it_was_given() {
    let dir = Scratch::new();
    fs::write(dir.path("remote"), "content").unwrap();
    fs::write(dir.path("precious"), "precious").unwrap();
    run(async {
        let mut sftp = connect().await;
        for path in [dir.path("precious/."), dir.path("precious/"), "".into()] {
            let options = DownloadOptions::default();
            let mut checkpoint = DownloadCheckpoint::default();
            let error = sftp
                .download_file(dir.remote("remote"), &path, &options, &mut checkpoint)
                .await
                .unwrap_err();
            assert!(matches!(error, Error::LocalFile { .. }), "{error}");
            let (options, mut checkpoint) = (UploadOptions::default(), UploadCheckpoint::default());
            let error = sftp
                .upload_file(&path, dir.remote("up"), &options, &mut checkpoint)
                .await
                .unwrap_err();
            assert!(matches!(error, Error::LocalFile { .. }), "{error}");
        }
        assert!(local_file_at_rest("").await.is_err());
    });
    assert_eq!(fs::read(dir.path("precious")).unwrap(), b"precious");
    assert!(!dir.path("up").exists());
}

/// An executor that polls its one task inside `wake`.
struct Inline {
    task: std::sync::Mutex<Option<Pin<Box<dyn Future<Output = ()> + Send>>>>,
    woken: std::sync::atomic::AtomicBool,
}

impl std::task::Wake for Inline {
    fn wake(self: Arc<Self>) {
        self.woken.store(true, Ordering::SeqCst);
        let waker = Waker::from(Arc::clone(&self));
        // Asked again after the lock is gone: a wake that found it taken left
        // its poll to whoever had it.
        while self.woken.load(Ordering::SeqCst) {
            let Ok(mut task) = self.task.try_lock() else {
                return;
            };
            while self.woken.swap(false, Ordering::SeqCst) {
                if let Some(running) = &mut *task
                    && running
                        .as_mut()
                        .poll(&mut Context::from_waker(&waker))
                        .is_ready()
                {
                    *task = None;
                }
            }
        }
    }
}

#[test]
fn an_executor_that_polls_while_it_is_woken_gets_the_last_words() {
    // What this looks for can stop the thread of the runtime for good.
    let (done, ended) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        run(last_words_inline());
        done.send(()).unwrap();
    });
    ended
        .recv_timeout(Duration::from_secs(30))
        .expect("a deadlock, or a failure said above");
}

async fn last_words_inline() {
    let dir = Scratch::new();
    let marker = dir.path("marker");
    // The end of stderr completes the last words, once the marker is there. It
    // goes only when it is asked something: until then there is a session.
    let rest = "take 1 >/dev/null; exec >&-; \
            (n=0; while [ ! -e \"$1\" ] && [ $n -lt 1000 ]; do sleep 0.01; n=$((n+1)); done; \
            echo bye >&2) & exit 7";
    let command = common::process(rest, &marker);
    // On a clock that stands still, so that time cannot end the wait.
    let clock = HandClock::new();
    let mut sftp = Sftp::from_command(command, on(&clock)).await.unwrap();
    let (send, result) = tokio::sync::oneshot::channel();
    let task = Arc::new(Inline {
        task: std::sync::Mutex::new(Some(Box::pin(async move {
            let _sent = send.send(sftp.stat(common::remote("/a")).await);
        }))),
        woken: std::sync::atomic::AtomicBool::new(false),
    });
    Waker::from(task).wake();
    let started = Instant::now();
    while !clock.waits(Duration::from_secs(2)) {
        assert!(started.elapsed() < Duration::from_secs(10), "no last words");
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    fs::write(&marker, "").unwrap();
    let result = tokio::time::timeout(Duration::from_secs(10), result).await;
    match result.expect("woken by the end of stderr").unwrap() {
        Err(Error::Closed(failure)) => {
            assert_eq!(
                (&*failure.message.to_string_lossy(), failure.exit_code),
                ("bye", Some(7))
            );
        }
        other => panic!("{other:?}"),
    }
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
