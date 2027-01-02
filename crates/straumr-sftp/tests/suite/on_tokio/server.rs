//! Transfers over an in-memory stream and waits for a child process.

use std::time::{Duration, Instant};

use super::deadlines::is_woken;
use super::run;
use crate::common::{self, HandClock, Peer, Scratch, filesystem, on, pattern, quick, with_peers};
use straumr_sftp::tokio::Sftp;
use straumr_sftp::{
    DownloadCheckpoint, DownloadOptions, Error, SessionOptions, SshConfig, UploadOptions,
};
use tokio::io::AsyncWriteExt;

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
        let (_peer, mut sftp) = connect().await;
        straumr_test_sftp::asynchronous::the_round_trip_works(&mut sftp).await;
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

#[test]
fn a_dropped_download_resumes_exactly() {
    run(async {
        let (_peer, mut sftp) = connect().await;
        straumr_test_sftp::asynchronous::a_dropped_download_resumes_exactly(&mut sftp).await;
        sftp.close().await.unwrap();
    });
}

#[test]
fn a_dropped_upload_resumes_exactly() {
    run(async {
        let (_peer, mut sftp) = connect().await;
        straumr_test_sftp::asynchronous::a_dropped_upload_resumes_exactly(&mut sftp).await;
        sftp.close().await.unwrap();
    });
}

#[test]
fn a_dropped_atomic_upload_is_cleaned_up_and_accounted_for() {
    run(async {
        let (_peer, mut sftp) = connect().await;
        straumr_test_sftp::asynchronous::a_dropped_atomic_upload_is_cleaned_up_and_accounted_for(
            &mut sftp,
        )
        .await;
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
        straumr_test_sftp::asynchronous::the_last_instant_of_the_clock_is_a_usable_deadline(
            &mut sftp,
        )
        .await;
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
