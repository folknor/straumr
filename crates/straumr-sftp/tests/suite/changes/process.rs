use super::*;
use straumr_test_support::{eventually_async, when_woken};

/// What a process had said by the end of the time is in the error, for both
/// drivers, and nothing more is waited for.
#[test]
fn a_timeout_has_what_was_said_by_then() {
    let options = SessionOptions {
        connect_timeout: straumr_sftp::SessionTimeout::new(Duration::from_millis(700)).unwrap(),
        last_words_timeout: straumr_sftp::SessionTimeout::new(Duration::from_secs(15)).unwrap(),
        ..quick()
    };
    let command = || {
        let mut command = straumr_test_support::require_peer("sh");
        command.args(["-c", "echo waiting for the token >&2; exec sleep 30"]);
        command
    };
    let started = std::time::Instant::now();
    let blocking = straumr_sftp::Sftp::from_command(command(), options.clone()).unwrap_err();
    let on_tokio = run(Sftp::from_command(command(), options)).unwrap_err();
    assert!(started.elapsed() < Duration::from_secs(10));
    for error in [blocking, on_tokio] {
        let shown = error.to_string();
        let Error::TimedOut {
            limit,
            failure,
            duration,
        } = error
        else {
            panic!("{error}");
        };
        assert_eq!(limit, Timeout::Connect);
        assert!(duration.is_some());
        assert_eq!(failure.message, "waiting for the token");
        assert_eq!(failure.exit_code(), None);
        assert!(shown.contains("waiting for the token"), "{shown}");
    }
}

/// What the process has said is not lost with the future that waited for more.
#[test]
fn last_words_that_nobody_waits_for_are_kept() {
    run(async {
        let dir = common::Scratch::new();
        let clock = common::HandClock::new();
        let options = SessionOptions {
            last_words_timeout: straumr_sftp::SessionTimeout::new(Duration::from_secs(15)).unwrap(),
            ..common::on(&clock)
        };
        // Closes its outputs and stays.
        let rest = "echo no more space >&2; exec sleep 30 >&- 2>&-";
        let command = common::process(rest, &dir.path("unused"));
        let mut sftp = Sftp::from_command(command, options).await.unwrap();
        // The clock stands still, so no other call can wait to the end.
        let waited_for = async {
            // One task reads the words, and ends when it has them. The other waits for
            // the process, which stays. The same poll that waits on the clock starts it.
            let tasks = tokio::runtime::Handle::current().metrics();
            eventually_async("the wait for the process alone", async || {
                clock.waits(Duration::from_secs(15)) && tasks.num_alive_tasks() == 1
            })
            .await;
        };
        tokio::select! {
            // By its own wakes, and not whenever the other one looks.
            result = when_woken(stat(&mut sftp)) => panic!("{result:?}"),
            () = waited_for => {}
        }
        let result = stat(&mut sftp).await;
        let Err(Error::Closed(failure)) = result else {
            panic!("{result:?}");
        };
        assert_eq!(failure.message, "no more space");
    });
}

/// The last bytes are part of a short reply, the end is right behind them, and
/// the process goes on. They are delivered before it is waited for.
#[test]
fn a_short_reply_is_delivered_before_the_last_words() {
    let dir = common::Scratch::new();
    let replies = dir.path("replies");
    let bytes = [
        handle(0, b"h"),
        attrs(1, 8, 1),
        data(2, b"abcd"),
        data(3, b"ef"),
    ];
    std::fs::write(&replies, bytes.concat()).unwrap();
    // Each reply once its request has come, then the end of the output.
    let rest = "exec 3<\"$1\"; \
        take 23 >/dev/null; take 14 <&3; take 14 >/dev/null; take 29 <&3; \
        take 26 >/dev/null; take 17 <&3; take 26 >/dev/null; take 15 <&3; \
        exec sleep 30 >&-";
    let options = || SessionOptions {
        chunk_size: straumr_sftp::ChunkSize::new(4).unwrap(),
        last_words_timeout: straumr_sftp::SessionTimeout::new(Duration::from_millis(300)).unwrap(),
        ..quick()
    };
    let command = || common::process(rest, &replies);
    let wants = DownloadOptions::default();
    let check = |result: Result<u64>, got: &[u8], offset| {
        assert!(matches!(result, Err(Error::Closed(_))), "{result:?}");
        assert_eq!((got, offset), (&b"abcdef"[..], 6));
    };

    let mut sftp = straumr_sftp::Sftp::from_command(command(), options()).unwrap();
    let (mut got, mut checkpoint) = (Vec::new(), DownloadCheckpoint::default());
    let result = sftp.download_with(remote("/a"), &mut got, &wants, &mut checkpoint);
    check(result, &got, checkpoint.offset());
    run(async {
        let mut sftp = Sftp::from_command(command(), options()).await.unwrap();
        let (mut got, mut checkpoint) = (Vec::new(), DownloadCheckpoint::default());
        let result = sftp
            .download_with(remote("/a"), &mut got, &wants, &mut checkpoint)
            .await;
        check(result, &got, checkpoint.offset());
    });
}
