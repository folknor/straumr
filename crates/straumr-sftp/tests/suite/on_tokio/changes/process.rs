use super::*;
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
    let check = |result: Result<straumr_sftp::Transferred>, got: &[u8], offset| {
        assert!(matches!(result, Err(Error::Closed(_))), "{result:?}");
        assert_eq!((got, offset), (&b"abcdef"[..], 6));
    };

    let mut sftp = straumr_sftp::Sftp::from_command(command(), options()).unwrap();
    let (mut got, mut checkpoint) = (Vec::new(), DownloadCheckpoint::default());
    let result = sftp.download_with(remote("/a"), &mut got, &wants, &mut checkpoint);
    check(result, &got, checkpoint.offset().get());
    run(async {
        let mut sftp = Sftp::from_command(command(), options()).await.unwrap();
        let (mut got, mut checkpoint) = (Vec::new(), DownloadCheckpoint::default());
        let result = sftp
            .download_with(remote("/a"), &mut got, &wants, &mut checkpoint)
            .await;
        check(result, &got, checkpoint.offset().get());
    });
}
