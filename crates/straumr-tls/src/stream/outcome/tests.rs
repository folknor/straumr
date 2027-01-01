use super::*;

#[test]
fn a_stream_error_quotes_nobody() {
    let error = StreamError(io::Error::new(io::ErrorKind::BrokenPipe, "hunter2"));
    let shown = std::format!("{error:?}");
    assert_eq!(shown, "StreamError(Custom { kind: BrokenPipe, .. })");
}
