use super::*;

#[test]
fn a_pipe_left_open_names_the_likely_cause() {
    let (send, recv) = mpsc::channel();
    let reader = thread::spawn(move || recv.recv());
    let budget = Budget {
        start: Instant::now(),
        limit: Duration::ZERO,
    };
    let error = budget.join("stdout", reader).unwrap_err();
    send.send(()).unwrap();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert!(error.to_string().contains("descendant"));
}
