use super::*;

#[tokio::test]
#[should_panic(expected = "late peer failure")]
async fn a_peer_failure_reaches_the_test() {
    with_peers(async |peers| {
        peers.start(async {});
        peers.start(async { panic!("late peer failure") });
    })
    .await;
}

#[tokio::test]
async fn a_client_is_gone_before_the_peers_are_joined() {
    use std::sync::atomic::{AtomicBool, Ordering::SeqCst};

    let finished = Arc::new(AtomicBool::new(false));
    with_peers(async |peers| {
        let client = Arc::new(());
        let gone = Arc::downgrade(&client);
        let done = Arc::clone(&finished);
        peers.start(async move {
            assert!(gone.upgrade().is_none());
            done.store(true, SeqCst);
        });
    })
    .await;
    assert!(finished.load(SeqCst));
}
