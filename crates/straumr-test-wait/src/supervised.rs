//! Peer tasks that must finish before their test succeeds.
use crate::{patience, woken_within};
use std::sync::{Arc, Mutex, Weak};
use tokio::task::JoinSet;

/// A connector can register peers but cannot keep the task set alive.
#[derive(Clone)]
pub struct Supervised(Weak<Mutex<Option<JoinSet<()>>>>);

impl Supervised {
    pub fn start(&self, peer: impl Future<Output = ()> + Send + 'static) {
        self.0
            .upgrade()
            .expect("peer started after test")
            .lock()
            .unwrap()
            .as_mut()
            .expect("peer started during teardown")
            .spawn(peer);
    }
}

/// Drop the test's clients before waiting for EOF. A panic or cancellation
/// of the test drops the set and aborts its tasks, even with live connectors.
///
/// This has no guard against a hang. Under time that stands still
/// [`paused::run`](crate::paused::run) is one, and elsewhere [`with_peers`] has its own.
pub async fn supervised<T>(test: impl AsyncFnOnce(Supervised) -> T) -> T {
    let peers = Arc::new(Mutex::new(Some(JoinSet::new())));
    let result = test(Supervised(Arc::downgrade(&peers))).await;
    let mut tasks = peers.lock().unwrap().take().unwrap();
    assert!(!tasks.is_empty(), "no peer started");
    while let Some(done) = tasks.join_next().await {
        if let Err(error) = done {
            std::panic::resume_unwind(error.into_panic());
        }
    }
    result
}

/// As [`supervised`], where the test and its peers together get [`patience`] of
/// the time of their runtime.
pub async fn with_peers<T>(test: impl AsyncFnOnce(Supervised) -> T) -> T {
    woken_within(patience(), supervised(test))
        .await
        .expect("the test or a peer of it hangs")
}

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
