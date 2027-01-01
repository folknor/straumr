use super::*;

#[tokio::test(flavor = "current_thread")]
async fn a_locked_path_does_not_delay_the_stop() {
    let scratch = straumr_test_base::Scratch::new("stop-before-cleanup");
    let path = scratch.path().join("s.sock");
    let local = Local::bind(&path).await.unwrap();
    let name = crate::local::lock_name(&path).unwrap();
    let lock = std::fs::OpenOptions::new().write(true).open(name).unwrap();
    lock.try_lock().unwrap();
    let (tx, events) = std::sync::mpsc::sync_channel(8);
    let server = Server::new(App::default()).with_events(tx);
    let mut serving = Box::pin(local.serve(server, async {}));
    assert!(poll_once(serving.as_mut()).await.is_none());
    assert!(events.try_iter().any(|event| matches!(
        event,
        ListenerEvent::Stopping {
            kind: crate::StopKind::Graceful
        }
    )));
    assert!(path.exists());
    drop(lock);
    serving.await.unwrap();
    assert!(!path.exists());
}
