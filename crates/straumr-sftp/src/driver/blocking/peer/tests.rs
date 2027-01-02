use super::*;
use crate::driver::opened;
#[test]
fn lost_workers_publish_failure_and_preserve_possible_bytes() {
    struct Broken(bool);
    impl Read for Broken {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            panic!("read")
        }
    }
    impl Write for Broken {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            panic!("write")
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    impl Drop for Broken {
        fn drop(&mut self) {
            if self.0 {
                panic!("drop")
            }
        }
    }
    let pipes = || {
        let (session, log) = opened();
        (session, Pipes::new(BlockingClock::system(), log))
    };
    let (_, reading) = pipes();
    let shared = &reading.shared;
    shared.guarded(IoWorker::Reader, || shared.read_loop(Broken(false)));
    assert!(shared.lock().is_broken() && shared.lock().has_news());
    for destructor in [false, true] {
        let (mut session, writing) = pipes();
        let shared = &writing.shared;
        let path = crate::model::RemotePath::new("p").unwrap();
        let ticket = (!destructor).then(|| {
            session
                .request(crate::session::calls::remove(&path))
                .unwrap()
        });
        let before = shared.lock().written();
        shared.lock().close(&mut session.link());
        shared.guarded(IoWorker::Writer, || {
            shared.write_loop(Broken(destructor));
        });
        let mut state = shared.lock();
        assert!(state.has_news() && state.failure().is_some());
        assert_eq!(state.flushed(&session.link()), Flushed::Failed);
        assert_eq!(state.written(), before);
        // Whoever panics in a write may have delivered it, and nobody waits for the answer.
        assert!(state.has_ended(&mut session.link()));
        drop(state);
        if let Some(ticket) = ticket {
            assert_eq!(
                session.delivery(ticket),
                Some(crate::session::Delivery::MaybeSent)
            );
        }
    }
    let (send, receive) = mpsc::sync_channel(1);
    drop(receive);
    assert!(give(straumr_host::ThreadRole::Write, &send, ()).is_err());
}
