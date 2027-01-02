use super::*;
const BACKEND_PROBE: Duration = Duration::from_millis(20);

macro_rules! backend {
    ($name:ident, $sys:ty) => {
        #[test]
        fn $name() {
            for connection in Connection::each() {
                let held = connection.room == straumr_test_base::Room::UntilRead;
                let sys = <$sys>::new().unwrap();
                let (mut client, socket) = ends(connection);
                let (_quiet, other) = pair();
                sys.add(&socket, WatchToken::new(7).unwrap(), Interest::Input)
                    .unwrap();
                sys.add(&other, WatchToken::new(8).unwrap(), Interest::Input)
                    .unwrap();
                let mut keys = Vec::new();
                // Rings and quiet sockets are not reported.
                sys.ring();
                sys.wait(&mut keys, BACKEND_PROBE).unwrap();
                sys.wait(&mut keys, BACKEND_PROBE).unwrap();
                assert!(keys.is_empty(), "{keys:?}");
                client.write_all(b"x").unwrap();
                let end = Instant::now() + patience();
                while keys.is_empty() && Instant::now() < end {
                    sys.wait(&mut keys, Duration::from_secs(1)).unwrap();
                }
                assert_eq!(keys, [WatchToken::new(7).unwrap()]);
                // Deleted, it stays quiet though its input is unread.
                sys.delete(&socket, WatchToken::new(7).unwrap(), Interest::Input)
                    .unwrap();
                keys.clear();
                sys.wait(&mut keys, BACKEND_PROBE).unwrap();
                assert!(keys.is_empty(), "{keys:?}");
                // Added again, it is reported again.
                sys.add(&socket, WatchToken::new(9).unwrap(), Interest::Input)
                    .unwrap();
                while keys.is_empty() && Instant::now() < end {
                    sys.wait(&mut keys, Duration::from_secs(1)).unwrap();
                }
                assert_eq!(keys, [WatchToken::new(9).unwrap()]);
                sys.delete(&socket, WatchToken::new(9).unwrap(), Interest::Input)
                    .unwrap();
                keys.clear();
                // A full socket is not reported for its unread input, nor for
                // the end of it.
                client.shutdown(std::net::Shutdown::Write).unwrap();
                fill(socket.test_tcp());
                let end = Instant::now() + patience();
                sys.add(&socket, WatchToken::new(10).unwrap(), Interest::Room)
                    .unwrap();
                sys.ring();
                for _ in 0..2 {
                    sys.wait(&mut keys, BACKEND_PROBE).unwrap();
                }
                // Over TCP there can be room again by now. That is told, and once more after this.
                if !keys.is_empty() {
                    assert!(
                        !held && keys.iter().all(|key| *key == WatchToken::new(10).unwrap()),
                        "{keys:?}"
                    );
                    keys.clear();
                    sys.delete(&socket, WatchToken::new(10).unwrap(), Interest::Room)
                        .unwrap();
                    sys.add(&socket, WatchToken::new(10).unwrap(), Interest::Room)
                        .unwrap();
                }
                let reading = thread::spawn(move || {
                    std::io::copy(&mut client, &mut std::io::sink()).unwrap();
                });
                while keys.is_empty() && Instant::now() < end {
                    sys.wait(&mut keys, Duration::from_secs(1)).unwrap();
                }
                assert_eq!(keys, [WatchToken::new(10).unwrap()]);
                sys.delete(&socket, WatchToken::new(10).unwrap(), Interest::Room)
                    .unwrap();
                // Whichever comes first of the two, and nothing once deleted.
                for (input, room) in [(true, true), (false, true), (true, false)] {
                    let both = Interest::Duplex { input, room };
                    keys.clear();
                    sys.add(&socket, WatchToken::new(11).unwrap(), both)
                        .unwrap();
                    while keys.is_empty() && Instant::now() < end {
                        sys.wait(&mut keys, Duration::from_secs(1)).unwrap();
                    }
                    assert!(
                        keys.contains(&WatchToken::new(11).unwrap())
                            && keys.iter().all(|key| *key == WatchToken::new(11).unwrap())
                    );
                    sys.delete(&socket, WatchToken::new(11).unwrap(), both)
                        .unwrap();
                }
                keys.clear();
                sys.wait(&mut keys, BACKEND_PROBE).unwrap();
                assert!(keys.is_empty(), "{keys:?}");
                socket.shutdown(std::net::Shutdown::Write).unwrap();
                reading.join().unwrap();
            }
        }
    };
}
backend!(native_backend, sys::Sys);
backend!(poll_backend, fallback::Sys);

#[test]
fn watch_tokens_wrap_without_using_the_bell_or_a_live_generation() {
    assert!(WatchToken::new(0).is_none());
    let mut tokens = Watches::default();
    let old = tokens.reserve(crate::test_id(1), 3).unwrap();
    assert_eq!(tokens.live.remove(&old), Some(crate::test_id(1)));
    let new = tokens.reserve(crate::test_id(1), 3).unwrap();
    assert_ne!(new, old);
    assert!(!tokens.live.contains_key(&old));
    assert_eq!(
        tokens.reserve(crate::test_id(9), 3).unwrap(),
        WatchToken::new(3).unwrap()
    );
    assert_eq!(tokens.reserve(crate::test_id(8), 3).unwrap(), old);
    assert!(tokens.reserve(crate::test_id(7), 3).is_err());
}
#[test]
fn backend_errors_retain_operation_and_failure() {
    removed(Err(io::ErrorKind::NotFound.into())).unwrap();
    for kind in [io::ErrorKind::Unsupported, io::ErrorKind::OutOfMemory] {
        let error = watch_error("create queue", kind.into());
        assert_eq!(error.kind(), kind);
        assert!(error.to_string().contains(sys::NAME));
        assert!(error.to_string().contains("create queue"));
        assert_eq!(removed(Err(kind.into())).unwrap_err().kind(), kind);
    }
}
