use super::*;
const BACKEND_PROBE: Duration = Duration::from_millis(20);

macro_rules! backend {
    ($name:ident, $sys:ty) => {
        #[test]
        fn $name() {
            for connection in Connection::each() {
                let held = connection.held;
                let sys = <$sys>::new().unwrap();
                let (mut client, socket) = ends(connection);
                let (_quiet, other) = pair();
                sys.add(&socket, 7, Interest::Input).unwrap();
                sys.add(&other, 8, Interest::Input).unwrap();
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
                assert_eq!(keys, [7]);
                // Deleted, it stays quiet though its input is unread.
                sys.delete(&socket, 7, Interest::Input).unwrap();
                keys.clear();
                sys.wait(&mut keys, BACKEND_PROBE).unwrap();
                assert!(keys.is_empty(), "{keys:?}");
                // Added again, it is reported again.
                sys.add(&socket, 9, Interest::Input).unwrap();
                while keys.is_empty() && Instant::now() < end {
                    sys.wait(&mut keys, Duration::from_secs(1)).unwrap();
                }
                assert_eq!(keys, [9]);
                sys.delete(&socket, 9, Interest::Input).unwrap();
                keys.clear();
                // A full socket is not reported for its unread input, nor for
                // the end of it.
                client.shutdown(std::net::Shutdown::Write).unwrap();
                fill(tcp(&socket));
                let end = Instant::now() + patience();
                sys.add(&socket, 10, Interest::Room).unwrap();
                sys.ring();
                for _ in 0..2 {
                    sys.wait(&mut keys, BACKEND_PROBE).unwrap();
                }
                // Over TCP there can be room again by now. That is told, and once more after this.
                if !keys.is_empty() {
                    assert!(!held && keys.iter().all(|key| *key == 10), "{keys:?}");
                    keys.clear();
                    sys.delete(&socket, 10, Interest::Room).unwrap();
                    sys.add(&socket, 10, Interest::Room).unwrap();
                }
                let reading = thread::spawn(move || {
                    std::io::copy(&mut client, &mut std::io::sink()).unwrap();
                });
                while keys.is_empty() && Instant::now() < end {
                    sys.wait(&mut keys, Duration::from_secs(1)).unwrap();
                }
                assert_eq!(keys, [10]);
                sys.delete(&socket, 10, Interest::Room).unwrap();
                // Whichever comes first of the two, and nothing once deleted.
                for (input, room) in [(true, true), (false, true), (true, false)] {
                    let both = Interest::Duplex { input, room };
                    keys.clear();
                    sys.add(&socket, 11, both).unwrap();
                    while keys.is_empty() && Instant::now() < end {
                        sys.wait(&mut keys, Duration::from_secs(1)).unwrap();
                    }
                    assert!(keys.contains(&11) && keys.iter().all(|key| *key == 11));
                    sys.delete(&socket, 11, both).unwrap();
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
    let mut tokens = Watches::default();
    let old = tokens.reserve(u64::MAX, 3).unwrap();
    assert_eq!(tokens.live.remove(&old), Some(u64::MAX));
    let new = tokens.reserve(u64::MAX, 3).unwrap();
    assert_ne!(new, old);
    assert!(!tokens.live.contains_key(&old));
    assert_eq!(tokens.reserve(9, 3).unwrap(), 2);
    assert_eq!(tokens.reserve(8, 3).unwrap(), 0);
    assert!(tokens.reserve(7, 3).is_err());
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
