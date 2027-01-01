//! That a server cannot fail unseen, and what counts as a failure.

use straumr_sftp::proto::init as opening;

use super::served::play;
use super::*;
use crate::common::{attrs, fields, quick, remote};

use straumr_test_wait::panic_text;

#[track_caller]
fn assert_says(said: &str, expected: &str) {
    assert!(said.contains(expected), "{said}");
}

/// A STAT that is right but for its length.
fn stat(length: u32) -> Vec<u8> {
    let mut packet = fields().u32(7).bytes(b"/a").message(kind::STAT);
    packet[..4].copy_from_slice(&length.to_be_bytes());
    packet
}

/// What a client may send, and how a server that only listens fails over it.
fn conversations() -> Vec<(Vec<u8>, Option<&'static str>)> {
    let whole = stat(11);
    let after = |bytes: &[u8]| [&opening()[..], bytes].concat();
    let too_long = u32::try_from(MAX_PACKET + 1).unwrap();
    vec![
        (opening(), None),
        (after(&whole), None),
        (Vec::new(), Some("no opening message: None")),
        (whole.clone(), Some("no opening message: Some")),
        // The same with something behind the version, and another version.
        (
            fields().u32(3).u32(0).message(kind::INIT),
            Some("no opening message"),
        ),
        (
            fields().u32(4).message(kind::INIT),
            Some("no opening message"),
        ),
        (opening()[..6].to_vec(), Some("cut: 2 of 5 bytes")),
        (after(&whole[..3]), Some("cut: 3 of 4 bytes")),
        (after(&whole[..14]), Some("cut: 10 of 11 bytes")),
        (after(&stat(0)), Some("a request of 0 bytes")),
        (after(&stat(4)), Some("a request of 4 bytes")),
        (after(&stat(too_long)), Some("a request of 262145 bytes")),
        (
            after(&stat(u32::MAX)),
            Some("a request of 4294967295 bytes"),
        ),
        // What is wrong counts after a request that is right too.
        (
            after(&[&whole[..], &whole[..5]].concat()),
            Some("cut: 1 of 11 bytes"),
        ),
    ]
}

fn silence(_: &Seen) -> Option<Vec<u8>> {
    Some(Vec::new())
}

#[test]
fn what_a_client_may_not_send_fails_the_test() {
    for (sent, expected) in conversations() {
        let talk = || {
            let (_peer, _read, mut write) = play(|read, write| {
                check_opening(read_request(read)?)?;
                answers(read, write, &[], silence)
            });
            write.write_all(&sent).unwrap();
        };
        match expected {
            None => talk(),
            Some(expected) => assert_says(&panic_text(talk), expected),
        }
    }
}

#[test]
fn a_packet_is_a_request_and_nothing_more() {
    let packet = stat(11);
    let request = Seen::parse(&packet).unwrap();
    assert_eq!((request.kind, request.id), (kind::STAT, 7));
    assert_eq!(request.field(), (&b"/a"[..], &b""[..]));
    let longer = [&packet[..], b"x"].concat();
    let error = Seen::parse(&longer).unwrap_err();
    assert_says(&error.to_string(), "more than a request of 11 bytes");
}

#[test]
fn a_server_that_fails_after_its_last_answer_fails_the_test() {
    let last = |then: fn() -> io::Result<()>| {
        panic_text(move || {
            let mut sftp = scripted(Driver::Blocking, quick(), move |read, write| {
                send(write, &version(&[]))?;
                let request = expect_request(read)?;
                send(write, &attrs(request.id, 1, 1))?;
                assert_eq!(read_request(read)?, None);
                then()
            })
            .unwrap();
            sftp.stat(remote("/a")).unwrap();
            sftp.close().unwrap();
        })
    };
    assert_says(&last(|| panic!("too late")), "too late");
    let error = || Err(io::Error::other("no luck"));
    assert_says(&last(error), "server of this test failed: no luck");
}

/// The client only finds that there is no session.
#[test]
fn a_server_that_fails_while_a_client_connects_says_why() {
    let said = panic_text(|| {
        drop(scripted(Driver::Blocking, quick(), |_, _| {
            panic!("its own words")
        }));
    });
    assert_eq!(said, "its own words");
}

/// The client has gone before the first answer, and all that it had sent is looked at.
#[test]
fn what_nobody_reads_the_answer_to_is_looked_at() {
    let said = panic_text(|| {
        let (_peer, read, mut write) = play(|read, write| {
            // Until the client has closed its other end.
            while send(write, &[0; 100])? {}
            check_opening(read_request(read)?)?;
            let mut count = 0;
            answers(read, write, &[], move |_| {
                count += 1;
                assert_ne!(count, 3, "the third request");
                Some(vec![0; 100])
            })
        });
        drop(read);
        let sent = [opening(), stat(11), stat(11), stat(11)].concat();
        write.write_all(&sent).unwrap();
    });
    assert_says(&said, "the third request");
}

/// It is waited for otherwise, for as long as a test has patience.
#[test]
fn a_test_that_fails_does_not_wait_for_its_server() {
    let (release, held) = std::sync::mpsc::channel::<()>();
    let begun = std::time::Instant::now();
    let said = panic_text(|| {
        let _peer = Peer::start(move || {
            let _released = held.recv();
            Ok(())
        });
        panic!("the test itself");
    });
    assert_eq!(said, "the test itself");
    assert!(begun.elapsed() < patience());
    drop(release);
}

#[cfg(feature = "tokio")]
mod on_tokio {
    use tokio::io::AsyncWriteExt;

    use super::super::on_tokio::answers;
    use super::*;

    #[test]
    fn what_a_client_may_not_send_fails_the_test() {
        for (sent, expected) in conversations() {
            let talk = || {
                with_peers(async |peers| {
                    let (mut client, server) = tokio::io::duplex(1000);
                    let silent = |r: Seen| async move { silence(&r) };
                    peers.start(answers(server, &[], silent));
                    client.write_all(&sent).await.unwrap();
                });
            };
            match expected {
                None => talk(),
                Some(expected) => assert_says(&panic_text(talk), expected),
            }
        }
    }

    /// Its answer goes on after the client has gone, and only then goes wrong.
    #[test]
    fn a_server_that_fails_after_the_test_is_done_fails_it() {
        for paused in [false, true] {
            let test = async |peers: &Peers| {
                let mut sftp = scripted_async(peers, &[], |r| async move {
                    if r.kind == kind::REMOVE {
                        for _ in 0..3 {
                            tokio::task::yield_now().await;
                        }
                        panic!("too late");
                    }
                    Some(attrs(r.id, 1, 1))
                })
                .await;
                sftp.stat(remote("/a")).await.unwrap();
                let mut removal = Box::pin(sftp.remove_file(remote("/a")));
                std::future::poll_fn(|cx| {
                    assert!(removal.as_mut().poll(cx).is_pending());
                    std::task::Poll::Ready(())
                })
                .await;
            };
            let said = panic_text(|| {
                if paused {
                    with_peers_paused(test);
                } else {
                    with_peers(test);
                }
            });
            assert_eq!(said, "too late");
        }
    }

    #[test]
    fn an_error_of_a_server_fails_the_test() {
        let said = panic_text(|| {
            with_peers(async |peers| {
                peers.start(async { Ok(()) });
                peers.start(async { Err(io::Error::other("no luck")) });
            });
        });
        assert_says(&said, "server of this test failed: no luck");
    }

    /// Time that stands still goes on for it once nobody else has anything to do.
    #[test]
    fn a_server_that_sleeps_is_waited_for() {
        const DAY: std::time::Duration = std::time::Duration::from_secs(24 * 3600);
        let said = panic_text(|| {
            with_peers_paused(async |peers| {
                peers.start(async {
                    straumr_test_wait::paused::pass(DAY).await;
                    panic!("a day later");
                });
            });
        });
        assert_eq!(said, "a day later");
    }
}

#[cfg(all(straumr_sftp_peer, feature = "tokio"))]
#[test]
fn repository_peer_opens_both_drivers() {
    use crate::common::{quick, version};
    use straumr_sftp::test_peer;
    let (_peer, read, write) = super::served::play(|read, write| {
        super::check_opening(super::read_request(read)?)?;
        write.write_all(&version(&[]))?;
        assert!(super::read_request(read)?.is_none());
        Ok(())
    });
    test_peer::blocking(read, write, None, quick())
        .unwrap()
        .close()
        .unwrap();

    crate::common::with_peers(async |peers| {
        let (client, mut server) = tokio::io::duplex(100);
        peers.start(async move {
            super::take_opening_async(&mut server).await?;
            assert!(super::send_async(&mut server, &version(&[])).await?);
            assert!(super::read_request_async(&mut server).await?.is_none());
            Ok(())
        });
        let (read, write) = tokio::io::split(client);
        test_peer::tokio(read, write, quick())
            .await
            .unwrap()
            .close()
            .await
            .unwrap();
    });
}
