use super::*;
use std::time::Duration;
use straumr_crypto::rng::RngCore;

fn active(t: &HostTrust) -> Exchange<'_> {
    let mut x = start(t);
    drain(&mut x);
    x.deadline = Deadline::Never;
    x.server = b"SSH-2.0-peer comment".to_vec();
    let mut keys = verified();
    keys.algorithms = Some("rsa-sha2-512".into());
    x.state = Client::Running(Running {
        keys,
        service: Service::Echo { received: 0 },
        replies: Default::default(),
        renew: Deadline::after(x.now, limits::KEY_AGE),
    });
    x
}

fn feed(x: &mut Exchange<'_>, peer: &mut Direction, payload: &[u8]) -> Result<()> {
    let mut rng = drbg(b"noise", b"");
    let wire = peer.seal(payload, &mut rng)?;
    for piece in wire.chunks(3) {
        assert_eq!(
            x.input(&Marked::new(piece, ()).unwrap(), &mut rng)?,
            piece.len()
        );
    }
    Ok(())
}

fn take(x: &mut Exchange<'_>, peer: &mut Direction) -> Vec<u8> {
    x.advance(x.now, &mut drbg(b"padding", b"")).unwrap();
    peer.open(&mut drain(x)).unwrap().to_vec()
}

#[test]
fn three_renewals_keep_service_and_first_hash_across_both_switches() {
    let trust = trust(b"host");
    let mut x = active(&trust);
    let a = agreement();
    let session = a.h;
    let mut tx = Direction::new(Cipher::Aes128, &a, &session, *b"BD").unwrap();
    let mut rx = Direction::new(Cipher::Aes256, &a, &session, *b"AC").unwrap();
    let mut previous = vec![0; 16];
    let mut count = 0;
    for round in 0..3 {
        let mut rng = drbg(b"round", &[round]);
        let mut lists = LISTS;
        lists[0] = if round == 0 {
            "mlkem768x25519-sha256"
        } else {
            METHODS
        };
        lists[2] = C128;
        lists[3] = C256;
        let offer = proposal(lists, false);
        // Local, simultaneous (our offer still in the write slot), remote.
        let mut ours = None;
        if round != 2 {
            x.advance(x.now + limits::KEY_AGE, &mut rng).unwrap();
            if round == 0 {
                ours = Some(take(&mut x, &mut rx));
            }
            for _ in 0..50 {
                feed(&mut x, &mut tx, &[94]).unwrap();
                count += 1;
            }
            for i in 0..32 {
                feed(&mut x, &mut tx, &[80, i]).unwrap();
                count += 1;
            }
            feed(&mut x, &mut tx, &[2, 0, 0, 0, 0]).unwrap();
        }

        let mut coins = drbg(b"method", &[round]);
        let wire = tx.seal(&offer, &mut rng).unwrap();
        x.input(&Marked::new(&wire, ()).unwrap(), &mut coins)
            .unwrap();
        assert!(x.state.sender().is_none());
        let ours = ours.unwrap_or_else(|| take(&mut x, &mut rx));
        assert_eq!(ours[0], 20);
        assert_ne!(&ours[1..17], previous);
        previous = ours[1..17].to_vec();
        assert_eq!(&ours[17..21], &21u32.to_be_bytes());
        assert_eq!(&ours[21..42], b"mlkem768x25519-sha256");
        let init = take(&mut x, &mut rx);
        let mut coins = drbg(b"method", &[round]);
        if round == 2 {
            coins.try_fill_bytes(&mut [0; 16]).unwrap();
        }
        let hybrid = hybrid::Hybrid::start(&mut coins).unwrap();
        assert_eq!(init, hybrid.init().unwrap());
        let prefix =
            hybrid::transcript([identification::CLIENT, &x.server, &ours, &offer]).unwrap();
        let next = hybrid
            .finish(prefix, key(b"host").blob(), &[9; 1120])
            .unwrap();
        assert_ne!(next.h, session);
        let mut payload = vec![31];
        payload.extend(sign_hash(b"host", b"host", &next.h));
        let mut wire = tx.seal(&payload, &mut rng).unwrap();
        let reply_len = wire.len();
        wire.extend(tx.seal(&[21], &mut rng).unwrap());
        let mut fresh = Direction::new(Cipher::Aes256, &next, &session, *b"BD").unwrap();
        let new_end = wire.len();
        wire.extend(fresh.seal(&[200], &mut rng).unwrap());
        assert_eq!(
            x.input(&Marked::new(&wire, ()).unwrap(), &mut rng),
            Ok(reply_len)
        );
        assert!(!x.duplex());
        assert_eq!(take(&mut x, &mut rx), [21]);
        rx = Direction::new(Cipher::Aes128, &next, &session, *b"AC").unwrap();
        let r = x.state.sender().unwrap();
        assert_eq!((r.keys.send.sequence, r.keys.send.bytes), (0, 0));
        assert_eq!(r.keys.receive.sequence, tx.sequence - 1);
        if round != 2 {
            for i in 0..32 {
                assert_eq!(take(&mut x, &mut rx), [80, i]);
            }
        }
        assert_eq!(
            x.input(&Marked::new(&wire[reply_len..], ()).unwrap(), &mut rng),
            Ok(new_end - reply_len)
        );
        let Client::Running(r) = &x.state else {
            panic!()
        };
        assert_eq!((r.keys.receive.sequence, r.keys.receive.bytes), (0, 0));
        assert_eq!(r.keys.send.sequence, rx.sequence);
        assert_eq!(r.keys.evidence().session, &session);
        assert_eq!(r.keys.evidence().server_sig_algs, Some("rsa-sha2-512"));
        assert!(matches!(r.service, Service::Echo { received } if received == count));
        x.input(&Marked::new(&wire[new_end..], ()).unwrap(), &mut rng)
            .unwrap();
        assert_eq!(take(&mut x, &mut rx), [3, 0, 0, 0, 0]);
        tx = fresh;
    }
}

#[test]
fn age_and_both_byte_limits_start_one_bounded_exchange() {
    let t = trust(b"host");
    let mut rng = drbg(b"time", b"");
    let tick = Duration::from_nanos(1);
    for cause in 0..3 {
        let mut x = active(&t);
        let age = x.now + limits::KEY_AGE;
        assert_eq!(x.deadline(), Deadline::At(age));
        let r = x.state.sender().unwrap();
        r.keys.send.bytes = limits::REKEY_BYTES - 1;
        r.keys.receive.bytes = limits::REKEY_BYTES - 1;
        x.advance(age - tick, &mut rng).unwrap();
        assert!(x.output.is_none());
        let r = x.state.sender().unwrap();
        let now = match cause {
            0 => {
                r.keys.send.bytes += 1;
                age - tick
            }
            1 => {
                r.keys.receive.bytes += 1;
                age - tick
            }
            _ => age + limits::KEY_AGE,
        };
        x.advance(now, &mut rng).unwrap();
        assert!(matches!(x.state, Client::Rekey(_, Kex::AwaitOffer(_), _)));
        let end = now + limits::REKEY;
        assert_eq!(x.deadline(), Deadline::At(end));
        x.advance(end - tick, &mut rng).unwrap();
        assert_eq!(x.advance(end, &mut rng), Err(Error::Timeout));
        assert!(matches!(x.turn(NonZeroUsize::MAX), Err(Error::Closed)));
    }
}

#[test]
fn full_queue_keeps_reading_until_another_reply_is_required() {
    let t = trust(b"host");
    let a = agreement();
    for bytes in [false, true] {
        let mut x = active(&t);
        x.advance(x.now + limits::KEY_AGE, &mut drbg(b"renew", b""))
            .unwrap();
        let mut tx = Direction::new(Cipher::Aes128, &a, &a.h, *b"BD").unwrap();
        if bytes {
            feed(&mut x, &mut tx, &vec![80; limits::CONTROL_BYTES - 1]).unwrap();
            feed(&mut x, &mut tx, &[80]).unwrap();
        } else {
            for _ in 0..limits::CONTROL_REPLIES {
                feed(&mut x, &mut tx, &[80]).unwrap();
            }
        }
        feed(&mut x, &mut tx, &[94]).unwrap();
        assert_eq!(feed(&mut x, &mut tx, &[80]), Err(Error::ReplyLimit));
        assert!(matches!(x.state, Client::Closed));
    }
}

#[test]
fn renewal_rechecks_the_signature_and_rejects_a_second_trusted_key() {
    let mut store = HostStore::new();
    for label in [b"host", b"also"] {
        store.pin(Scope::any(), key(label)).unwrap();
    }
    let trust = store.freeze().unwrap();
    let a = agreement();
    for (label, expected) in [(b"host", Error::Signature), (b"also", Error::ChangedHost)] {
        let mut x = active(&trust);
        let mut tx = Direction::new(Cipher::Aes128, &a, &a.h, *b"BD").unwrap();
        let Client::Running(r) = x.state else {
            panic!()
        };
        let mut method = reply();
        method.prefix.update(b"fresh transcript");
        let mut prefix = Sha256::new();
        prefix.update(b"fresh transcript");
        let fresh = reply()
            .hybrid
            .finish(prefix, key(label).blob(), &[9; 1120])
            .unwrap();
        let hash = if label == b"host" { &a.h } else { &fresh.h };
        x.state = Client::Rekey(
            r,
            Kex::AwaitReply(Box::new(method)),
            Deadline::after(x.now, limits::REKEY),
        );
        let mut payload = vec![31];
        payload.extend(sign_hash(label, label, hash));
        assert_eq!(feed(&mut x, &mut tx, &payload), Err(expected));
        assert!(x.evidence().is_none());
        assert!(matches!(x.turn(NonZeroUsize::MAX), Err(Error::Closed)));
    }
}

#[test]
fn peer_offer_does_not_replace_a_partially_written_packet() {
    let t = trust(b"host");
    let mut x = active(&t);
    let a = agreement();
    let mut tx = Direction::new(Cipher::Aes128, &a, &a.h, *b"BD").unwrap();
    let mut rx = Direction::new(Cipher::Aes256, &a, &a.h, *b"AC").unwrap();
    feed(&mut x, &mut tx, &[80, 42]).unwrap();
    let Turn::Write(w) = x.turn(NonZeroUsize::MAX).unwrap() else {
        panic!()
    };
    let mut packet = w.wire()[..7].to_vec();
    w.settle(7).unwrap();
    feed(&mut x, &mut tx, &proposal(LISTS, false)).unwrap();
    packet.extend(drain(&mut x));
    assert_eq!(rx.open(&mut packet).unwrap(), [80, 42]);
    assert_eq!(take(&mut x, &mut rx)[0], 20);
    assert_eq!(take(&mut x, &mut rx)[0], 30);
    assert_eq!(feed(&mut x, &mut tx, &[94]), Err(Error::Unexpected));
}

#[test]
fn renewal_preserves_the_earlier_phase_and_closes_extension_window() {
    let t = trust(b"host");
    let mut x = start(&t);
    drain(&mut x);
    x.state = running(verified(), true);
    let end = x.deadline();
    let a = agreement();
    let mut tx = Direction::new(Cipher::Aes128, &a, &a.h, *b"BD").unwrap();
    x.advance(x.now + Duration::from_secs(2), &mut drbg(b"later", b""))
        .unwrap();
    feed(&mut x, &mut tx, &proposal(LISTS, false)).unwrap();
    assert_eq!(x.deadline(), end);
    let Client::Rekey(r, ..) = &x.state else {
        panic!()
    };
    assert!(matches!(
        r.service,
        Service::AwaitAccept { extensions: false }
    ));
    let Deadline::At(at) = end else { panic!() };
    assert_eq!(x.advance(at, &mut drbg(b"end", b"")), Err(Error::Timeout));
}

#[test]
fn every_message_during_renewal() {
    use Action::*;
    let t = trust(b"host");
    let states = [
        Kex::Start(vec![], None),
        Kex::Start(vec![], Some(Box::new(reply()))),
        Kex::AwaitOffer(vec![]),
        Kex::Init(Box::new(reply())),
        Kex::DiscardGuess(Box::new(reply())),
        Kex::AwaitReply(Box::new(reply())),
        Kex::WriteNewKeys(verified()),
        Kex::AwaitNewKeys(Box::new(verified().receive)),
    ];
    for (i, k) in states.into_iter().enumerate() {
        let Client::Running(r) = active(&t).state else {
            panic!()
        };
        let mut state = Client::Rekey(r, k, Deadline::Never);
        assert_eq!(state.sender().is_some(), i == 7);
        for n in 0..=255 {
            let expected = match (i, n) {
                (4, _) => Ok(Discard),
                (_, 1) => Ok(Disconnect),
                (_, 2) => Ok(Ignore),
                (_, 3) => Ok(Unimplemented),
                (_, 4) => Ok(Debug),
                (0 | 2, 20) => Ok(Offer),
                (0 | 2, 80 | 94) => Ok(Echo),
                (5, 31) => Ok(Reply),
                (7, 21) => Ok(NewKeys),
                (_, 0 | 9..=19 | 22..=29 | 54..=59 | 83..=89 | 101..=191 | 194..=255) => {
                    Ok(Unknown)
                }
                _ => Err(Error::Unexpected),
            };
            assert_eq!(state.action(n), expected, "state {i} message {n}");
        }
    }
}

#[test]
fn disconnect_destroys_pending_output_and_replies() {
    let t = trust(b"host");
    let mut x = active(&t);
    let a = agreement();
    let mut tx = Direction::new(Cipher::Aes128, &a, &a.h, *b"BD").unwrap();
    x.advance(x.now + limits::KEY_AGE, &mut drbg(b"start", b""))
        .unwrap();
    feed(&mut x, &mut tx, &[80]).unwrap();
    feed(&mut x, &mut tx, b"\x04\x01\0\0\0\x01x\0\0\0\0").unwrap();
    assert_eq!(x.take_debug().as_deref(), Some("x"));
    assert_eq!(
        feed(&mut x, &mut tx, b"\x01\0\0\0\x02\0\0\0\0\0\0\0\0"),
        Err(Error::Disconnected(2))
    );
    assert!(matches!(x.turn(NonZeroUsize::MAX), Err(Error::Closed)));
    assert!(x.output.is_none());
}
