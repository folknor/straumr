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
            x.input_marked(&Marked::new(piece, ()).unwrap(), x.read_mark(), &mut rng)?,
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

// All three directions of progress matter here. The old receive key is
// still usable after our offer, and the send gate reopens before peer NEWKEYS.
fn cross(x: &mut Exchange<'_>, tx: &mut Direction, rx: &mut Direction, traffic: &[&[u8]]) {
    let round = x.renewals().to_be_bytes();
    x.renew().unwrap();
    let ours = take(x, rx);
    assert_eq!(ours[0], 20);
    for msg in traffic {
        feed(x, tx, msg).unwrap();
    }
    assert!(x.output.is_none());
    let offer = proposal(LISTS, false);
    let wire = tx.seal(&offer, &mut drbg(b"pad", &round)).unwrap();
    x.input(
        &Marked::new(&wire, ()).unwrap(),
        &mut drbg(b"cross", &round),
    )
    .unwrap();
    let init = take(x, rx);
    let hybrid = hybrid::Hybrid::start(&mut drbg(b"cross", &round)).unwrap();
    assert_eq!(init, hybrid.init().unwrap());
    let prefix = hybrid::transcript([identification::CLIENT, &x.server, &ours, &offer]).unwrap();
    let next = hybrid
        .finish(prefix, key(b"host").blob(), &[9; 1120])
        .unwrap();
    let mut reply = vec![31];
    reply.extend(sign_hash(b"host", b"host", &next.h));
    feed(x, tx, &reply).unwrap();
    assert_eq!(take(x, rx), [21]);
    *rx = Direction::new(Cipher::Aes256, &next, &agreement().h, *b"AC").unwrap();
    feed(x, tx, &[21]).unwrap();
    *tx = Direction::new(Cipher::Aes128, &next, &agreement().h, *b"BD").unwrap();
}

struct SlowKey;
impl crate::settings::LoginSigner for SlowKey {
    fn start_sign(
        &self,
        r: crate::settings::SignRequest<'_>,
    ) -> std::result::Result<crate::settings::SignOp, crate::settings::SignError> {
        assert_eq!(r.server.host, "test");
        assert_eq!(r.host_key, key(b"host").blob());
        assert_eq!(r.message[4..36], agreement().h);
        let mut w = Writer::new(110).map_err(|_| crate::settings::SignError::Failed)?;
        for n in p384_key(b"user")
            .sign_natural(r.message)
            .map_err(|_| crate::settings::SignError::Failed)?
            .components()
        {
            w.positive(&n)
                .map_err(|_| crate::settings::SignError::Failed)?;
        }
        let mut first = true;
        let mut answer = Some(w.finish());
        Ok(crate::settings::SignOp::new(std::future::poll_fn(
            move |cx| {
                if std::mem::take(&mut first) {
                    straumr_base::time::repoll(cx.waker());
                    std::task::Poll::Pending
                } else {
                    std::task::Poll::Ready(Ok(answer.take().unwrap()))
                }
            },
        )))
    }
}

#[test]
fn signing_login_open_subsystem_data_and_close_cross_renewals() {
    use crate::{
        packet::Accepted,
        settings::{Credential, Login},
    };
    use std::task::{Context, Waker};
    let t = trust(b"host");
    let mut x = active(&t);
    let a = agreement();
    let mut tx = Direction::new(Cipher::Aes128, &a, &a.h, *b"BD").unwrap();
    let mut rx = Direction::new(Cipher::Aes256, &a, &a.h, *b"AC").unwrap();
    x.state.sender().unwrap().service = Service::Accepted;
    x.state.sender().unwrap().keys.algorithms = Some(EC.into());
    let id = login::Identity::external(key(b"user"), &[Scheme::P384], Box::new(SlowKey)).unwrap();
    x.login(Login::new("user".into(), vec![Credential::PublicKey(id)]).unwrap())
        .unwrap();
    let mut cx = Context::from_waker(Waker::noop());
    let mut rng = drbg(b"login", b"");
    let end = x.deadline();
    assert!(x.poll_session(x.now, &mut cx, &mut rng).unwrap());
    cross(&mut x, &mut tx, &mut rx, &[b"\x35\0\0\0\x01x\0\0\0\0"]);
    assert_eq!(x.take_banners(), [("x".into(), String::new())]);
    assert!(!x.poll_session(x.now, &mut cx, &mut rng).unwrap());
    assert_eq!(take(&mut x, &mut rx)[0], 50);
    cross(&mut x, &mut tx, &mut rx, &[b"\x07\0\0\0\0", &[52]]);
    assert_eq!(take(&mut x, &mut rx)[0], 90);
    cross(
        &mut x,
        &mut tx,
        &mut rx,
        &[b"\x5b\0\0\0\0\0\0\0\x09\0\0\0\0\0\0\x80\0"],
    );
    assert_eq!(take(&mut x, &mut rx)[0], 98);
    assert_eq!(x.deadline(), end);
    cross(
        &mut x,
        &mut tx,
        &mut rx,
        &[b"\x5d\0\0\0\0\0\0\0\x04", b"\x63\0\0\0\0"],
    );
    assert!(x.channel().unwrap().ready());
    assert_eq!(
        x.send(b"12345", &mut rng),
        Ok(Accepted::Queued(4.try_into().unwrap()))
    );
    let Turn::Write(w) = x.turn(NonZeroUsize::MAX).unwrap() else {
        panic!()
    };
    let mut bytes = w.wire().to_vec();
    assert_eq!(w.possible(), 4);
    assert_eq!(w.settle(bytes.len() - 1), Ok(0));
    x.renew().unwrap();
    x.advance(x.now, &mut rng).unwrap();
    let Turn::Write(w) = x.turn(NonZeroUsize::MAX).unwrap() else {
        panic!()
    };
    assert_eq!(w.wire(), bytes.last_chunk::<1>().unwrap());
    assert_eq!(w.settle(1), Ok(4));
    assert_eq!(
        rx.open(&mut bytes).unwrap(),
        b"\x5e\0\0\0\x09\0\0\0\x041234"
    );
    cross(
        &mut x,
        &mut tx,
        &mut rx,
        &[b"\x5e\0\0\0\0\0\0\0\x02hi", b"\x50\0\0\0\x01q\x01"],
    );
    assert_eq!(x.channel().unwrap().data().unwrap().bytes(), b"hi");
    x.consume_data(2).unwrap();
    assert_eq!(take(&mut x, &mut rx), [82]);
    x.send_eof().unwrap();
    assert_eq!(take(&mut x, &mut rx), [96, 0, 0, 0, 9]);
    cross(
        &mut x,
        &mut tx,
        &mut rx,
        &[&[96, 0, 0, 0, 0], &[97, 0, 0, 0, 0]],
    );
    assert_eq!(take(&mut x, &mut rx), [97, 0, 0, 0, 9]);
    assert!(x.channel().unwrap().finished());
    assert_eq!(x.renewals(), 6);
}

#[test]
fn a_buffered_answer_cannot_overtake_login_open_or_subsystem() {
    use crate::settings::{Credential, Login};
    use std::task::{Context, Waker};
    let t = trust(b"host");
    let a = agreement();
    for stage in 0..3 {
        let mut x = active(&t);
        let mut tx = Direction::new(Cipher::Aes128, &a, &a.h, *b"BD").unwrap();
        let mut rx = Direction::new(Cipher::Aes256, &a, &a.h, *b"AC").unwrap();
        x.state.sender().unwrap().service = Service::Accepted;
        x.login(Login::new("test".into(), vec![Credential::NoCredentials]).unwrap())
            .unwrap();
        let mut rng = drbg(b"early", b"");
        x.poll_session(x.now, &mut Context::from_waker(Waker::noop()), &mut rng)
            .unwrap();
        let answers: [&[u8]; 3] = [
            &[52],
            b"\x5b\0\0\0\0\0\0\0\x09\0\0\0\0\0\0\x80\0",
            &[99, 0, 0, 0, 0],
        ];
        for answer in &answers[..stage] {
            take(&mut x, &mut rx);
            feed(&mut x, &mut tx, answer).unwrap();
        }
        let early = x.read_mark();
        let packet = tx.seal(answers[stage], &mut rng).unwrap();
        take(&mut x, &mut rx);
        x.input_marked(&Marked::new(&packet[..1], ()).unwrap(), early, &mut rng)
            .unwrap();
        assert!(
            x.input_marked(
                &Marked::new(&packet[1..], ()).unwrap(),
                x.read_mark(),
                &mut rng
            )
            .is_err()
        );
        assert!(matches!(x.state, Client::Closed));
    }
}

#[test]
fn late_extensions_exclude_transport_and_login_expiry_survives_rekey() {
    use crate::settings::{Credential, Login};
    use std::task::{Context, Waker};
    let t = trust(b"host");
    let a = agreement();
    for next in [
        None,
        Some(2),
        Some(4),
        Some(20),
        Some(51),
        Some(53),
        Some(200),
    ] {
        let mut x = active(&t);
        let mut tx = Direction::new(Cipher::Aes128, &a, &a.h, *b"BD").unwrap();
        let mut rx = Direction::new(Cipher::Aes256, &a, &a.h, *b"AC").unwrap();
        x.state.sender().unwrap().service = Service::Accepted;
        x.login(Login::new("name".into(), vec![Credential::NoCredentials]).unwrap())
            .unwrap();
        let mut rng = drbg(b"deadline", b"");
        let end = x.now + limits::LOGIN;
        x.poll_session(x.now, &mut Context::from_waker(Waker::noop()), &mut rng)
            .unwrap();
        assert_eq!(take(&mut x, &mut rx)[0], 50);
        if let Some(n) = next {
            feed(&mut x, &mut tx, &[7, 0, 0, 0, 0]).unwrap();
            assert_eq!(x.state.action(n), Err(Error::Unexpected));
            assert_eq!(feed(&mut x, &mut tx, &[n]), Err(Error::Unexpected));
        } else {
            x.advance(end - Duration::from_secs(1), &mut rng).unwrap();
            x.renew().unwrap();
            assert_eq!(take(&mut x, &mut rx)[0], 20);
            assert_eq!(x.deadline(), Deadline::At(end));
            assert_eq!(x.advance(end, &mut rng), Err(Error::Timeout));
        }
        assert!(matches!(x.state, Client::Closed));
    }
}
