use super::*;
use crate::trust::{HostStore, Scope};
use straumr_test_crypto::{drbg, p384_key};

const METHODS: &str = "mlkem768x25519-sha256,kex-strict-s-v00@openssh.com";
const EC: &str = "ecdsa-sha2-nistp384";
const C128: &str = "aes128-gcm@openssh.com";
const C256: &str = "aes256-gcm@openssh.com";
const LISTS: [&str; 10] = [
    METHODS, EC, C256, C128, "mac1", "mac2", "none", "none", "en", "fr",
];
fn proposal(lists: [&str; 10], guess: bool) -> Vec<u8> {
    let mut w = Writer::new(2048).unwrap();
    w.byte(20).unwrap();
    w.raw(&[42; 16]).unwrap();
    for list in lists {
        w.names(list).unwrap();
    }
    w.boolean(guess).unwrap();
    w.uint32(0).unwrap();
    w.finish().to_vec()
}
#[test]
fn directional_selection_and_both_guesses() {
    let choose = |lists, guess| {
        offer::select(
            [Scheme::P384, Scheme::RsaSha512, Scheme::RsaSha256].into_iter(),
            &proposal(lists, guess),
            true,
        )
    };
    for (index, value, error) in [
        (
            0,
            "mlkem768x25519-sha256,kex-strict-c-v00@openssh.com",
            Error::MissingStrict,
        ),
        (
            0,
            "ext-info-s,kex-strict-s-v00@openssh.com",
            Error::NoMethod,
        ),
        (
            0,
            "diffie-hellman-group14-sha1,kex-strict-s-v00@openssh.com",
            Error::NoMethod,
        ),
        (1, "ssh-dss", Error::NoHostScheme),
        (2, "3des-cbc", Error::NoCipher),
        (1, "ssh-rsa", Error::NoHostScheme),
        (2, "aes128-ctr", Error::NoCipher),
        (3, "aes128-ctr", Error::NoCipher),
        (6, "zlib", Error::Compression),
        (7, "zlib", Error::Compression),
    ] {
        let mut lists = LISTS;
        lists[index] = value;
        assert_eq!(choose(lists, false), Err(error));
    }
    let other = format!("other,{METHODS}");
    let rsa = format!("rsa-sha2-256,{EC}");
    let ciphers = format!("{C256},{C128}");
    for method in [METHODS, &other] {
        for host in [EC, &rsa] {
            for guess in [false, true] {
                let mut lists = LISTS;
                lists[0] = method;
                lists[1] = host;
                lists[3] = &ciphers;
                let choice = choose(lists, guess).unwrap();
                assert_eq!(choice.scheme, Scheme::P384);
                assert_eq!(choice.send, Cipher::Aes256);
                assert_eq!(choice.receive, Cipher::Aes128);
                assert_eq!(choice.discard, guess && (method != METHODS || host != EC));
            }
        }
    }
}

fn key(label: &[u8]) -> PublicKey {
    let mut w = Writer::new(150).unwrap();
    w.name(EC).unwrap();
    w.name("nistp384").unwrap();
    w.string(&p384_key(label).public_key().to_sec1()).unwrap();
    PublicKey::parse(&w.finish()).unwrap()
}
fn trust(label: &[u8]) -> HostTrust {
    let mut store = HostStore::new();
    store.pin(Scope::any(), key(label)).unwrap();
    store.freeze().unwrap()
}
fn start(t: &HostTrust) -> Exchange<'_> {
    Exchange::start(
        t,
        &Server {
            host: "test".into(),
            port: 22.try_into().unwrap(),
        },
        Reading::system(),
    )
    .unwrap()
}

fn drain(x: &mut Exchange<'_>) -> Vec<u8> {
    let mut bytes = Vec::new();
    while let Turn::Write(w) = x.turn(NonZeroUsize::new(7).unwrap()).unwrap() {
        bytes.extend(w.wire());
        let n = w.wire().len();
        assert_eq!(w.settle(n).unwrap(), 0);
    }
    bytes
}

fn agreement() -> hybrid::Agreement {
    hybrid::Hybrid::start(&mut drbg(b"hybrid", b""))
        .unwrap()
        .finish(Sha256::new(), key(b"host").blob(), &[9; 1120])
        .unwrap()
}
fn reply() -> Reply {
    Reply {
        hybrid: hybrid::Hybrid::start(&mut drbg(b"hybrid", b"")).unwrap(),
        prefix: Sha256::new(),
        choice: offer::select([Scheme::P384].into_iter(), &proposal(LISTS, false), true).unwrap(),
    }
}
fn signed(label: &[u8]) -> Vec<u8> {
    sign_hash(label, b"host", &agreement().h)
}
fn sign_hash(label: &[u8], host: &[u8], hash: &[u8; 32]) -> Vec<u8> {
    let mut sig = Writer::new(108).unwrap();
    for n in p384_key(label).sign_natural(hash).unwrap().components() {
        sig.positive(&n).unwrap();
    }
    let mut blob = Writer::new(160).unwrap();
    blob.name(EC).unwrap();
    blob.string(&sig.finish()).unwrap();
    let mut w = Writer::new(1600).unwrap();
    w.string(key(host).blob()).unwrap();
    w.string(&[9; 1120]).unwrap();
    w.string(&blob.finish()).unwrap();
    w.finish().to_vec()
}
fn verified() -> Box<Verified> {
    let t = trust(b"host");
    reply()
        .verify(&start(&t).hosts, &signed(b"host"), None)
        .unwrap()
}
#[test]
fn possession_and_pin_are_both_required() {
    for pin in [b"host", b"fake"] {
        for signer in [b"host", b"fake"] {
            let t = trust(pin);
            let mut x = start(&t);
            drain(&mut x);
            x.state = Client::Initial(Kex::AwaitReply(Box::new(reply())));
            let mut rng = drbg(b"packet", b"");
            let mut payload = vec![31];
            payload.extend(signed(signer));
            let packet = clear::encode(&payload, &mut rng).unwrap();
            let result = x.input(&Marked::new(&packet, ()).unwrap(), &mut rng);
            if pin == b"host" && signer == b"host" {
                assert_eq!(result, Ok(packet.len()));
                assert!(matches!(x.state, Client::Initial(Kex::WriteNewKeys(_))));
            } else {
                assert_eq!(
                    result,
                    Err(if pin == b"fake" {
                        Error::Trust(TrustError::Mismatch)
                    } else {
                        Error::Signature
                    })
                );
                assert!(matches!(x.turn(NonZeroUsize::MAX), Err(Error::Closed)));
            }
        }
    }
}
fn running(keys: Box<Verified>, extensions: bool) -> Client {
    Client::Running(Running {
        keys,
        service: Service::AwaitAccept { extensions },
        replies: Default::default(),
        renew: Deadline::Never,
    })
}

#[test]
fn every_message_in_every_state() {
    use Action::*;
    let states = [
        Client::Identification(Identification::default()),
        Client::Initial(Kex::AwaitOffer(vec![])),
        Client::Initial(Kex::DiscardGuess(Box::new(reply()))),
        Client::Initial(Kex::AwaitReply(Box::new(reply()))),
        Client::Initial(Kex::WriteNewKeys(verified())),
        Client::Initial(Kex::AwaitNewKeys((verified(), Deadline::Never))),
        running(verified(), true),
        running(verified(), false),
        Client::Running(Running {
            keys: verified(),
            service: client::Service::Accepted,
            replies: Default::default(),
            renew: Deadline::Never,
        }),
        Client::Closed,
    ];
    for (i, state) in states.iter().enumerate() {
        for n in 0..=255 {
            let expected = match (i, n) {
                (2, _) => Ok(Discard),
                (1..=8, 1) => Ok(Disconnect),
                (6..=8, 20) => Ok(Offer),
                (1, 20) => Ok(Offer),
                (3, 31) => Ok(Reply),
                (5, 21) => Ok(NewKeys),
                (6, 7) => Ok(Extensions),
                (6..=8, 2) => Ok(Ignore),
                (6..=8, 3) => Ok(Unimplemented),
                (6..=8, 4) => Ok(Debug),
                (6 | 7, 6) => Ok(Accept),
                (6..=8, 0 | 9..=19 | 22..=29 | 54..=59 | 83..=89 | 101..=191 | 194..=255) => {
                    Ok(Unknown)
                }
                _ => Err(Error::Unexpected),
            };
            assert_eq!(state.action(n), expected, "state {i} message {n}");
        }
    }
}
#[test]
fn exact_one_discard_and_strict_sequence_switches() {
    let t = trust(b"host");
    let mut x = start(&t);
    let mut rng = drbg(b"packet", b"");
    drain(&mut x);
    x.state = Client::Initial(Kex::DiscardGuess(Box::new(reply())));
    let packet = |body: &[u8]| clear::encode(body, &mut drbg(b"padding", b"")).unwrap();
    let ignored = packet(&[2]);
    let mut reply = vec![31];
    reply.extend(signed(b"host"));
    let reply = packet(&reply);
    let new = packet(&[21]);
    let mut server = Direction::new(Cipher::Aes128, &agreement(), &agreement().h, *b"BD").unwrap();
    let mut client = Direction::new(Cipher::Aes256, &agreement(), &agreement().h, *b"AC").unwrap();
    let unknown = server.seal(&[200], &mut rng).unwrap();
    let accept = server
        .seal(b"\x06\0\0\0\x0cssh-userauth", &mut rng)
        .unwrap();
    let all = [&ignored[..], &reply, &new, &unknown, &accept].concat();
    let mut rest = &all[..];
    let mut feed = |x: &mut Exchange<'_>, expected: usize| {
        let n = x.input(&Marked::new(rest, ()).unwrap(), &mut rng).unwrap();
        assert_eq!(n, expected);
        rest = &rest[n..];
    };
    feed(&mut x, ignored.len());
    assert_eq!(x.received, 1);
    feed(&mut x, reply.len());
    assert_eq!((x.sent, x.received), (1, 2));
    assert_eq!(drain(&mut x)[5], 21);
    assert_eq!((x.sent, x.received), (0, 2));
    feed(&mut x, new.len());
    assert_eq!(x.received, 0);
    assert_eq!(
        client.open(&mut drain(&mut x)).unwrap(),
        b"\x05\0\0\0\x0cssh-userauth"
    );
    feed(&mut x, unknown.len());
    assert_eq!(client.open(&mut drain(&mut x)).unwrap(), [3, 0, 0, 0, 0]);
    feed(&mut x, accept.len());
    let Client::Running(Running {
        keys,
        service: Service::Accepted,
        ..
    }) = x.state
    else {
        panic!()
    };
    assert_eq!((keys.send.sequence, keys.receive.sequence), (2, 2));
    assert_eq!(keys.receive.bytes, server.bytes);
}
#[test]
fn extensions_at_packet_limit() {
    let mut w = Writer::new(limits::PACKET - 6).unwrap();
    w.uint32(1026).unwrap();
    for i in 0..1024 {
        w.name(&i.to_string()).unwrap();
        w.string(&[0, 255]).unwrap();
    }
    w.name("server-sig-algs").unwrap();
    w.string(b"rsa-sha2-256").unwrap();
    w.name("binary").unwrap();
    let mut body = w.finish().to_vec();
    let len = limits::PACKET - 6 - body.len() - 4;
    body.extend(u32::try_from(len).unwrap().to_be_bytes());
    body.resize(limits::PACKET - 6, 0);
    assert_eq!(extensions(&body).unwrap().as_deref(), Some("rsa-sha2-256"));
    body.pop();
    assert!(extensions(&body).is_err());
    assert!(extensions(&[255; 4]).is_err());
    assert_eq!(extensions(&[0; 4]), Ok(None));
}
#[test]
fn authenticated_before_dispatch() {
    let t = trust(b"host");
    let mut rng = drbg(b"packet", b"");
    for cipher in [Cipher::Aes128, Cipher::Aes256] {
        let make = || Direction::new(cipher, &agreement(), &agreement().h, *b"BD").unwrap();
        let mut sender = make();
        let mut receiver = make();
        use straumr_crypto::rng::RngCore;
        let mut expected = drbg(b"padding", b"");
        let mut actual = drbg(b"padding", b"");
        for len in (1..=32).chain([32768, 34990, limits::PACKET - 6, limits::PACKET - 5]) {
            let mut wire = sender.seal(&vec![7; len], &mut actual).unwrap();
            let body = (len + 5).next_multiple_of(16);
            assert_eq!(wire.len(), body + 20);
            assert_eq!(wire[..4], u32::try_from(body).unwrap().to_be_bytes());
            let mut padding = vec![0; body - 1 - len];
            expected.try_fill_bytes(&mut padding).unwrap();
            assert_eq!((wire.len() - 20) % 16, 0);
            assert_eq!(receiver.open(&mut wire).unwrap(), vec![7; len]);
            assert_eq!(&wire[5 + len..4 + body], padding);
        }
        assert!(sender.seal(&vec![7; limits::PACKET - 4], &mut rng).is_err());
        let good = make()
            .seal(b"\x06\0\0\0\x0cssh-userauth", &mut rng)
            .unwrap();
        for i in [4, good.len() - 1] {
            let mut x = start(&t);
            drain(&mut x);
            let mut v = verified();
            v.receive = make();
            x.state = running(v, true);
            let mut bad = good.clone();
            bad[i] ^= 1;
            bad.extend(&good);
            assert_eq!(
                x.input(&Marked::new(&bad, ()).unwrap(), &mut rng),
                Err(Error::Authentication)
            );
            assert!(matches!(x.turn(NonZeroUsize::MAX), Err(Error::Closed)));
        }
    }
}
#[test]
fn budget_and_abandoned_offer_are_terminal() {
    let t = trust(b"host");
    let mut x = start(&t);
    let mut rng = drbg(b"time", b"");
    let end = x.now + limits::HANDSHAKE;
    x.advance(end - std::time::Duration::from_nanos(1), &mut rng)
        .unwrap();
    assert_eq!(x.advance(end, &mut rng), Err(Error::Timeout));
    assert!(matches!(x.turn(NonZeroUsize::MAX), Err(Error::Closed)));
    let mut x = start(&t);
    assert!(matches!(x.turn(NonZeroUsize::MAX), Ok(Turn::Write(_))));
    assert!(matches!(x.turn(NonZeroUsize::MAX), Err(Error::Closed)));
    let mut x = start(&t);
    assert_eq!(
        x.advance(x.now - std::time::Duration::from_nanos(1), &mut rng),
        Err(Error::Clock)
    );
}

#[test]
fn service_requires_exact_accept_and_immediate_extensions() {
    let t = trust(b"host");
    let mut rng = drbg(b"packet", b"");
    for payload in [
        &b"\x07\0\0\0\0"[..],
        b"\x06\0\0\0\x03bad",
        b"\x06\0\0\0\x0cssh-userauth!",
        b"\x01",
        b"\x34",
    ] {
        let mut x = start(&t);
        drain(&mut x);
        x.state = running(verified(), true);
        let mut peer =
            Direction::new(Cipher::Aes128, &agreement(), &agreement().h, *b"BD").unwrap();
        for (message, display) in [
            (&b"\x04\x00\0\0\0\x01x\0\0\0\0"[..], None),
            (b"\x04\x01\0\0\0\x01\x1b\0\0\0\0", Some("\\u{1b}")),
        ] {
            let packet = peer.seal(message, &mut rng).unwrap();
            x.input(&Marked::new(&packet, ()).unwrap(), &mut rng)
                .unwrap();
            assert_eq!(x.take_debug().as_deref(), display);
        }
        let packet = peer.seal(payload, &mut rng).unwrap();
        assert!(
            x.input(&Marked::new(&packet, ()).unwrap(), &mut rng)
                .is_err()
        );
        assert!(matches!(x.turn(NonZeroUsize::MAX), Err(Error::Closed)));
    }
}

#[test]
fn exact_initial_offer_and_no_initial_wrap() {
    let t = trust(b"host");
    let mut x = start(&t);
    let mut rng = drbg(b"cookie", b"");
    assert_eq!(drain(&mut x), b"SSH-2.0-straumr\r\n");
    let id = b"preline\r\nSSH-1.99-peer comment  \n";
    x.input(&Marked::new(id, ()).unwrap(), &mut rng).unwrap();
    let frame = drain(&mut x);
    let payload = &frame[5..frame.len() - usize::from(frame[4])];
    assert_eq!(payload[0], 20);
    assert_ne!(payload[1..17], [0; 16]);
    let mut fields = &payload[17..];
    for expected in [
        "mlkem768x25519-sha256,ext-info-c,kex-strict-c-v00@openssh.com",
        EC,
        "aes128-gcm@openssh.com,aes256-gcm@openssh.com",
        "aes128-gcm@openssh.com,aes256-gcm@openssh.com",
        "hmac-sha2-256",
        "hmac-sha2-256",
        "none",
        "none",
        "",
        "",
    ] {
        assert_eq!(
            fields[..4],
            u32::try_from(expected.len()).unwrap().to_be_bytes()
        );
        assert_eq!(&fields[4..4 + expected.len()], expected.as_bytes());
        fields = &fields[4 + expected.len()..];
    }
    assert_eq!(fields, [0; 5]);
    let Client::Initial(Kex::AwaitOffer(ours)) = &x.state else {
        panic!()
    };
    assert_eq!(x.server, b"SSH-1.99-peer comment  ");
    assert_eq!(ours, payload);
    x.received = u32::MAX;
    let packet = clear::encode(&proposal(LISTS, false), &mut rng).unwrap();
    assert_eq!(
        x.input(&Marked::new(&packet, ()).unwrap(), &mut rng),
        Err(Error::Exhausted)
    );
}

mod renewal;

#[test]
fn exact_identification_hash_prefix() {
    let t = trust(b"host");
    for ending in ["\n", "\r\n"] {
        let mut x = start(&t);
        let mut rng = drbg(b"transcript", b"");
        drain(&mut x);
        let line = format!("skip me\r\nSSH-1.99-peer comment  {ending}");
        x.input(&Marked::new(line.as_bytes(), ()).unwrap(), &mut rng)
            .unwrap();
        let frame = drain(&mut x);
        let ours = &frame[5..frame.len() - usize::from(frame[4])];
        let peer = proposal(LISTS, false);
        let packet = clear::encode(&peer, &mut rng).unwrap();
        x.input(&Marked::new(&packet, ()).unwrap(), &mut rng)
            .unwrap();
        let Client::Initial(Kex::AwaitReply(reply)) = x.state else {
            panic!()
        };
        let mut expected = Vec::new();
        for s in [
            b"SSH-2.0-straumr".as_slice(),
            b"SSH-1.99-peer comment  ",
            ours,
            &peer,
        ] {
            expected.extend(u32::try_from(s.len()).unwrap().to_be_bytes());
            expected.extend(s);
        }
        assert_eq!(
            reply.prefix.finalize(),
            straumr_crypto::hash::sha256(&expected)
        );
    }
}

#[test]
fn extension_slots_agree() {
    for values in [vec!["rsa-sha2-256"], vec![""], vec!["a,"], vec!["a", "b"]] {
        let mut w = Writer::new(256).unwrap();
        w.byte(7).unwrap();
        w.uint32(u32::try_from(values.len()).unwrap()).unwrap();
        for value in &values {
            w.name("server-sig-algs").unwrap();
            w.string(value.as_bytes()).unwrap();
        }
        let packet = w.finish();
        let initial = extensions(&packet[1..]);
        let late =
            login::decode(&packet, login::Expect::Response(login::Method::Password)).map(|reply| {
                let login::Reply::Extensions(names) = reply else {
                    panic!()
                };
                names.map(str::to_owned)
            });
        assert_eq!(initial, late);
        assert_eq!(initial.is_ok(), values.len() == 1 && values[0] != "a,");
    }
}

#[test]
fn framing_at_every_cut_and_eof() {
    let t = trust(b"host");
    let mut rng = drbg(b"cuts", b"");
    let a = agreement();
    for cipher in [None, Some(Cipher::Aes128), Some(Cipher::Aes256)] {
        let packet = if let Some(cipher) = cipher {
            let mut tx = Direction::new(cipher, &a, &a.h, *b"BD").unwrap();
            tx.seal(&[2, 0, 0, 0, 0], &mut rng).unwrap()
        } else {
            // A clear DISCONNECT with two empty strings and fourteen padding bytes.
            let mut packet = vec![0, 0, 0, 28, 14, 1, 0, 0, 0, 2];
            packet.resize(32, 0);
            packet
        };
        let body = usize::try_from(u32::from_be_bytes(packet[..4].try_into().unwrap())).unwrap();
        assert_eq!(
            packet.len(),
            4 + body + if cipher.is_some() { 16 } else { 0 }
        );
        for cut in 0..=packet.len() {
            let mut x = start(&t);
            drain(&mut x);
            x.state = if let Some(cipher) = cipher {
                let mut v = verified();
                v.receive = Direction::new(cipher, &a, &a.h, *b"BD").unwrap();
                running(v, true)
            } else {
                Client::Initial(Kex::AwaitOffer(vec![]))
            };
            if cut == packet.len() {
                let result = x.input(&Marked::new(&packet, ()).unwrap(), &mut rng);
                if cipher.is_some() {
                    assert_eq!(result, Ok(cut));
                    assert!(x.at_boundary());
                } else {
                    assert_eq!(result, Err(Error::Disconnected(2)));
                }
                continue;
            }
            if cut != 0 {
                assert_eq!(
                    x.input(&Marked::new(&packet[..cut], ()).unwrap(), &mut rng),
                    Ok(cut)
                );
                assert!(!x.at_boundary());
            }
            assert_eq!(x.buffer.len(), cut);
            assert_eq!(x.input_ended(), Err(Error::Truncated));
            assert_eq!(
                x.input(&Marked::new(&packet[cut..], ()).unwrap(), &mut rng),
                Err(Error::Closed)
            );
        }
    }
}

#[test]
fn retained_packet_capacity() {
    let t = trust(b"host");
    let mut rng = drbg(b"capacity", b"");
    for encrypted in [false, true] {
        for n in [34996u32, 35008, 262140, 262144, 262160, u32::MAX] {
            let mut x = start(&t);
            drain(&mut x);
            x.state = if encrypted {
                running(verified(), true)
            } else {
                Client::Initial(Kex::AwaitOffer(vec![]))
            };
            let prefix = n.to_be_bytes();
            let result = x.input(&Marked::new(&prefix, ()).unwrap(), &mut rng);
            assert!(x.buffer.capacity() <= 8);
            if n > 262144 || if encrypted { n % 16 != 0 } else { n % 8 != 4 } {
                assert!(result.is_err());
                continue;
            }
            assert_eq!(result, Ok(4));
            let total = 4 + usize::try_from(n).unwrap() + if encrypted { 16 } else { 0 };
            let bytes = [0; 8192];
            while x.buffer.len() < total - 1 {
                let count = bytes.len().min(total - 1 - x.buffer.len());
                assert_eq!(
                    x.input(&Marked::new(&bytes[..count], ()).unwrap(), &mut rng),
                    Ok(count)
                );
                assert!(x.buffer.capacity() <= total);
            }
            assert_eq!(x.input_ended(), Err(Error::Truncated));
        }
    }
}

mod drivers;
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
mod wipe;
