use super::*;

/// The honest conversation of every scenario, and some that depart from it in one point.
pub(super) fn seeds(engine: &'static Engine) -> Vec<Seed> {
    let mut seeds: Vec<_> = (0u8..)
        .zip(engine.scenarios)
        .map(|(number, scenario)| {
            let pieces = number;
            Seed::new(scenario.name, [number, pieces, 1, 0], scenario.reaches)
        })
        .collect();
    let items = &engine.recording(MUTUAL).items;
    let find = |content: wire::ContentType, kind: Option<wire::MessageKind>| {
        let found = |item: &Item| {
            item.content == content
                && kind.is_none_or(|kind| {
                    item.raw.first().copied().map(wire::MessageKind) == Some(kind)
                })
        };
        u8::try_from(items.iter().rposition(found).unwrap()).unwrap()
    };
    let message = |kind| find(HANDSHAKE, Some(kind));
    let (certificate, finished) = (message(kind::CERTIFICATE), message(kind::FINISHED));
    // The peer signs. A server of TLS 1.2 does that in its key exchange.
    let proof = message(
        if engine.role == Endpoint::Client && engine.version == ProtocolVersion::TLSv1_2 {
            kind::SERVER_KEY_EXCHANGE
        } else {
            kind::CERTIFICATE_VERIFY
        },
    );
    let data = find(APPLICATION_DATA, None);
    let goodbye = find(ALERT, None);
    let mut add = |name, reaches, changes: &[Change]| {
        let scenario = u8::try_from(MUTUAL).unwrap();
        let input = [&[scenario, 4, 7, 0][..], changes.as_flattened()].concat();
        seeds.push(Seed::new(name, input, reaches));
    };
    let honest = engine.scenarios[MUTUAL].reaches;
    let wrong = [2, 0, 0, 0];
    let with = |kind, item, [a, b, c, d]: [u8; 4]| [kind, item, 0, 0, a, b, c, d];
    add(
        "in small pieces",
        honest,
        &[[change::FRAGMENT, certificate, 50, 0, 0, 0, 0, 0]],
    );
    add(
        "certificate and proof in one record",
        honest,
        &[with(change::JOIN, certificate, [0; 4])],
    );
    let other = if engine.role == Endpoint::Client {
        1
    } else {
        5
    };
    add(
        "somebody else",
        &["wrong certificate"],
        &[
            with(change::CHAIN, certificate, [other, 0, 0, 0]),
            with(change::PROOF, proof, wrong),
        ],
    );
    if engine.role == Endpoint::Server {
        let empty = with(change::CHAIN, certificate, [0; 4]);
        add(
            "an empty list where a certificate is required",
            &["no certificate"],
            &[empty, with(change::DROP, proof, [0; 4])],
        );
    }
    if engine.role == Endpoint::Server && engine.version == ProtocolVersion::TLSv1_3 {
        add(
            "early data",
            changed(engine),
            &[
                with(change::RESUME, 0, [0; 4]),
                // One record behind the hello, under a key that the server does not have.
                [change::RECORD, 1, 3, 0, APPLICATION_DATA.0, 1, 2, 3],
                with(change::LEVEL, 1, [3, 0, 0, 0]),
            ],
        );
    }
    if engine.role == Endpoint::Server {
        add(
            "another client",
            changed(engine),
            &[
                with(change::CHAIN, certificate, [2, 0, 0, 0]),
                with(change::PROOF, proof, wrong),
            ],
        );
    }
    add(
        "a proof by another key",
        &["wrong signature"],
        &[with(change::PROOF, proof, wrong)],
    );
    add(
        "a Finished with another secret",
        &["wrong Finished"],
        &[with(change::PROOF, finished, wrong)],
    );
    add(
        "without a certificate",
        &["wrong turn"],
        &[with(change::DROP, certificate, [0; 4])],
    );
    add(
        "without a proof",
        // TLS 1.2 has the change of keys next, which is a record and no message.
        if engine.role == Endpoint::Server && engine.version == ProtocolVersion::TLSv1_2 {
            &["broken rule"]
        } else {
            &["wrong turn"]
        },
        &[with(change::DROP, proof, [0; 4])],
    );
    add(
        "a second Finished",
        &["complete", "mutual", "broken rule"],
        &[with(change::REPEAT, finished, [0; 4])],
    );
    add(
        "a long certificate",
        &["limit"],
        &[[change::FILL, certificate, 0, 0, 0, 0x80, 0, 0]],
    );
    add(
        "an unknown extension",
        if engine.role == Endpoint::Client {
            &["broken rule"]
        } else {
            changed(engine)
        },
        &[[change::EXTENSION, 0, 0xAA, 0xFA, 0, 0, 0, 0]],
    );
    add(
        "data under another key",
        if engine.version == ProtocolVersion::TLSv1_3 {
            &["complete", "data", "mutual", "key update", "wrong key"]
        } else {
            &["complete", "mutual", "wrong key"]
        },
        &[with(change::LEVEL, data, [3, 0, 0, 0])],
    );
    add(
        "other data",
        changed(engine),
        &[with(change::XOR, data, [1, 0, 0, 0])],
    );
    if engine.version == ProtocolVersion::TLSv1_3 {
        // The type is the last byte that is not zero.
        add(
            "data with a type of zero",
            changed(engine),
            &[[change::RECORD, data, 2, 0, 0, b'A', APPLICATION_DATA.0, 0]],
        );
        add(
            "the longest record",
            &["complete", "data", "mutual", "key update", "broken rule"],
            &[
                with(change::FILL, data, [0, 0x20, 0, 0]),
                [change::FRAGMENT, data, 0xFF, 0xFF, 0, 0, 0, 0],
                [change::PAD, data, 0x67, 0x42, 0, 0, 0, 0],
            ],
        );
    } else {
        // Refused, but behind a message that is answered with a warning.
        let empty = |kind: wire::MessageKind| {
            [
                [change::RECORD, data, 3, 0, HANDSHAKE.0, kind.0, 0, 0],
                with(change::INSERT, data, [0; 4]),
            ]
        };
        let mutual = u8::try_from(MUTUAL).unwrap();
        let first = if engine.role == Endpoint::Client {
            empty(kind::HELLO_REQUEST)
        } else {
            let hello = [change::FOREIGN, data, 3, mutual, 0, 0, 0, 0];
            [hello, with(change::XOR, data, [0; 4])]
        };
        let join = [with(change::JOIN, data, [0; 4])];
        let changes = [&empty(kind::SERVER_HELLO_DONE)[..], &first, &join].concat();
        add(
            "a new handshake and more in one record",
            &["complete", "mutual", "declined", "broken rule"],
            &changes,
        );
    }
    let say = |item, len: u16| {
        let [low, high] = len.to_le_bytes();
        [change::OWN, item, low, high, 0, 0, 0, 0]
    };
    // The second is more than fits in one record.
    let mut talks = vec![say(finished, 5), say(data, 20_000), say(data, 7)];
    // Behind the goodbye of the peer too, which ends both directions in TLS 1.2 alone.
    talks.push(say(goodbye, 3));
    for item in [finished, data, goodbye] {
        talks.push(with(change::OWN, item, [1, 0, 0, 0]));
        talks.push(say(item, 1));
    }
    add(
        "it speaks by itself",
        if engine.version == ProtocolVersion::TLSv1_3 {
            &[
                "complete",
                "data",
                "key update",
                "mutual",
                "own data",
                "own keys",
            ]
        } else {
            &["complete", "data", "mutual", "own data"]
        },
        &talks,
    );
    if engine.version == ProtocolVersion::TLSv1_3 {
        // The first request is answered at once, and the second with the next record of data, which an
        // empty write is too.
        let update = message(kind::KEY_UPDATE);
        add(
            "an answer that goes with an empty write",
            &[
                "complete",
                "data",
                "key update",
                "mutual",
                "own data",
                "changed",
            ],
            &[
                with(change::REPEAT, update, [0; 4]),
                say(update + 1, 0),
                say(update + 1, 5),
            ],
        );
    }
    if engine.role == Endpoint::Client && engine.version == ProtocolVersion::TLSv1_2 {
        let done = message(kind::SERVER_HELLO_DONE);
        let joins: Vec<_> = (0..done)
            .map(|item| with(change::JOIN, item, [0; 4]))
            .collect();
        add("the flight in one record", honest, &joins);
        let mutual = u8::try_from(MUTUAL).unwrap();
        add(
            "another certificate behind the end of the flight",
            &["wrong turn"],
            &[
                with(change::REPEAT, done, [0; 4]),
                [change::FOREIGN, done + 1, 2, mutual, certificate, 1, 0, 0],
                with(change::JOIN, done, [0; 4]),
            ],
        );
    }
    add(
        "a fatal alert",
        &["alert"],
        &[[change::RECORD, 0, 2, 0, ALERT.0, 2, 40, 0]],
    );
    add(
        "a hello of another version",
        &["refused"],
        &[
            if engine.role == Endpoint::Server && engine.version == ProtocolVersion::TLSv1_3 {
                // Its version is in an extension, the fourth.
                [change::EXTENSION, 0, 3, 0, 1, 0, 0, 0]
            } else {
                [change::OVERWRITE, 0, 4, 0, 1, 1, 1, 1]
            },
        ],
    );
    if engine.role == Endpoint::Client {
        // Passed over by both versions, so it says nothing while neither is chosen.
        let both = position(engine, "of both versions");
        let alert = [change::RECORD, 0, 2, 0, ALERT.0, 1, 90, 0];
        let input = [&[both, 4, 7, 0][..], &alert].concat();
        let reaches: &[_] = if engine.version == ProtocolVersion::TLSv1_3 {
            &["complete", "data", "key update", "changed"]
        } else {
            &["complete", "data", "changed"]
        };
        seeds.push(Seed::new("a warning before the hello", input, reaches));
        seeds.extend(bad_shares(engine));
    }
    if engine.role == Endpoint::Client && engine.version == ProtocolVersion::TLSv1_3 {
        let retry = position(engine, "after a retry");
        let cookie = [change::EXTENSION, 0, 44, 0, 3 << 2, 0, 1, b'c'];
        let input = [&[retry, 4, 7, 0][..], &cookie].concat();
        let reaches = &["complete", "data", "key update", "retry", "changed"];
        seeds.push(Seed::new("a cookie", input, reaches));
    }
    if engine.role == Endpoint::Client && engine.version == ProtocolVersion::TLSv1_2 {
        // The signature is right for the changed hello as well, so nothing but the mark of a
        // server that was kept from TLS 1.3 tells.
        let both = position(engine, "of both versions");
        let mark = [
            [change::OVERWRITE, 0, 30, 0, b'D', b'O', b'W', b'N'],
            [change::OVERWRITE, 0, 34, 0, b'G', b'R', b'D', 1],
        ];
        let input = [&[both, 4, 7, 0][..], mark.as_flattened()].concat();
        seeds.push(Seed::new("a lowered version", input, &["broken rule"]));
    }
    seeds
}

/// What a client has to refuse in the key share of a server with a curve of 256 bits alone, and one
/// that it cannot tell from a good one. In TLS 1.2 they are signed all the same.
fn bad_shares(engine: &'static Engine) -> Vec<Seed> {
    let place = |scenario: u8, curve| {
        let items = &engine.recording(usize::from(scenario)).items;
        let share = server::share(curve);
        let found = (0u8..).zip(items).find_map(|(item, said)| {
            let at = said.raw.windows(share.len()).position(|it| it == share)?;
            Some((item, u8::try_from(at).unwrap()))
        });
        found.unwrap()
    };
    let with = |name, scenario, changes: &[Change], reaches| {
        let input = [&[scenario, 4, 7, 0][..], changes.as_flattened()].concat();
        Seed::new(name, input, reaches)
    };
    let refused =
        |name, scenario, changes: &[Change]| with(name, scenario, changes, &["broken rule"]);
    let x25519 = position(engine, "with X25519 alone");
    let (item, at) = place(x25519, Short::X25519);
    let zeros: Vec<Change> = (at..at + 32)
        .step_by(4)
        .map(|at| [change::OVERWRITE, item, at, 0, 0, 0, 0, 0])
        .collect();
    // The number of the group is before the length of the share, which has two bytes in TLS 1.3.
    let group = at
        - if engine.version == ProtocolVersion::TLSv1_3 {
            3
        } else {
            2
        };
    let other = [change::XOR, item, group, 0, 0x1D ^ 0x17, 0, 0, 0];
    // Nobody here has the key for it, so the secrets are not compared and the curve is no mark.
    let foreign = [change::XOR, item, at, 0, 1, 0, 0, 0];
    let taken: &[_] = if engine.version == ProtocolVersion::TLSv1_3 {
        &["complete", "data", "key update", "changed"]
    } else {
        &["complete", "data", "changed"]
    };
    let p256 = position(engine, "with P-256 alone");
    let (item, at) = place(p256, Short::P256);
    let beside = [change::XOR, item, at + 64, 0, 1, 0, 0, 0];
    vec![
        with("another X25519 share", x25519, &[foreign], taken),
        refused("an X25519 share of low order", x25519, &zeros),
        refused(
            "an X25519 share that is said to be on P-256",
            x25519,
            &[other],
        ),
        refused("a share that is not on P-256", p256, &[beside]),
    ]
}

fn position(engine: &Engine, name: &str) -> u8 {
    let found = engine.scenarios.iter().position(|it| it.name == name);
    u8::try_from(found.unwrap()).unwrap()
}

/// The scenario in which both ends show a certificate, for every engine.
const MUTUAL: usize = 1;

/// The marks of a conversation that was changed and is complete all the same.
fn changed(engine: &Engine) -> &'static [&'static str] {
    if engine.version == ProtocolVersion::TLSv1_3 {
        &["complete", "data", "key update", "mutual", "changed"]
    } else {
        &["complete", "data", "mutual", "changed"]
    }
}
