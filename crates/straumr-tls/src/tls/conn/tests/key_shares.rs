//! A bad key share gets one answer, whichever version, role and group it is for.
use super::*;
use crate::tls::crypto::kex::forged;
use crate::tls::pair::Endpoint;
use alloc::{boxed::Box, rc::Rc};

/// The part of a share that is a point or an X25519 key. The rest is of ML-KEM.
fn classical(group: GroupCode, share: &mut [u8]) -> &mut [u8] {
    match group {
        GroupCode::X25519MLKEM768 => {
            let start = share.len() - 32;
            &mut share[start..]
        }
        GroupCode::SECP384R1MLKEM1024 => &mut share[..97],
        _ => share,
    }
}

type Forge = Box<dyn Fn(&mut Vec<u8>)>;

/// Every share here is framed as it should be. Each comes with the rule that it breaks.
fn forgeries(group: GroupCode, from_client: bool) -> Vec<(&'static str, KeyShareRule, Forge)> {
    use KeyShareRule as R;
    let weierstrass = ![GroupCode::X25519, GroupCode::X25519MLKEM768].contains(&group);
    let mut all: Vec<(&str, R, Forge)> = alloc::vec![
        (
            "a byte short",
            R::Length,
            Box::new(|share| share.truncate(share.len() - 1))
        ),
        ("a byte long", R::Length, Box::new(|share| share.push(0))),
        // No point has this form, and X25519 gives the all-zero secret for it.
        (
            "zero",
            if weierstrass { R::Form } else { R::NoSecret },
            Box::new(move |share| classical(group, share).fill(0))
        ),
    ];
    let hybrid = [GroupCode::X25519MLKEM768, GroupCode::SECP384R1MLKEM1024].contains(&group);
    if weierstrass {
        all.push((
            "off the curve",
            R::Point,
            Box::new(move |share| classical(group, share)[40] ^= 1),
        ));
        all.push((
            "tagged as compressed",
            R::Form,
            Box::new(move |share| classical(group, share)[0] = 2),
        ));
        if !hybrid {
            all.push((
                "compressed",
                R::Length,
                Box::new(|share| {
                    share[0] = 2 | (share[share.len() - 1] & 1);
                    share.truncate(share.len().div_ceil(2));
                }),
            ));
        }
    }
    if hybrid && from_client {
        all.push((
            "a coefficient out of range",
            R::EncapsulationKey,
            Box::new(move |share| {
                let start = if group == GroupCode::X25519MLKEM768 {
                    0
                } else {
                    97
                };
                share[start..start + 3].fill(0xff);
            }),
        ));
    }
    all
}

/// An end whose shares are changed as it sends them.
struct Forging<E> {
    end: E,
    forge: Rc<Forge>,
    sent: usize,
}

impl<E> Forging<E> {
    /// The first share of a TLS 1.3 client is sent as the client is made.
    fn new(forge: Forge, end: impl FnOnce() -> E) -> Self {
        let forge = Rc::new(forge);
        let (end, sent) = forging(&forge, end);
        Self { end, forge, sent }
    }

    fn step<T>(&mut self, step: impl FnOnce(&mut E) -> T) -> T {
        let (done, sent) = forging(&self.forge, || step(&mut self.end));
        self.sent += sent;
        done
    }
}

fn forging<T>(forge: &Rc<Forge>, step: impl FnOnce() -> T) -> (T, usize) {
    let forge = Rc::clone(forge);
    forged::sending(move |share| forge(share), step)
}

impl<E: Endpoint> Endpoint for Forging<E> {
    fn outgoing(&mut self) -> Result<Option<Vec<u8>>, Error> {
        self.step(E::outgoing)
    }
    fn drain(&mut self) -> Vec<u8> {
        self.step(E::drain)
    }
    fn incoming(&mut self, wire: &[u8]) -> Result<(), Error> {
        self.step(|end| end.incoming(wire))
    }
    fn complete(&self) -> bool {
        self.end.complete()
    }
}

/// Has one side send a bad share, and says how the other ends it: with which error
/// and what it sends.
fn meet<C: Endpoint, S: Endpoint>(
    client: impl FnOnce() -> C,
    mut server: S,
    from_client: bool,
    forge: Forge,
) -> (Error, Vec<u8>) {
    let alert = AlertDescription::IllegalParameter;
    let (error, out, sent, complete) = if from_client {
        let mut client = Forging::new(forge, client);
        let out = pair::run(&mut client, &mut server);
        let complete = client.complete() || server.complete();
        (
            out.refused_by(End::Server, alert),
            out,
            client.sent,
            complete,
        )
    } else {
        let mut client = client();
        let mut server = Forging::new(forge, || server);
        let out = pair::run(&mut client, &mut server);
        let complete = client.complete() || server.complete();
        (
            out.refused_by(End::Client, alert),
            out,
            server.sent,
            complete,
        )
    };
    assert_eq!(sent, 1);
    // An end that was complete stays so, also behind a failure.
    assert!(!complete);
    (error, out.last_words)
}

/// `illegal_parameter`: the length and the form are wrong for the group that is named
/// beside the share, and not for the message.
#[test]
fn a_bad_share_is_an_illegal_parameter_for_every_group_version_and_role() {
    const ILLEGAL_PARAMETER: [u8; 7] = [21, 3, 3, 0, 2, 2, 47];
    let rng = |tag| crate::test_util::drbg(tag, b"bad-share");
    for group in crate::tls::NamedGroup::ALL {
        let wire = group.to_wire();
        for from_client in [true, false] {
            for old in [false, true] {
                if old && group.tls12().is_none() {
                    continue;
                }
                for (what, rule, forge) in forgeries(wire, from_client) {
                    let (error, alert) = if old {
                        let (mut config, der) = rsa_server12();
                        config.groups = crate::tls::NamedGroup::ALL
                            .into_iter()
                            .filter_map(crate::tls::NamedGroup::tls12)
                            .collect();
                        let mut roots = RootCertStore::new();
                        roots.add_der(der).unwrap();
                        let client = || {
                            ClientConnection12::new_with_offer(
                                client_config12(roots),
                                loopback(),
                                &mut rng(b"client"),
                                &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256],
                                &[wire],
                            )
                        };
                        let server = ServerConnection12::new(config, rng(b"server"));
                        meet(client, server, from_client, forge)
                    } else {
                        let (config, der) = rsa_server();
                        let mut roots = RootCertStore::new();
                        roots.add_der(der).unwrap();
                        let client = || {
                            ClientConnection::new_with_offer(
                                client_config(roots),
                                loopback(),
                                &mut rng(b"client"),
                                &[CipherSuite::AES_128_GCM_SHA256],
                                &[wire],
                            )
                        };
                        let config = config.with_groups(all_groups());
                        let server = ServerConnection::new(config, rng(b"server"));
                        meet(client, server, from_client, forge)
                    };
                    let case = alloc::format!(
                        "{group:?}, TLS 1.{}, from the {}: {what}",
                        if old { 2 } else { 3 },
                        if from_client { "client" } else { "server" },
                    );
                    let message = match (old, from_client) {
                        (true, true) => Message::ClientKeyExchange,
                        (true, false) => Message::ServerKeyExchange,
                        (false, true) => Message::ClientHello,
                        (false, false) => Message::ServerHello,
                    };
                    let expected = ProtocolFault::KeyShare(message, rule);
                    assert_eq!(error, expected.into(), "{case}");
                    assert!(alert.ends_with(&ILLEGAL_PARAMETER), "{case}: {alert:?}");
                }
            }
        }
    }
}
