//! A bad key share gets one answer, whichever version, role and group it is for.
use super::*;
use crate::tls::crypto::kex::forged;
use crate::tls::pair::Endpoint;
use alloc::boxed::Box;

/// The part of a share that is a point or an X25519 key. The rest is of ML-KEM.
fn classical(group: NamedGroup, share: &mut [u8]) -> &mut [u8] {
    match group {
        NamedGroup::X25519MLKEM768 => {
            let start = share.len() - 32;
            &mut share[start..]
        }
        NamedGroup::SECP384R1MLKEM1024 => &mut share[..97],
        _ => share,
    }
}

type Forge = Box<dyn Fn(&mut Vec<u8>)>;

/// Every share here is framed as it should be.
fn forgeries(group: NamedGroup, from_client: bool) -> Vec<(&'static str, Forge)> {
    let mut all: Vec<(&str, Forge)> = alloc::vec![
        (
            "a byte short",
            Box::new(|share| share.truncate(share.len() - 1))
        ),
        ("a byte long", Box::new(|share| share.push(0))),
        // No point has this form, and X25519 gives the all-zero secret for it.
        (
            "zero",
            Box::new(move |share| classical(group, share).fill(0))
        ),
    ];
    let hybrid = [NamedGroup::X25519MLKEM768, NamedGroup::SECP384R1MLKEM1024].contains(&group);
    if ![NamedGroup::X25519, NamedGroup::X25519MLKEM768].contains(&group) {
        all.push((
            "off the curve",
            Box::new(move |share| classical(group, share)[40] ^= 1),
        ));
        all.push((
            "tagged as compressed",
            Box::new(move |share| classical(group, share)[0] = 2),
        ));
        if !hybrid {
            all.push((
                "compressed",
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
            Box::new(move |share| {
                let start = if group == NamedGroup::X25519MLKEM768 {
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

/// Has one side send a bad share, and says how the other ends it: with which error
/// and alert.
fn meet<C: Endpoint>(
    client: impl FnOnce() -> C,
    mut server: impl Endpoint,
    from_client: bool,
    forge: Forge,
) -> (Error, Vec<u8>) {
    let forge = alloc::rc::Rc::new(forge);
    let mut sent = 0;
    // Runs a step of one side, with its shares changed if it is the bad one.
    macro_rules! step {
        ($is_client:expr, $step:expr) => {
            if $is_client == from_client {
                let forge = alloc::rc::Rc::clone(&forge);
                let (done, count) = forged::sending(move |share| forge(share), || $step);
                sent += count;
                done
            } else {
                $step
            }
        };
    }
    let mut client = step!(true, client());
    for _ in 0..8 {
        let flight = client.outgoing().unwrap();
        if let Err(error) = step!(false, server.incoming(&flight)) {
            assert!(from_client, "the bad peer gave up: {error:?}");
            assert_eq!(sent, 1);
            return (error, server.outgoing().unwrap());
        }
        let flight = server.outgoing().unwrap();
        if let Err(error) = step!(true, client.incoming(&flight)) {
            assert!(!from_client, "the bad peer gave up: {error:?}");
            assert_eq!(sent, 1);
            return (error, client.outgoing().unwrap());
        }
        assert!(!client.complete() && !server.complete());
    }
    panic!("nobody objected");
}

/// `illegal_parameter`: the length and the form are wrong for the group that is named
/// beside the share, and not for the message.
#[test]
fn a_bad_share_is_an_illegal_parameter_for_every_group_version_and_role() {
    const ILLEGAL_PARAMETER: [u8; 7] = [21, 3, 3, 0, 2, 2, 47];
    let rng = |tag| HmacDrbg::<Sha256>::fixed(tag, b"bad-share", &[]);
    for group in crate::tls::NamedGroup::ALL {
        let wire = group.to_wire();
        for from_client in [true, false] {
            for old in [false, true] {
                if old && !group.in_tls12() {
                    continue;
                }
                for (what, forge) in forgeries(wire, from_client) {
                    let (error, alert) = if old {
                        let (mut config, der) = rsa_server12();
                        config.groups = crate::tls::groups::wire12(&crate::tls::NamedGroup::ALL);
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
                    assert_eq!(error, Error::IllegalParameter, "{case}");
                    assert!(alert.ends_with(&ILLEGAL_PARAMETER), "{case}: {alert:?}");
                }
            }
        }
    }
}
