//! A bad key share gets one answer, whichever version, role and group it is for.
use super::peer::records;
use super::*;
use crate::tls::codec::Randoms;
use crate::tls::codec::handshake12::{ClientKeyExchange, ServerKeyExchange, signed_message};
use crate::tls::codec::{ClientRandom, ServerRandom};
use alloc::boxed::Box;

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
            "x outside the field",
            R::Point,
            Box::new(move |share| {
                let point = classical(group, share);
                let width = (point.len() - 1) / 2;
                point[1..=width].fill(0xff);
            }),
        ));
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

/// Changes the one share of an end, wherever in its flights that is. What a server of TLS 1.2
/// says is signed again, with its own key: it meant to send this.
struct Forger {
    version: ProtocolVersion,
    from: End,
    forge: Forge,
    /// Of the client and the server, out of their hellos.
    randoms: [[u8; 32]; 2],
    sent: usize,
}

impl Forger {
    fn watch(&mut self, from: End, flight: &mut Vec<u8>) {
        let mut out = Vec::new();
        for record in records(flight) {
            let (kind, body) = (record[5], record.get(9..).unwrap_or_default());
            let new = if record[0] == ContentType::Handshake.as_u8() {
                self.replace(from, kind, record, body)
            } else {
                None
            };
            self.sent += usize::from(new.is_some());
            out.extend(new.unwrap_or_else(|| record.to_vec()));
        }
        *flight = out;
    }

    fn replace(&mut self, from: End, kind: u8, record: &[u8], body: &[u8]) -> Option<Vec<u8>> {
        let (old, own) = (self.version == V12, from == self.from);
        let forge = &self.forge;
        match kind {
            hs_type::CLIENT_HELLO => {
                self.randoms[0].copy_from_slice(&body[2..34]);
                (own && !old).then(|| {
                    rewrite_shares(record, |shares| {
                        assert_eq!(shares.len(), 1);
                        forge(&mut shares[0].1);
                    })
                })
            }
            hs_type::SERVER_HELLO => {
                self.randoms[1].copy_from_slice(&body[2..34]);
                (own && !old).then(|| {
                    let mut hello = server_hello(record);
                    let mut all = hello.extensions.iter_mut();
                    let share = all.find(|e| e.0 == ExtensionType::KEY_SHARE).unwrap();
                    let (group, mut key) = (share.1[..2].to_vec(), share.1[4..].to_vec());
                    forge(&mut key);
                    let len = u16::try_from(key.len()).unwrap().to_be_bytes();
                    share.1 = [&group[..], &len, &key].concat();
                    said(&hello.encode())
                })
            }
            hs_type::SERVER_KEY_EXCHANGE if own => {
                let mut exchange = ServerKeyExchange::decode(body).unwrap();
                forge(&mut exchange.point);
                let randoms = Randoms {
                    client: &ClientRandom(self.randoms[0]),
                    server: &ServerRandom(self.randoms[1]),
                };
                let content = signed_message(randoms, exchange.group, &exchange.point);
                let (_, key) = rsa_identity();
                let mut rng = straumr_test_crypto::drbg(b"bad-share", b"signer");
                let signature = key.sign(V12, exchange.scheme, &content, Some(&mut rng));
                exchange.signature = signature.unwrap();
                Some(said(&exchange.encode()))
            }
            hs_type::CLIENT_KEY_EXCHANGE if own => {
                let mut exchange = ClientKeyExchange::decode(body).unwrap();
                forge(&mut exchange.point);
                Some(said(&exchange.encode()))
            }
            _ => None,
        }
    }
}

/// Has one side send a bad share, and says how the other ends it: with which error
/// and what it sends.
fn meet(version: ProtocolVersion, group: GroupCode, from: End, forge: Forge) -> pair::Outcome {
    let suite = match version {
        V12 => CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        _ => CipherSuite::AES_128_GCM_SHA256,
    };
    let (mut client, mut server) = ends_with(version, |c| c.offering(&[suite], &[group]), |s| s);
    let mut forger = Forger {
        version,
        from,
        forge,
        randoms: [[0; 32]; 2],
        sent: 0,
    };
    let out = pair::run_watched(&mut client, &mut server, |from, flight| {
        forger.watch(from, flight);
    });
    assert_eq!(forger.sent, 1);
    // An end that was complete stays so, also behind a failure.
    assert!(!client.is_handshake_complete() && !server.is_handshake_complete());
    out
}

/// `illegal_parameter`: the length and the form are wrong for the group that is named
/// beside the share, and not for the message.
#[test]
fn a_bad_share_is_an_illegal_parameter_for_every_group_version_and_role() {
    const ILLEGAL_PARAMETER: [u8; 7] = [21, 3, 3, 0, 2, 2, 47];
    for group in NamedGroup::ALL {
        for (version, from, message) in [
            (V12, End::Client, Message::ClientKeyExchange),
            (V12, End::Server, Message::ServerKeyExchange),
            (V13, End::Client, Message::ClientHello),
            (V13, End::Server, Message::ServerHello),
        ] {
            if version == V12 && group.tls12().is_none() {
                continue;
            }
            for (what, rule, forge) in forgeries(group.to_wire(), from == End::Client) {
                let out = meet(version, group.to_wire(), from, forge);
                let judge = match from {
                    End::Client => End::Server,
                    End::Server => End::Client,
                };
                let error = out.refused_by(judge, AlertDescription::IllegalParameter);
                let alert = out.last_words;
                let case = alloc::format!("{group:?}, {version:?}, from the {from:?}: {what}");
                let expected = ProtocolFault::KeyShare(message, rule);
                assert_eq!(error, expected.into(), "{case}");
                assert!(alert.ends_with(&ILLEGAL_PARAMETER), "{case}: {alert:?}");
            }
        }
    }
}

/// A full-length ciphertext passes the share parser. Authentication of
/// the next flight fails, and neither end may complete the handshake.
#[test]
fn a_changed_hybrid_ciphertext_fails_record_authentication() {
    for (group, offset) in [
        (GroupCode::SECP384R1MLKEM1024, 97),
        (GroupCode::X25519MLKEM768, 0),
    ] {
        let out = meet(
            V13,
            group,
            End::Server,
            Box::new(move |share| share[offset] ^= 1),
        );
        assert_eq!(out.first, Some(End::Client));
        assert_eq!(out.client, Err(Error::BadRecordMac));
    }
}
