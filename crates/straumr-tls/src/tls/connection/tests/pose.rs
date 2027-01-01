//! An end of TLS 1.3 that shows and signs what a real one would not.
//!
//! The engine behind it is honest, and has no part in this. Its flight is told anew: with another
//! `Certificate`, a `CertificateVerify` over what the judge has seen, and a `Finished` that goes
//! with both. The two ends then have different transcripts, so nothing can be said after the
//! `Finished`. The judge has made up its mind by then.
use super::pair::{Endpoint, Outcome, attempt};
use super::peer::{Peer, Sent, message, records};
use crate::tls::codec::{self, hs_type};
use crate::tls::conn::sign::certificate_verify_content;
use crate::tls::crypto::TranscriptHash;
use crate::tls::limits::MAX_PLAINTEXT_FRAGMENT;
use crate::tls::{Connection, ContentType, Error, Role};
use alloc::vec::Vec;
use core::cell::RefCell;

pub(crate) struct Pose<'a> {
    /// Each certificate with the OCSP response that is sent beside it.
    pub(crate) chain: Vec<(Vec<u8>, Option<Vec<u8>>)>,
    pub(crate) scheme: u16,
    /// What is sent as the signature over a message.
    pub(crate) sign: &'a dyn Fn(&[u8]) -> Vec<u8>,
}

/// The handshake as the judge saw it.
#[derive(Default)]
struct Told {
    messages: Vec<Vec<u8>>,
    begun: Vec<u8>,
}

impl Told {
    fn hear(&mut self, content: &[u8]) {
        self.begun.extend_from_slice(content);
        while let Some(message) = message(&mut self.begun) {
            self.messages.push(message);
        }
    }

    /// RFC 8446 section 4.4.1: a retry leaves only the hash of the first hello.
    fn hash(&self, peer: &Peer) -> TranscriptHash {
        let hash = peer.negotiated_cipher_suite().unwrap().params().hash;
        let all = &self.messages;
        let retried = all.get(1).is_some_and(|second| {
            second[0] == hs_type::SERVER_HELLO && second[6..38] == codec::HRR_RANDOM.0
        });
        if !retried {
            return hash.hash(&all.concat());
        }
        let first = hash.hash(&all[0]);
        let first = first.as_slice();
        let mut said = alloc::vec![254, 0, 0, u8::try_from(first.len()).unwrap()];
        said.extend_from_slice(first);
        said.extend(all[1..].concat());
        hash.hash(&said)
    }
}

impl Pose<'_> {
    fn certificate(&self) -> Vec<u8> {
        let mut out = alloc::vec![hs_type::CERTIFICATE];
        codec::with_len_u24(&mut out, |body| {
            body.push(0); // no context
            codec::with_len_u24(body, |list| {
                for (der, response) in &self.chain {
                    codec::with_len_u24(list, |cert| cert.extend_from_slice(der));
                    codec::with_len_u16(list, |extensions| {
                        let Some(response) = response else {
                            return;
                        };
                        extensions.extend_from_slice(&[0, 5]); // status_request
                        codec::with_len_u16(extensions, |status| {
                            status.push(1); // ocsp
                            codec::with_len_u24(status, |r| r.extend_from_slice(response));
                        });
                    });
                }
            });
        });
        out
    }

    fn certificate_verify(&self, role: Role, transcript: &TranscriptHash) -> Vec<u8> {
        let signature = (self.sign)(&certificate_verify_content(role, transcript));
        let mut out = alloc::vec![hs_type::CERTIFICATE_VERIFY];
        codec::with_len_u24(&mut out, |body| {
            codec::put_u16(body, self.scheme);
            codec::with_len_u16(body, |b| b.extend_from_slice(&signature));
        });
        out
    }

    /// Passes on what `peer` has sent, and says whether its `Finished` was among that.
    fn tell(&self, told: &mut Told, peer: &mut Peer, role: Role) -> bool {
        let (mut begun, mut finished) = (Vec::new(), false);
        for sent in peer.sent() {
            if sent.kind != ContentType::Handshake {
                peer.forward(&sent);
                continue;
            }
            begun.extend_from_slice(&sent.content);
            while let Some(message) = message(&mut begun) {
                let say = |told: &mut Told, peer: &mut Peer, message: Vec<u8>| {
                    for piece in message.chunks(MAX_PLAINTEXT_FRAGMENT) {
                        peer.forward(&Sent {
                            content: piece.to_vec(),
                            ..sent.clone()
                        });
                    }
                    told.messages.push(message);
                };
                match message[0] {
                    hs_type::CERTIFICATE => {
                        say(told, peer, self.certificate());
                        let signed = self.certificate_verify(role, &told.hash(peer));
                        say(told, peer, signed);
                    }
                    hs_type::CERTIFICATE_VERIFY => {}
                    hs_type::FINISHED => {
                        let verify = peer.finished13(&told.hash(peer));
                        say(told, peer, verify);
                        finished = true;
                    }
                    _ => say(told, peer, message),
                }
            }
        }
        assert!(begun.is_empty(), "a flight ends with a message");
        finished
    }

    /// What `judge` makes of it, as the server behind which is `peer`. If that is good, its
    /// handshake is complete.
    pub(crate) fn to_client(&self, judge: &mut Connection, peer: Peer) -> Result<(), Error> {
        let told = RefCell::default();
        let mut posing = Posing::new(self, peer, Role::Server, &told);
        judged(judge, &mut posing).client
    }

    /// The same as a client, which is asked for a certificate and has none.
    pub(crate) fn to_server(&self, judge: &mut Peer, peer: Peer) -> Result<(), Error> {
        let told = RefCell::default();
        let mut posing = Posing::new(self, peer, Role::Client, &told);
        let mut judge = Overheard { judge, told: &told };
        judged(&mut posing, &mut judge).server
    }
}

/// As far as the verdict: the end that poses does not hear that it was refused.
fn judged(client: &mut impl Endpoint, server: &mut impl Endpoint) -> Outcome {
    attempt(client, server, |_, _| {}).unwrap()
}

/// The end that poses. It is done with its `Finished`, and all that the judge can still say is
/// that it refuses.
struct Posing<'a> {
    pose: &'a Pose<'a>,
    peer: Peer,
    role: Role,
    told: &'a RefCell<Told>,
    finished: bool,
}

impl<'a> Posing<'a> {
    fn new(pose: &'a Pose<'a>, peer: Peer, role: Role, told: &'a RefCell<Told>) -> Self {
        Self {
            pose,
            peer,
            role,
            told,
            finished: false,
        }
    }
}

impl Endpoint for Posing<'_> {
    fn outgoing(&mut self) -> Result<Option<Vec<u8>>, Error> {
        if self.finished {
            return Ok(Some(Vec::new()));
        }
        let told = &mut self.told.borrow_mut();
        self.finished = self.pose.tell(told, &mut self.peer, self.role);
        Ok(Some(self.peer.pop()))
    }
    fn drain(&mut self) -> Vec<u8> {
        Vec::new()
    }
    fn incoming(&mut self, wire: &[u8]) -> Result<(), Error> {
        if self.finished {
            return Ok(());
        }
        if self.role == Role::Server {
            // A client has said nothing yet that is not in the clear.
            for record in records(wire) {
                let record = codec::read_record(record)?.expect("a whole record");
                if record.content_type == ContentType::Handshake {
                    self.told.borrow_mut().hear(record.fragment);
                }
            }
        }
        self.peer.feed(wire)
    }
    fn complete(&self) -> bool {
        self.finished
    }
}

/// A server that judges, with what it says opened.
struct Overheard<'a> {
    judge: &'a mut Peer,
    told: &'a RefCell<Told>,
}

impl Endpoint for Overheard<'_> {
    fn outgoing(&mut self) -> Result<Option<Vec<u8>>, Error> {
        for sent in self.judge.sent() {
            if sent.kind == ContentType::Handshake {
                self.told.borrow_mut().hear(&sent.content);
            }
            self.judge.forward(&sent);
        }
        Ok(Some(self.judge.pop()))
    }
    fn drain(&mut self) -> Vec<u8> {
        Vec::new()
    }
    fn incoming(&mut self, wire: &[u8]) -> Result<(), Error> {
        self.judge.feed(wire)
    }
    fn complete(&self) -> bool {
        self.judge.is_handshake_complete()
    }
}
