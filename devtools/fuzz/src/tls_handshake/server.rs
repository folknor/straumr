//! A server that exchanges keys by X25519 or P-256 alone.
//!
//! Our client takes these from the servers of others, and no server of ours has them. So this one
//! is made from the RFCs, as [`tls_wire`](crate::tls_wire) is. It plays an honest run, and what it
//! said there is changed like the messages of any other peer.
//!
//! It works out the secrets by itself, from its own key and the share of the client. In every
//! conversation in which the client was complete with its share, they are held against those that
//! the client has logged, with whatever else was changed.

use crate::tls_peers::Endpoint;

use std::sync::LazyLock;

use straumr_crypto::{
    ec::{EcdhPrivateKey, EcdhPublicKey, P256, X25519PrivateKey, X25519PublicKey},
    hash::Sha256,
};
use straumr_tls::tls::ProtocolVersion;

use super::{EXPORTED, Talk};
use crate::pq::fixture_drbg::FixtureDrbg;
use crate::tls_peers::{PROTOCOLS, Setup, Short};
use crate::tls_wire::{
    self as wire, CHANGE_CIPHER_SPEC, HANDSHAKE, Hello, Key, RecordKey, Secrets, kind,
};

struct Keys {
    x25519: X25519PrivateKey,
    p256: EcdhPrivateKey<P256>,
}

/// The same in every conversation.
static KEYS: LazyLock<Keys> = LazyLock::new(|| {
    let mut rng = FixtureDrbg::<Sha256>::new(b"fuzz key exchange", b"fixture").unwrap();
    Keys {
        x25519: X25519PrivateKey::try_generate(&mut rng).unwrap(),
        p256: EcdhPrivateKey::try_generate(&mut rng).unwrap(),
    }
});

fn codepoint(curve: Short) -> u16 {
    match curve {
        Short::X25519 => 0x001D,
        Short::P256 => 0x0017,
    }
}

pub(super) fn share(curve: Short) -> Vec<u8> {
    match curve {
        Short::X25519 => KEYS.x25519.public_key().to_bytes().to_vec(),
        Short::P256 => KEYS.p256.public_key().to_sec1(),
    }
}

/// The secret with `other`, which our client has made and is right.
fn agree(curve: Short, other: &[u8]) -> Vec<u8> {
    match curve {
        Short::X25519 => {
            let other = X25519PublicKey::from_bytes(other.try_into().unwrap());
            KEYS.x25519.diffie_hellman(&other).unwrap().to_vec()
        }
        Short::P256 => {
            let other = EcdhPublicKey::from_uncompressed_sec1(other).unwrap();
            KEYS.p256.diffie_hellman(&other).to_vec()
        }
    }
}

/// The curve and the secret, if the server has sent a share of [`KEYS`] and the client one for it.
fn exchanged(talk: &Talk) -> Option<(Short, Vec<u8>)> {
    let last = |client, kind| {
        let mut said = talk.said.iter().rev();
        let found = said.find(|(by, raw)| *by == client && wire::MessageKind(raw[0]) == kind);
        found.map(|(_, raw)| &raw[..])
    };
    let of = |group: &[u8], point: &[u8]| {
        let mut all = Short::ALL.into_iter();
        all.find(|&curve| codepoint(curve).to_be_bytes() == group && share(curve) == point)
    };
    let (curve, other) = if talk.is_tls13() {
        let chosen =
            wire::extension_of(last(Endpoint::Server, kind::SERVER_HELLO)?, wire::KEY_SHARE)?;
        let curve = of(chosen.get(..2)?, chosen.get(4..)?)?;
        let hello = last(Endpoint::Client, kind::CLIENT_HELLO)?;
        (curve, wire::share_of(hello, codepoint(curve))?)
    } else {
        let exchange = last(Endpoint::Server, kind::SERVER_KEY_EXCHANGE)?;
        let (parameters, _) = wire::key_exchange_parts(&exchange[4..])?;
        let curve = of(parameters.get(1..3)?, parameters.get(4..)?)?;
        // Behind the length of the point.
        (
            curve,
            last(Endpoint::Client, kind::CLIENT_KEY_EXCHANGE)?.get(5..)?,
        )
    };
    Some((curve, agree(curve, other)))
}

/// All secrets that the conversation is far enough for, by their names in a key log.
fn secrets(talk: &Talk, shared: &[u8]) -> Vec<(&'static str, Vec<u8>)> {
    let hash = talk.suite.unwrap().hash;
    let through = |client, kind| {
        let mut said = talk.said.iter();
        let at = said.rposition(|(by, raw)| *by == client && wire::MessageKind(raw[0]) == kind)?;
        talk.transcript(at + 1).map(|(_, hashed)| hashed)
    };
    if talk.is_tls13() {
        let hello = through(Endpoint::Server, kind::SERVER_HELLO).unwrap();
        let finished = through(Endpoint::Server, kind::FINISHED);
        hash.schedule13(shared, &hello, finished.as_deref())
    } else {
        let session = through(Endpoint::Client, kind::CLIENT_KEY_EXCHANGE).unwrap();
        vec![(wire::MASTER, hash.master12(shared, &session))]
    }
}

/// On which curve this server has exchanged keys with a client that is complete, whose secrets are
/// then all the same as here. `None` if the client was given the share of somebody else.
pub(super) fn agreed(talk: &Talk) -> Option<Short> {
    let (curve, shared) = exchanged(talk)?;
    let secrets = secrets(talk, &shared);
    assert_eq!(secrets.len(), if talk.is_tls13() { 5 } else { 1 });
    for (label, secret) in secrets {
        assert_eq!(Secrets::get(label), Some(secret), "another {label}");
    }
    Some(curve)
}

/// What this server exports behind `talk`.
pub(super) fn exported(talk: &Talk) -> Option<[u8; 32]> {
    let (_, shared) = exchanged(talk)?;
    let hash = talk.suite?.hash;
    let secrets = secrets(talk, &shared);
    let (label, secret) = secrets.last()?;
    let out = match *label {
        wire::EXPORTER => hash.exported13(secret, EXPORTED),
        wire::MASTER => hash.exported12(secret, EXPORTED, &talk.randoms),
        _ => return None,
    };
    out.try_into().ok()
}

fn extension(wire::Extension(kind): wire::Extension, body: &[u8]) -> Vec<u8> {
    [&kind.to_be_bytes()[..], &length16(body), body].concat()
}

fn length16(body: &[u8]) -> [u8; 2] {
    u16::try_from(body.len()).unwrap().to_be_bytes()
}

/// The first protocol of both.
fn protocol() -> Vec<u8> {
    let [name, _] = PROTOCOLS;
    let name = [&[u8::try_from(name.len()).unwrap()][..], name].concat();
    extension(wire::ALPN, &[&length16(&name)[..], &name].concat())
}

fn hello(random: &[u8; 32], session: &[u8], suite: u16, extensions: &[Vec<u8>]) -> Vec<u8> {
    let extensions = extensions.concat();
    let body = [
        &[3, 3][..],
        random,
        &[u8::try_from(session.len()).unwrap()],
        session,
        &suite.to_be_bytes(),
        &[0],
        &length16(&extensions),
        &extensions,
    ];
    wire::message(kind::SERVER_HELLO, &body.concat())
}

/// One honest run of it.
pub(super) struct Scripted<'a> {
    setup: &'a Setup,
    curve: Short,
    /// What it said is protected by this from now on.
    key: Option<RecordKey>,
    output: Vec<u8>,
}

impl<'a> Scripted<'a> {
    /// `setup` has to do without what this server cannot do.
    pub(super) fn new(setup: &'a Setup, curve: Short) -> Self {
        assert!(setup.server_versions.len() == 1, "it has one version");
        assert!(setup.client_auth.is_none(), "it asks for no certificate");
        assert!(setup.staple.is_none(), "it has no staple");
        assert!(setup.record_size_limit.is_none(), "it reads no limit");
        Self {
            setup,
            curve,
            key: None,
            output: Vec::new(),
        }
    }

    /// What it says behind `talk`, in which the client has spoken last.
    pub(super) fn answer(&mut self, talk: &Talk) -> Vec<u8> {
        let mut talk = talk.clone();
        let (by_client, last) = talk.said.last().unwrap().clone();
        assert_eq!(by_client, Endpoint::Client);
        let tls13 = self.setup.server_versions == [ProtocolVersion::TLSv1_3];
        match (wire::MessageKind(last[0]), tls13) {
            (kind::CLIENT_HELLO, true) => self.hello13(&mut talk, &last),
            (kind::CLIENT_HELLO, false) => self.hello12(&mut talk, &last),
            (kind::FINISHED, true) => {}
            (kind::FINISHED, false) => self.finish12(&mut talk),
            (kind, _) => panic!("the client ends with {kind:?}"),
        }
        std::mem::take(&mut self.output)
    }

    fn record(&mut self, content: wire::ContentType, body: &[u8]) {
        let record = match &mut self.key {
            Some(key) => key.seal(content, [3, 3], body, 0),
            None => wire::plain(content, [3, 3], body),
        };
        self.output.extend(record);
    }

    fn say(&mut self, talk: &mut Talk, raw: Vec<u8>) {
        self.record(HANDSHAKE, &raw);
        talk.say(Endpoint::Server, raw);
    }

    /// One that the client has offered.
    fn suite(&self, offered: &Hello<'_>, usual: u16) -> u16 {
        let wanted = self.setup.suites.map(|suites| suites[0].codepoint());
        let suite = wanted.unwrap_or(usual);
        assert!(offered.suites.contains(&suite));
        suite
    }

    /// With the scheme that the client has for this key in both versions.
    fn signed(&self, content: &[u8]) -> Vec<u8> {
        let key = &self.setup.keys.parties().server.key;
        let scheme = match key {
            Key::Ecdsa(_) => [4, 3],
            Key::Rsa(_) => [8, 4],
            Key::MlDsa(_) => panic!("no such key in the public profile"),
        };
        wire::signed(wire::Scheme(scheme), key, content)
    }

    fn certificate(&self, version: ProtocolVersion) -> Vec<u8> {
        wire::certificate_message(&[&self.setup.keys.parties().server.certificate], version)
    }

    fn hello13(&mut self, talk: &mut Talk, client: &[u8]) {
        let offered = Hello::read(client).unwrap();
        let suite = self.suite(&offered, 0x1301);
        let version = extension(wire::SUPPORTED_VERSIONS, &[3, 4]);
        let group = codepoint(self.curve).to_be_bytes();
        let first = talk.said.len() == 1;
        // For middleboxes, once and behind the first message (RFC 8446 appendix D.4).
        let change = first && !offered.session.is_empty();
        let shared = wire::share_of(client, codepoint(self.curve)).is_some();
        assert_eq!(first && !shared, first && self.setup.retry, "the share");
        if !shared {
            assert!(first, "no share after a retry");
            let extensions = [version, extension(wire::KEY_SHARE, &group)];
            let retry = hello(&wire::RETRY_RANDOM, offered.session, suite, &extensions);
            self.say(talk, retry);
            if change {
                self.record(CHANGE_CIPHER_SPEC, &[1]);
            }
            return;
        }
        let point = share(self.curve);
        let own = [&group[..], &length16(&point), &point].concat();
        let extensions = [version, extension(wire::KEY_SHARE, &own)];
        let answer = hello(&[0x33; 32], offered.session, suite, &extensions);
        self.say(talk, answer);
        if change {
            self.record(CHANGE_CIPHER_SPEC, &[1]);
        }
        let (_, shared) = exchanged(talk).unwrap();
        let mut secrets = secrets(talk, &shared).into_iter();
        let (_, secret) = secrets
            .find(|(label, _)| *label == wire::SERVER_HANDSHAKE)
            .unwrap();
        let suite = talk.suite.unwrap();
        self.key = Some(RecordKey::tls13(suite, &secret));
        let protocol = protocol();
        let extensions = [&length16(&protocol)[..], &protocol].concat();
        self.say(talk, wire::message(kind::ENCRYPTED_EXTENSIONS, &extensions));
        self.say(talk, self.certificate(ProtocolVersion::TLSv1_3));
        let (_, hashed) = talk.transcript(talk.said.len()).unwrap();
        let verify = self.signed(&wire::verify_content(Endpoint::Server, &hashed));
        self.say(talk, wire::message(kind::CERTIFICATE_VERIFY, &verify));
        let (_, hashed) = talk.transcript(talk.said.len()).unwrap();
        let finished = suite.hash.finished13(&secret, &hashed);
        self.say(talk, wire::message(kind::FINISHED, &finished));
    }

    fn hello12(&mut self, talk: &mut Talk, client: &[u8]) {
        const EC_POINT_FORMATS: wire::Extension = wire::Extension(11);
        const RENEGOTIATION_INFO: wire::Extension = wire::Extension(0xFF01);
        let offered = Hello::read(client).unwrap();
        let usual = match self.setup.keys.parties().server.key {
            Key::Rsa(_) => 0xC02F,
            _ => 0xC02B,
        };
        let suite = self.suite(&offered, usual);
        let extensions = [
            extension(RENEGOTIATION_INFO, &[0]),
            extension(EC_POINT_FORMATS, &[1, 0]),
            extension(wire::EXTENDED_MASTER_SECRET, &[]),
            protocol(),
        ];
        // It takes nothing up again, so it names no session.
        self.say(talk, hello(&[0x33; 32], &[], suite, &extensions));
        self.say(talk, self.certificate(ProtocolVersion::TLSv1_2));
        let [high, low] = codepoint(self.curve).to_be_bytes();
        let point = share(self.curve);
        let len = u8::try_from(point.len()).unwrap();
        let parameters = [&[3, high, low, len][..], &point].concat();
        let signed = self.signed(&talk.key_exchange_content(&parameters));
        let exchange = [parameters, signed].concat();
        self.say(talk, wire::message(kind::SERVER_KEY_EXCHANGE, &exchange));
        self.say(talk, wire::message(kind::SERVER_HELLO_DONE, &[]));
    }

    fn finish12(&mut self, talk: &mut Talk) {
        let (_, shared) = exchanged(talk).unwrap();
        let (_, master) = secrets(talk, &shared).remove(0);
        let suite = talk.suite.unwrap();
        self.record(CHANGE_CIPHER_SPEC, &[1]);
        self.key = Some(RecordKey::tls12(
            suite,
            &master,
            &talk.randoms,
            Endpoint::Server,
        ));
        let (_, hashed) = talk.transcript(talk.said.len()).unwrap();
        let finished = suite.hash.finished12(&master, Endpoint::Server, &hashed);
        self.say(talk, wire::message(kind::FINISHED, &finished));
    }
}
