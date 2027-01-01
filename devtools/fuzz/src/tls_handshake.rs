//! The handshakes of all four TLS engines, with a peer that departs from the protocol.
//!
//! For each [`Scenario`] an honest run of two connections of ours is recorded once. Where the
//! client exchanges keys by X25519 or P-256 alone, which no server of ours takes, the server is the
//! one in [`server`], and the secrets are those that it works out too. An input
//! names a scenario and says how the messages of the peer are changed: their bytes, their order,
//! their records and what protects those. One fresh connection, the subject, is then told the
//! result. It always says the same first message, since its entropy is fixed.
//!
//! Most changes would end the conversation at the next record or proof if the rest stayed as it
//! was recorded. So whatever depends on what was said before is made at the moment it is sent,
//! unless a change says otherwise: a signature is made again with the key of the peer, a Finished
//! is computed again, and the records are sealed under the secrets that the subject itself has
//! logged. Then what refuses a change is the rule that it breaks. A signature that was recorded and is
//! still right stays: one with a salt would be another each time.
//!
//! What is checked, by a reading of the conversation with code of its own over the primitives of
//! straumr-crypto (see [`tls_wire`](crate::tls_wire)). Only the alert that goes with a broken rule
//! is asked of the engines.
//!
//! - A handshake is complete only behind the messages that it has to have, each under the
//!   protection it has to have, with the certificate of the peer, a signature by its key and
//!   the right Finished. What the subject reports is what the messages say.
//! - One in which nothing differs but cuts, joins and padding that TLS allows is complete.
//! - The same bytes lead to the same end however they are cut, except where a limit goes by the
//!   reads (see [`run`]), and to the same answers. Only how many KeyUpdates answer several requests
//!   can depend on the cuts (see [`Conversation::uneven`]).
//! - The last thing behind a failure is one fatal alert, and behind an alert of the peer there is
//!   nothing.
//! - No data and no exporter before the handshake is complete, and no other data than the peer
//!   sent under its last keys.
//! - What the subject says by itself, data and new keys, arrives whole under the keys it announced, and
//!   it says nothing else by itself. It answers a request for new keys before its next data, and asks for
//!   none while an answer is due (RFC 9846 section 4.7.3).
//! - What cannot be opened, and what says it is too long, is refused. Only a server that was
//!   offered early data passes over records that it cannot open, until the handshake goes on.

mod scenarios;
mod script;
mod server;
pub(super) mod shares;

use crate::tls_peers::Endpoint;

use std::sync::{Arc, LazyLock};

use straumr_fuzz_engine::{Marks, Rng, Seed, Target, edit};
use straumr_pki::CertChain;
use straumr_tls::tls::{
    ClientTarget, ConfigError, Connection, Error, KeyLog, PolicySetting, ProtocolFault,
    ProtocolVersion, ServerConfig,
};

use self::scenarios::{CLIENT12, CLIENT13, Engine, SERVER12, SERVER13, Scenario};
use self::script::{Change, Item, Own, Proof, Script, change};
use self::server::Scripted;
use crate::tls_peers::{Exchange, Keys, Parties, Party, Setup, Short, Staple};
use crate::tls_wire::{
    self as wire, ALERT, APPLICATION_DATA, CHANGE_CIPHER_SPEC, HANDSHAKE, Hello, Messages, Randoms,
    RecordKey, Secrets, Suite, kind,
};

/// The most that a message may say it is long, its header included, in any state of any engine.
const LONGEST: usize = 128 * 1024;
const LONGEST_HELLO: usize = 64 * 1024;
/// Undecided wire bytes, including record headers, while choosing a version.
const VERSION_SELECTION: usize = 64 * 1024;
const LARGEST_CERTIFICATE: usize = 128 * 1024;
/// How much the peer says at most, so that no input takes long.
const MOST: usize = 1 << 20;
/// How many messages go into one record at most, for the same reason.
const JOINED: usize = 64;

pub const TARGETS: &[Target] = &[
    Target {
        name: "tls13_client",
        run: |data, marks| run(&CLIENT13, data, marks),
        words: crate::client_hello::WORDS,
        seeds: || seeds(&CLIENT13),
        mutate: Some(mutate),
    },
    Target {
        name: "tls13_server",
        run: |data, marks| run(&SERVER13, data, marks),
        words: crate::client_hello::WORDS,
        seeds: || seeds(&SERVER13),
        mutate: Some(mutate),
    },
    Target {
        name: "tls12_client",
        run: |data, marks| run(&CLIENT12, data, marks),
        words: crate::client_hello::WORDS,
        seeds: || seeds(&CLIENT12),
        mutate: Some(mutate),
    },
    Target {
        name: "tls12_server",
        run: |data, marks| run(&SERVER12, data, marks),
        words: crate::client_hello::WORDS,
        seeds: || seeds(&SERVER12),
        mutate: Some(mutate),
    },
];

/// What both ends log to.
static KEY_LOG: LazyLock<Arc<dyn KeyLog>> = LazyLock::new(|| Arc::new(Secrets));

/// An honest run, as far as the peer of the subject said it.
struct Recording {
    subject: Subject,
    items: Vec<Item>,
    /// What the peer exports, if the handshake was complete for it.
    exported: Option<[u8; 32]>,
}

impl Engine {
    fn recording(&self, scenario: usize) -> &Recording {
        self.recordings[scenario].get_or_init(|| record(self, &self.scenarios[scenario]))
    }
}

/// What the subject is made from.
enum Subject {
    Client(ClientTarget),
    Server(ServerConfig),
}

impl Subject {
    fn connect(&self) -> Connection {
        match self {
            Self::Client(client) => Connection::client(client).unwrap(),
            Self::Server(server) => Connection::server(server),
        }
    }
}

/// The server of an honest run.
enum Server<'a> {
    Ours(&'a mut Connection),
    Scripted(&'a mut Scripted<'a>),
}

impl Server<'_> {
    /// What it says to `request`, which is in `talk` already. `None` if it refuses it.
    fn answer(&mut self, request: &[u8], talk: &Talk, party: &Party) -> Option<Vec<u8>> {
        match self {
            Self::Ours(server) => {
                server.feed(request).ok()?;
                let _signed = sign(server, party);
                Some(server.pop())
            }
            Self::Scripted(server) => Some(server.answer(talk)),
        }
    }

    fn exported(&self, talk: &Talk) -> Option<[u8; 32]> {
        match self {
            Self::Ours(server) => exported(server),
            Self::Scripted(_) => server::exported(talk),
        }
    }
}

const EXPORTED: &str = "EXPORTER-fuzz";

fn exported(end: &Connection) -> Option<[u8; 32]> {
    let mut out = [0; 32];
    end.tls_exporter(EXPORTED.as_bytes(), None, &mut out).ok()?;
    Some(out)
}

/// Answers for a key that `end` does not have.
fn sign(end: &mut Connection, party: &Party) -> bool {
    let Some(request) = end.signature_request() else {
        return false;
    };
    let scheme = request.scheme.codepoint().to_be_bytes();
    let signature = party.key.sign(wire::Scheme(scheme), &request.message);
    end.provide_signature(signature).unwrap();
    true
}

fn record(engine: &Engine, scenario: &Scenario) -> Recording {
    Secrets::forget();
    let setup = &scenario.setup;
    let parties = setup.keys.parties();
    let client_config = setup.client(Some(&KEY_LOG));
    let server_config = setup.server(Some(&KEY_LOG)).build();
    let mut client = Connection::client(&client_config).unwrap();
    let (mut scripted, mut ours);
    let mut server = if let Exchange::Short(curve) = setup.exchange {
        assert!(
            matches!(
                &server_config,
                Err(ConfigError::NotInProfile(PolicySetting::KeyExchangeGroups(
                    _
                )))
            ),
            "a server of ours that takes {curve:?} alone"
        );
        scripted = Scripted::new(setup, curve);
        Server::Scripted(&mut scripted)
    } else {
        ours = Connection::server(server_config.as_ref().unwrap());
        Server::Ours(&mut ours)
    };
    let (mut said_client, mut said_server) = (
        Listener::to(Endpoint::Client),
        Listener::to(Endpoint::Server),
    );
    let mut talk = Talk::default();
    let mut items = Vec::new();
    let mut flight = 0;
    loop {
        straumr_fuzz_engine::turn();
        let request = client.pop();
        let heard = said_client.read(&request, &mut talk);
        if engine.role == Endpoint::Server {
            items.extend(heard.into_iter().map(|said| Item::new(flight, said)));
        }
        if request.is_empty() {
            break;
        }
        let Some(answer) = server.answer(&request, &talk, &parties.server) else {
            break;
        };
        if answer.is_empty() {
            break;
        }
        // The client logs the secrets by which it reads this, and a scripted server logs none.
        let fed = client.feed(&answer);
        let heard = said_server.read(&answer, &mut talk);
        if engine.role == Endpoint::Client {
            items.extend(heard.into_iter().map(|said| Item::new(flight, said)));
        }
        if let Err(error) = fed {
            assert!(!scenario.completes, "{error:?}");
            break;
        }
        let _signed = sign(&mut client, &parties.client);
        flight += 1;
    }
    let exported = scenario.completes.then(|| {
        let by_peer = if engine.role == Endpoint::Client {
            server.exported(&talk)
        } else {
            exported(&client)
        };
        by_peer.unwrap()
    });
    // What a connection is for, and its end.
    let last = items.last().unwrap().flight;
    let mut then = vec![(APPLICATION_DATA, b"hello".to_vec())];
    if engine.version == ProtocolVersion::TLSv1_3 {
        // One that asks for an answer.
        then.push((HANDSHAKE, wire::message(kind::KEY_UPDATE, &[1])));
        then.push((APPLICATION_DATA, b"again".to_vec()));
    }
    // A goodbye while the subject waits for its signature would end the handshake.
    if !(engine.role == Endpoint::Client && scenario.setup.client_signs_elsewhere) {
        then.push((ALERT, vec![1, 0]));
    }
    items.extend(then.into_iter().map(|said| Item::new(last, said)));
    let subject = if engine.role == Endpoint::Client {
        Subject::Client(client_config)
    } else {
        Subject::Server(server_config.unwrap())
    };
    Recording {
        subject,
        items,
        exported,
    }
}

/// What both have said that counts for the proofs.
#[derive(Default, Clone)]
struct Talk {
    suite: Option<Suite>,
    randoms: Randoms,
    /// Whether the client said it, and the message.
    said: Vec<(Endpoint, Vec<u8>)>,
}

impl Talk {
    fn say(&mut self, speaker: Endpoint, raw: Vec<u8>) {
        // A hello behind that of the server is refused, and changes nothing before that.
        if self.suite.is_none()
            && let Some(hello) = Hello::read(&raw)
        {
            if wire::MessageKind(raw[0]) == kind::CLIENT_HELLO {
                self.randoms.client = hello.random;
            } else if !hello.is_retry() {
                self.randoms.server = hello.random;
                self.suite = Suite::of(hello.suites[0]);
            }
        }
        self.said.push((speaker, raw));
    }

    // Until a suite is chosen there is no version to attribute to a peer.
    fn version(&self) -> Option<ProtocolVersion> {
        self.suite.map(|suite| suite.version)
    }

    fn is_tls13(&self) -> bool {
        self.version() == Some(ProtocolVersion::TLSv1_3)
    }

    /// The most that a record of the client or the server may have in it once it is protected,
    /// by what the other end asked for (RFC 8449). TLS 1.3 counts the type and the padding.
    fn largest(&self, speaker: Endpoint) -> usize {
        const RECORD_SIZE_LIMIT: wire::Extension = wire::Extension(28);
        let mut others = self.said.iter().rev().filter(|(by, _)| *by != speaker);
        let told = others.find_map(|(_, raw)| {
            let body = wire::extension_of(raw, RECORD_SIZE_LIMIT)?;
            Some(u16::from_be_bytes(body.try_into().ok()?))
        });
        let most = (1 << 14) + usize::from(self.is_tls13());
        told.map_or(most, |told| most.min(usize::from(told)))
    }

    /// The first `count` messages as a signature of TLS 1.2 covers them, and the hash of the
    /// transcript.
    fn transcript(&self, count: usize) -> Option<(Vec<u8>, Vec<u8>)> {
        let hash = self.suite?.hash;
        let said = self.said[..count].iter().map(|(_, raw)| &raw[..]);
        let bytes = if self.is_tls13() {
            wire::transcript13(hash, said)
        } else {
            said.filter(|raw| {
                raw.first().copied().map(wire::MessageKind) != Some(kind::HELLO_REQUEST)
            })
            .collect::<Vec<_>>()
            .concat()
        };
        let hashed = hash.of(&bytes);
        Some((bytes, hashed))
    }

    /// What the signature in a ServerKeyExchange covers.
    fn key_exchange_content(&self, parameters: &[u8]) -> Vec<u8> {
        let Randoms { client, server } = &self.randoms;
        [client, server, parameters].concat()
    }

    /// The body of the Finished of the client or the server behind `transcript`.
    fn finished(&self, speaker: Endpoint, transcript: &[u8]) -> Option<Vec<u8>> {
        let suite = self.suite?;
        if suite.version == ProtocolVersion::TLSv1_3 {
            let secret = Secrets::get(handshake_label(speaker))?;
            Some(suite.hash.finished13(&secret, transcript))
        } else {
            let master = Secrets::get(wire::MASTER)?;
            Some(suite.hash.finished12(&master, speaker, transcript))
        }
    }

    /// The key for what the client or the server says at `level`.
    fn key(&self, speaker: Endpoint, level: Level) -> Option<RecordKey> {
        let suite = self.suite?;
        let label = match level {
            Level::Plain => return None,
            _ if suite.version == ProtocolVersion::TLSv1_2 => {
                let master = Secrets::get(wire::MASTER)?;
                return Some(RecordKey::tls12(suite, &master, &self.randoms, speaker));
            }
            Level::Handshake => handshake_label(speaker),
            Level::Application => application_label(speaker),
        };
        Some(RecordKey::tls13(suite, &Secrets::get(label)?))
    }
}

fn handshake_label(speaker: Endpoint) -> &'static str {
    if speaker == Endpoint::Client {
        wire::CLIENT_HANDSHAKE
    } else {
        wire::SERVER_HANDSHAKE
    }
}

fn application_label(speaker: Endpoint) -> &'static str {
    if speaker == Endpoint::Client {
        wire::CLIENT_APPLICATION
    } else {
        wire::SERVER_APPLICATION
    }
}

/// What protects a record. TLS 1.2 has one key for all, which is the one of the handshake here.
#[derive(Clone, Copy, PartialEq, Eq, Debug, PartialOrd, Ord)]
enum Level {
    Plain,
    Handshake,
    Application,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Protection {
    At(Level),
    Foreign,
}

/// Reads all that one connection of ours says. It has to be right.
struct Listener {
    speaker: Endpoint,
    key: Option<RecordKey>,
    /// The secret of the application key.
    secret: Vec<u8>,
    messages: Messages,
    /// The application data.
    data: Vec<u8>,
}

impl Listener {
    fn to(speaker: Endpoint) -> Self {
        Self {
            speaker,
            key: None,
            secret: Vec::new(),
            messages: Messages::default(),
            data: Vec::new(),
        }
    }

    /// Each whole message of the handshake, and each record of another kind.
    fn read(&mut self, output: &[u8], talk: &mut Talk) -> Vec<(wire::ContentType, Vec<u8>)> {
        let mut out = Vec::new();
        for record in wire::records(output) {
            let plain = record.content == CHANGE_CIPHER_SPEC;
            if self.key.is_none() && record.content == APPLICATION_DATA {
                self.key = talk.key(self.speaker, Level::Handshake);
                assert!(self.key.is_some(), "data without a key");
            }
            assert_eq!(record.version[0], 3);
            let (content, body) = match &mut self.key {
                Some(key) if !plain => {
                    let tls13 = talk.is_tls13();
                    assert_eq!(record.version, [3, 3]);
                    assert!(
                        !tls13 || record.content == APPLICATION_DATA,
                        "a plain record"
                    );
                    let (content, body) =
                        key.open(&record).expect("a record under the logged secret");
                    let len = if tls13 {
                        record.body.len() - 16
                    } else {
                        body.len()
                    };
                    // An alert fits in the smallest limit there may be. And where what is refused has
                    // told a limit, nothing else is said behind that.
                    let most = if content == ALERT {
                        3
                    } else {
                        talk.largest(self.speaker)
                    };
                    assert!(len <= most, "a record that is too large");
                    (content, body)
                }
                _ => {
                    assert!(record.body.len() <= 1 << 14, "a record that is too large");
                    (record.content, record.body.to_vec())
                }
            };
            let known = CHANGE_CIPHER_SPEC..=APPLICATION_DATA;
            assert!(known.contains(&content), "a record of no kind");
            if content != HANDSHAKE {
                assert!(self.messages.is_empty(), "a message is interrupted");
                if plain {
                    assert_eq!(body, [1]);
                    if !talk.is_tls13() && talk.suite.is_some() {
                        self.key = talk.key(self.speaker, Level::Handshake);
                    }
                }
                if content == APPLICATION_DATA {
                    self.data.extend_from_slice(&body);
                }
                out.push((content, body));
                continue;
            }
            assert!(!body.is_empty(), "an empty fragment");
            self.messages.push(&body);
            while let Some(raw) = self.messages.next() {
                straumr_fuzz_engine::turn();
                self.message(&raw, talk);
                out.push((HANDSHAKE, raw));
            }
        }
        out
    }

    fn message(&mut self, raw: &[u8], talk: &mut Talk) {
        match wire::MessageKind(raw[0]) {
            kind::KEY_UPDATE => {
                assert!(matches!(raw[4..], [0 | 1]), "our own KeyUpdate");
                let suite = talk.suite.unwrap();
                self.secret = suite.hash.next_secret(&self.secret);
                self.key = Some(RecordKey::tls13(suite, &self.secret));
                return;
            }
            kind::FINISHED => {
                let (_, hashed) = talk.transcript(talk.said.len()).unwrap();
                let own = talk.finished(self.speaker, &hashed);
                assert_eq!(Some(&raw[4..]), own.as_deref(), "our own Finished");
                if talk.is_tls13() {
                    self.secret = Secrets::get(application_label(self.speaker)).unwrap();
                    self.key = talk.key(self.speaker, Level::Application);
                }
            }
            _ => {}
        }
        talk.say(self.speaker, raw.to_vec());
    }
}

/// A message of the peer as the subject had it, or a ChangeCipherSpec.
struct Heard {
    /// `None` for a ChangeCipherSpec.
    raw: Option<Vec<u8>>,
    /// Under which key its first and its last byte came.
    levels: [Level; 2],
    /// How much had been said before it.
    behind: usize,
}

impl Heard {
    fn kind(&self) -> Option<wire::MessageKind> {
        self.raw.as_ref().map(|raw| wire::MessageKind(raw[0]))
    }

    fn raw(&self) -> &[u8] {
        self.raw.as_deref().unwrap_or_default()
    }

    fn is(&self, kind: wire::MessageKind) -> bool {
        self.kind() == Some(kind)
    }
}

/// How a conversation ended for the subject.
struct End {
    error: Option<String>,
    complete: bool,
    closed: bool,
    info: String,
    data: Vec<u8>,
    /// Its first message, and then the answer to each flight.
    output: Vec<Vec<u8>>,
}

impl End {
    fn of(subject: &mut Connection, error: Option<&Error>, output: Vec<Vec<u8>>) -> Self {
        Self {
            error: error.map(|error| format!("{error:?}")),
            complete: subject.is_handshake_complete(),
            closed: subject.received_close_notify(),
            info: format!(
                "{:?} {:?} {:?}",
                subject.handshake_info(),
                subject.alpn_selected(),
                subject.peer_key_updates()
            ),
            data: subject.recv(),
            output,
        }
    }
}

/// What the subject was given in one go, and what it then did by itself.
#[derive(Default)]
struct Flight {
    bytes: Vec<u8>,
    /// How often it was asked for new keys in there.
    requests: usize,
    own: Option<(Own, usize)>,
}

/// Whether it asks for one, if it is a KeyUpdate.
fn updates_in((content, raw): &(wire::ContentType, Vec<u8>)) -> Option<bool> {
    let update = *content == HANDSHAKE && wire::MessageKind(raw[0]) == kind::KEY_UPDATE;
    update.then(|| match raw[4..] {
        [0] => false,
        [1] => true,
        _ => panic!("our own KeyUpdate"),
    })
}

/// The same for each KeyUpdate in there.
fn updates(said: &[(wire::ContentType, Vec<u8>)]) -> Vec<bool> {
    said.iter().filter_map(updates_in).collect()
}

/// Has `subject` do `what`, behind the first `said` bytes of its data.
fn perform(subject: &mut Connection, what: Own, said: usize) -> Result<(), Error> {
    match what {
        Own::Say(len) => subject.send(&own_data(said, len)),
        Own::Update => subject.request_key_update(),
    }
}

fn own_data(from: usize, len: usize) -> Vec<u8> {
    let bytes = (from..from + len).map(|at| {
        let [a, b, c, ..] = at.to_le_bytes();
        a.wrapping_mul(167) ^ b.wrapping_mul(59) ^ c
    });
    bytes.collect()
}

/// The scripted sender. Assembly precedes feed. Record keys advance only
/// for messages taken by the subject. Each update reports one request bit
/// back to the conversation, which judges the subject's replies.
struct Peer {
    speaker: Endpoint,
    /// Which level the next record of the peer has to have.
    due: Level,
    keys: [Option<RecordKey>; 2],
    /// Of the application key of the peer.
    secret: Vec<u8>,
    messages: Messages,
    /// The level at which the message that is incomplete began.
    began: Level,
    heard: Vec<Heard>,
    /// The Finished of the peer was among them.
    finished: bool,
}
impl Peer {
    fn new(speaker: Endpoint) -> Self {
        Self {
            speaker,
            due: Level::Plain,
            keys: [None, None],
            secret: Vec::new(),
            messages: Messages::default(),
            began: Level::Plain,
            heard: Vec::new(),
            finished: false,
        }
    }
    fn seal(&mut self, talk: &Talk, item: &Item, level: Protection, body: &[u8]) -> Vec<u8> {
        let (content, version) = (item.content, item.version);
        let speaker = self.speaker;
        // Whatever is asked for, a record can say how long it is.
        let padding = item.padding.min(65_000 - body.len());
        let Protection::At(level) = level else {
            // The key of an empty secret, for the suite there is.
            let suite = talk.suite;
            let suite = suite.unwrap_or_else(|| Suite::of(0x1301).unwrap());
            let mut key = if suite.version == ProtocolVersion::TLSv1_3 {
                RecordKey::tls13(suite, &[])
            } else {
                RecordKey::tls12(suite, &[], &Randoms::default(), speaker)
            };
            return key.seal(content, version, body, padding);
        };
        match self.key(talk, level) {
            Some(key) => key.seal(content, version, body, padding),
            None => wire::plain(content, version, body),
        }
    }

    /// The key of the peer for `level`, once it can be had.
    fn key(&mut self, talk: &Talk, level: Level) -> Option<&mut RecordKey> {
        if level == Level::Plain {
            return None;
        }
        let speaker = self.speaker;
        let key = &mut self.keys[usize::from(level == Level::Application)];
        if key.is_none() {
            *key = talk.key(speaker, level);
        }
        key.as_mut()
    }

    /// The first hello of a client is behind `known`, and says that early data follow. A second
    /// one ends them.
    fn offers_early_data(&self, known: usize) -> bool {
        const EARLY_DATA: wire::Extension = wire::Extension(42);
        let mut hellos = (0..).zip(&self.heard);
        let first = hellos.find(|(_, heard)| heard.is(kind::CLIENT_HELLO));
        first.is_some_and(|(at, hello)| {
            at >= known && wire::extension_of(hello.raw(), EARLY_DATA).is_some()
        })
    }

    /// Takes in what the subject is about to read. Whether it has to refuse it for its length.
    fn hear(
        &mut self,
        talk: &mut Talk,
        setup: &Setup,
        content: wire::ContentType,
        body: &[u8],
    ) -> bool {
        let mut refused = false;
        if content == CHANGE_CIPHER_SPEC && body == [1] {
            self.heard.push(Heard {
                raw: None,
                levels: [self.due; 2],
                behind: talk.said.len(),
            });
        }
        if content != HANDSHAKE {
            return false;
        }
        if self.messages.is_empty() {
            self.began = self.due;
        }
        self.messages.push(body);
        let mut answered = self.finished;
        loop {
            straumr_fuzz_engine::turn();
            if let Some((kind, len)) = self.messages.announced() {
                let raised = setup.certificate_message.unwrap_or(LONGEST);
                let longest = match kind {
                    kind::CLIENT_HELLO => LONGEST_HELLO,
                    kind::CERTIFICATE => raised.max(LONGEST),
                    _ => LONGEST,
                };
                refused |= len > longest;
            }
            let Some(raw) = self.messages.next() else {
                return refused;
            };
            if wire::MessageKind(raw[0]) == kind::CERTIFICATE {
                let certificates = wire::certificates(&raw, talk.version());
                let large = |der: &&[u8]| der.len() > LARGEST_CERTIFICATE;
                refused |= certificates.is_some_and(|list| list.iter().any(large));
            }
            self.heard.push(Heard {
                raw: Some(raw.clone()),
                levels: [self.began, self.due],
                behind: talk.said.len(),
            });
            self.began = self.due;
            if answered {
                continue;
            }
            // The subject answers these before it looks at what is behind them in the record. So
            // that is no part of the transcript that the answer goes by.
            self.finished = wire::MessageKind(raw[0]) == kind::FINISHED;
            answered = matches!(
                wire::MessageKind(raw[0]),
                kind::CLIENT_HELLO | kind::SERVER_HELLO_DONE | kind::FINISHED
            ) || Hello::read(&raw).is_some_and(|hello| hello.is_retry());
            talk.say(self.speaker, raw);
        }
    }

    /// Changes keys behind what the subject has taken, which begins at `known`.
    fn advance(&mut self, talk: &Talk, known: usize) -> Vec<bool> {
        let mut updates = Vec::new();
        let Some(suite) = talk.suite else {
            return updates;
        };
        for heard in &self.heard[known..] {
            match (heard.kind(), self.due) {
                (None, Level::Plain) if suite.version == ProtocolVersion::TLSv1_2 => {
                    self.due = Level::Handshake;
                }
                (Some(kind::FINISHED), Level::Handshake)
                    if suite.version == ProtocolVersion::TLSv1_3 =>
                {
                    self.due = Level::Application;
                    let label = application_label(self.speaker);
                    self.secret = Secrets::get(label).unwrap_or_default();
                }
                (Some(kind::KEY_UPDATE), Level::Application) => {
                    updates.push(heard.raw()[4..] == [1]);
                    self.secret = suite.hash.next_secret(&self.secret);
                    self.keys[1] = Some(RecordKey::tls13(suite, &self.secret));
                }
                _ => {}
            }
        }
        updates
    }
    fn handshake_keys(&mut self, talk: &Talk) {
        if self.due == Level::Plain
            && talk.is_tls13()
            && Secrets::get(handshake_label(self.speaker)).is_some()
        {
            self.due = Level::Handshake;
        }
    }
}

/// A subject and the peer that is made for it as they talk.
struct Conversation<'a> {
    engine: &'a Engine,
    setup: &'a Setup,
    subject: Connection,
    listener: Listener,
    talk: Talk,
    sender: Peer,
    data: Vec<u8>,
    /// See [`End`].
    output: Vec<Vec<u8>>,
    alerts: Vec<Vec<u8>>,
    /// The records of each flight, for whoever wants to say the same again.
    flights: Vec<Flight>,
    /// How much the subject has said by itself.
    said: usize,
    /// In the last of them the subject was asked for a KeyUpdate of its own.
    asked: bool,
    /// It was asked more than once in a single flight, and has sent no data since.
    repeated: bool,
    /// It was asked, and there was no KeyUpdate since that does not ask itself. One that asks is no
    /// answer.
    owes: bool,
    /// It has asked itself, and there was no KeyUpdate of the peer since.
    waits: bool,
    /// How many KeyUpdates it has sent.
    updates: u64,
    /// From this answer on the cuts can show. The subject answers all requests of one read with one
    /// KeyUpdate, and any further one with its next data (RFC 9846 section 4.7.3). So how the requests
    /// come decides whether there is an update before that data, and what follows has other keys.
    uneven: Option<usize>,
    /// How many bytes it took until the server had said a hello.
    undecided: usize,
    /// A server may pass over records that it cannot open.
    skips: bool,
    changed: bool,
    signed: bool,
    completed: bool,
    /// The scripted server exchanged the keys on this curve, and its secrets are those of the
    /// subject.
    agreed: Option<Short>,
}

impl<'a> Conversation<'a> {
    fn new(engine: &'a Engine, setup: &'a Setup, subject: &Subject, changed: bool) -> Self {
        Secrets::forget();
        let mut talk = Conversation {
            engine,
            setup,
            subject: subject.connect(),
            listener: Listener::to(engine.role),
            talk: Talk::default(),
            sender: Peer::new(engine.role.peer()),
            data: Vec::new(),
            output: vec![Vec::new()],
            alerts: Vec::new(),
            flights: Vec::new(),
            said: 0,
            asked: false,
            repeated: false,
            owes: false,
            waits: false,
            updates: 0,
            uneven: None,
            undecided: 0,
            skips: false,
            changed,
            signed: false,
            completed: false,
            agreed: None,
        };
        talk.listen();
        talk
    }

    /// The peer.
    fn peer(&self) -> Endpoint {
        self.engine.role.peer()
    }

    /// Everything in `items`, or as much as the subject takes, and why it takes no more.
    fn hold(&mut self, items: &[Item]) -> Option<Error> {
        let mut rest = items;
        while let Some(first) = rest.first() {
            straumr_fuzz_engine::turn();
            let end = rest.iter().position(|item| item.flight != first.flight);
            let (flight, behind) = rest.split_at(end.unwrap_or(rest.len()));
            self.begin_flight();
            if let Err(error) = self.flight(flight) {
                return Some(error);
            }
            let party = self.parties().of(self.engine.role);
            if sign(&mut self.subject, party) {
                self.signed = true;
                let said = self.listen();
                self.only_answers(&said);
                self.judge();
            }
            rest = behind;
        }
        None
    }

    fn parties(&self) -> &'static Parties {
        self.setup.keys.parties()
    }

    fn begin_flight(&mut self) {
        self.flights.push(Flight::default());
        self.output.push(Vec::new());
        self.asked = false;
    }

    /// The subject does something by itself, if it can by now. What the peer says next is a flight of
    /// its own then, so that whoever repeats this does the same at the same place.
    fn act(&mut self, what: Own) {
        if !self.completed {
            return;
        }
        let before = self.said;
        let done = perform(&mut self.subject, what, before);
        let tls13 = self.talk.is_tls13();
        match (what, done) {
            (Own::Say(len), Ok(())) => {
                self.said += len;
                if std::mem::take(&mut self.repeated) {
                    self.uneven.get_or_insert(self.flights.len());
                }
            }
            (Own::Update, Ok(())) => assert!(tls13, "new keys in TLS 1.2"),
            (Own::Say(_), Err(error)) => {
                // The goodbye of the peer ends both directions before TLS 1.3.
                assert_eq!(error, Error::InappropriateState);
                assert!(!tls13 && self.subject.received_close_notify());
                return;
            }
            (Own::Update, Err(error)) => {
                assert_eq!(error, Error::InappropriateState);
                assert!(!tls13, "no new keys");
                return;
            }
        }
        let flight = self.flights.last_mut().unwrap();
        flight.own = Some((what, self.said));
        let said = self.listen();
        self.is_what_was_asked(what, &said);
        // What came before was compared before.
        assert!(
            self.listener.data[before..] == own_data(before, self.said - before),
            "other data than was given to it"
        );
        assert_eq!(self.subject.sent_key_updates(), self.updates);
        self.judge();
        self.begin_flight();
    }

    /// Behind something that the peer said there is at most the answer to a request for new keys.
    fn only_answers(&mut self, said: &[(wire::ContentType, Vec<u8>)]) {
        let data = said.iter().any(|(content, _)| *content == APPLICATION_DATA);
        assert!(!data, "data that nobody gave it");
        let updates = updates(said);
        assert!(updates.iter().all(|asks| !asks), "it asks by itself");
        assert!(
            updates.len() <= usize::from(self.owes),
            "new keys for nothing"
        );
        if !updates.is_empty() {
            self.owes = false;
            self.updates += 1;
        }
    }

    /// The KeyUpdates that go with `what`. The data themselves are compared elsewhere.
    fn is_what_was_asked(&mut self, what: Own, said: &[(wire::ContentType, Vec<u8>)]) {
        let updates = updates(said);
        self.updates += u64::try_from(updates.len()).unwrap();
        match what {
            Own::Update => {
                assert_eq!(updates, [!self.waits], "one, which asks if it may");
                // One that does not ask is an answer as well.
                self.owes &= !self.waits;
                self.waits = true;
            }
            // Also without data, since that is an empty record.
            Own::Say(_) => {
                let data = said.iter().any(|(content, _)| *content == APPLICATION_DATA);
                assert!(data, "a write without a record");
                for item in said {
                    match updates_in(item) {
                        Some(asks) => {
                            assert!(!asks, "it asks by itself");
                            assert!(self.owes, "new keys for nothing");
                            self.owes = false;
                        }
                        None => assert!(!self.owes, "data before the answer"),
                    }
                }
            }
        }
    }

    fn flight(&mut self, items: &[Item]) -> Result<(), Error> {
        let mut rest = items;
        while let Some((first, mut behind)) = rest.split_first() {
            straumr_fuzz_engine::turn();
            let mut messages = vec![self.render(&self.talk, first)];
            let mut joined = first.joined;
            let mut own = first.own.clone();
            // As if the messages before were said already.
            let mut talk = None;
            while joined
                && messages.len() < JOINED
                && first.content == HANDSHAKE
                && let Some((next, after)) = behind.split_first()
                && next.content == HANDSHAKE
            {
                straumr_fuzz_engine::turn();
                let last = messages.last().unwrap();
                // Behind these TLS 1.3 has other keys, and so another record.
                let ends = matches!(
                    last.first().copied().map(wire::MessageKind),
                    Some(
                        kind::CLIENT_HELLO | kind::SERVER_HELLO | kind::FINISHED | kind::KEY_UPDATE
                    )
                );
                self.changed |= self.engine.version == ProtocolVersion::TLSv1_3 && ends;
                let talk = talk.get_or_insert_with(|| self.talk.clone());
                talk.say(self.peer(), last.clone());
                messages.push(self.render(talk, next));
                joined = next.joined;
                own.extend_from_slice(&next.own);
                behind = after;
            }
            self.send(first, &messages.concat())?;
            for what in own {
                self.act(what);
            }
            rest = behind;
        }
        Ok(())
    }

    /// The bytes of `item`, which comes right behind `talk`.
    fn render(&self, talk: &Talk, item: &Item) -> Vec<u8> {
        let handshake = item.content == HANDSHAKE;
        let mut raw = item.raw.clone();
        for patch in &item.patches[0] {
            patch.apply(handshake, &mut raw);
        }
        if handshake
            && item.proof != Proof::Recorded
            && let Some(proven) = self.prove(talk, &raw, item.proof == Proof::Wrong)
        {
            raw = proven;
        }
        for patch in &item.patches[1] {
            patch.apply(handshake, &mut raw);
        }
        raw
    }

    /// `raw` with a new signature or a new sum of what was said, if it is a message with one,
    /// there is enough to make it from, and the signature that it has is not right as it is.
    fn prove(&self, talk: &Talk, raw: &[u8], wrong: bool) -> Option<Vec<u8>> {
        let speaker = self.peer();
        let body = raw.get(4..)?;
        // Only the key changes. CertificateVerify still names the speaker.
        let signer = if wrong { speaker.peer() } else { speaker };
        let key = &self.parties().of(signer).key;
        let body = match wire::MessageKind(raw[0]) {
            kind::FINISHED => {
                let (_, hashed) = talk.transcript(talk.said.len())?;
                talk.finished(signer, &hashed)?
            }
            kind::CERTIFICATE_VERIFY => {
                let (bytes, hashed) = talk.transcript(talk.said.len())?;
                let content = if talk.is_tls13() {
                    wire::verify_content(speaker, &hashed)
                } else {
                    bytes
                };
                // One with a salt is another each time, and then so is all that comes behind it.
                if !wrong && wire::is_signed(body, key, talk.version(), &content) {
                    return None;
                }
                wire::signed(wire::Scheme(*body.first_chunk()?), key, &content)
            }
            kind::SERVER_KEY_EXCHANGE => {
                let (parameters, signature) = wire::key_exchange_parts(body)?;
                let scheme = *signature.first_chunk()?;
                let content = talk.key_exchange_content(parameters);
                if !wrong
                    && wire::is_signed(signature, key, Some(ProtocolVersion::TLSv1_2), &content)
                {
                    return None;
                }
                [
                    parameters,
                    &wire::signed(wire::Scheme(scheme), key, &content),
                ]
                .concat()
            }
            _ => return None,
        };
        Some(wire::message(wire::MessageKind(raw[0]), &body))
    }

    /// `body` in as many records as `item` wants.
    fn send(&mut self, item: &Item, body: &[u8]) -> Result<(), Error> {
        let level =
            item.protection
                .unwrap_or(Protection::At(if item.content == CHANGE_CIPHER_SPEC {
                    Level::Plain
                } else {
                    self.sender.due
                }));
        let tls13 = self.talk.is_tls13();
        let (mut fits, mut padding) = (1 << 14, 0);
        if level != Protection::At(Level::Plain) {
            let limit = self.setup.record_size_limit.map(usize::from);
            // The limit of TLS 1.3 counts the type as well.
            fits = limit.map_or(fits, |limit| fits.min(limit - usize::from(tls13)));
            padding = if tls13 { item.padding } else { 0 };
        }
        // Enough records for anything, and not more than can be said in a moment.
        let fragment = item.fragment.unwrap_or(fits).min(60_000);
        let fragment = fragment.max(body.len() / 2000).max(1);
        let single = item.content == CHANGE_CIPHER_SPEC;
        self.changed |= !single && body.len().min(fragment) + padding > fits;
        if body.is_empty() || single {
            return self.record(item, level, &body[..body.len().min(60_000)]);
        }
        for piece in body.chunks(fragment) {
            self.record(item, level, piece)?;
        }
        Ok(())
    }

    /// One record to the subject, and what comes of it.
    fn record(&mut self, item: &Item, level: Protection, body: &[u8]) -> Result<(), Error> {
        // TLS 1.2 has one key for both.
        let level = match level {
            Protection::At(Level::Application) if !self.talk.is_tls13() => {
                Protection::At(Level::Handshake)
            }
            level => level,
        };
        // Without a key it goes as it is.
        let missing = matches!(level, Protection::At(l) if l != Level::Plain && self.sender.key(&self.talk,l).is_none());
        let level = if missing {
            Protection::At(Level::Plain)
        } else {
            level
        };
        let usual = if item.content == CHANGE_CIPHER_SPEC {
            Level::Plain
        } else {
            self.sender.due
        };
        self.changed |= level != Protection::At(usual);
        let sealed = self.sender.seal(&self.talk, item, level, body);
        if self
            .flights
            .iter()
            .map(|flight| flight.bytes.len())
            .sum::<usize>()
            + sealed.len()
            > MOST
        {
            // It is left out. If there are more behind it, they come under a number that is wrong.
            self.changed = true;
            return Ok(());
        }
        let outer = &wire::records(&sealed)[0];
        let tls13 = self.talk.is_tls13();
        let opens = self.sender.due != Level::Plain && level == Protection::At(self.sender.due);
        // What the subject gets to see. Before it has a key it takes every record as it is.
        let visible = if self.sender.due == Level::Plain {
            Some((outer.content, outer.body))
        } else if opens && tls13 {
            Some(wire::inner(item.content, body))
        } else if opens {
            Some((item.content, body))
        } else if level == Protection::At(Level::Plain)
            && (outer.content == CHANGE_CIPHER_SPEC || tls13 && outer.content == ALERT)
        {
            Some((outer.content, outer.body))
        } else {
            None
        };
        let closed = self.subject.received_close_notify();
        let known = self.sender.heard.len();
        if !self
            .sender
            .heard
            .iter()
            .any(|heard| heard.is(kind::SERVER_HELLO))
        {
            self.undecided += sealed.len();
        }
        let mut refused = false;
        if !closed && let Some((content, body)) = visible {
            refused = self.sender.hear(&mut self.talk, self.setup, content, body);
            // TLS 1.3 never protects a ChangeCipherSpec.
            refused |= !(CHANGE_CIPHER_SPEC..=APPLICATION_DATA).contains(&content)
                || opens && tls13 && content == CHANGE_CIPHER_SPEC;
        }
        let unopened = match visible {
            None => true,
            Some((content, _)) => content == APPLICATION_DATA && self.sender.due == Level::Plain,
        };

        let outer_content = outer.content;
        let flight = self.flights.last_mut().unwrap();
        flight.bytes.extend_from_slice(&sealed);
        let fed = self.subject.feed(&sealed);

        if fed.is_ok() && !closed {
            assert!(!refused, "what has to be refused is taken");
            assert!(
                !unopened || self.skips && outer_content == APPLICATION_DATA,
                "a record that cannot be opened is taken"
            );
        }
        if fed.is_ok()
            && !closed
            && let Some((content, body)) = visible
        {
            if content == APPLICATION_DATA && self.sender.due != Level::Plain {
                self.data.extend_from_slice(body);
            }
            if opens || self.sender.due == Level::Plain && content == HANDSHAKE {
                self.skips = self.sender.offers_early_data(known);
            }
            for requested in self.sender.advance(&self.talk, known) {
                self.waits = false;
                if requested {
                    self.asked = true;
                    self.owes = true;
                    let flight = self.flights.last_mut().unwrap();
                    flight.requests += 1;
                    self.repeated |= flight.requests > 1;
                }
            }
        }
        self.output(fed.as_ref().err());
        self.judge();
        self.sender.handshake_keys(&self.talk);
        if let Err(error) = &fed {
            self.is_over(error);
        }
        fed.map(drop)
    }

    /// Reads what the subject says now.
    fn listen(&mut self) -> Vec<(wire::ContentType, Vec<u8>)> {
        let output = self.subject.pop();
        self.output.last_mut().unwrap().extend_from_slice(&output);
        let said = self.listener.read(&output, &mut self.talk);
        for (content, body) in &said {
            match *content {
                ALERT => self.alerts.push(body.clone()),
                APPLICATION_DATA => assert!(self.completed, "the subject says something too early"),
                HANDSHAKE => {
                    // Whatever a client says behind its hellos is for a server that it knows.
                    if self.engine.role == Endpoint::Client
                        && wire::MessageKind(body[0]) != kind::CLIENT_HELLO
                    {
                        self.server_is_known();
                    }
                }
                _ => {}
            }
        }
        said
    }

    fn output(&mut self, error: Option<&Error>) {
        let before = self.alerts.len();
        let said = self.listen();
        self.only_answers(&said);
        // TLS 1.2 declines to renegotiate, once. That can be in one read with what is refused.
        let declined = |alert: &Vec<u8>| *alert == [1, 100] && !self.talk.is_tls13();
        let mut warnings = &self.alerts[before..];
        assert!(self.alerts.iter().filter(|alert| declined(alert)).count() <= 1);
        match error {
            Some(error) if error.peer_alert().is_some() => {
                assert!(said.is_empty(), "an alert is answered");
            }
            Some(error) => {
                let (content, alert) = said.last().expect("a failure without an alert");
                assert_eq!(*content, ALERT, "something is behind the alert");
                assert_eq!(alert[0], 2, "the alert is a warning");
                warnings = &warnings[..warnings.len() - 1];
                let expected = match error {
                    Error::Protocol(fault) => Some(fault.alert().as_u8()),
                    Error::BadRecordMac => Some(20),
                    Error::FinishedInvalid | Error::PeerSignatureInvalid(_) => Some(51),
                    Error::UnsupportedVersion(_) => Some(70),
                    Error::NothingInCommon(_) => Some(40),
                    Error::Internal(_) => panic!("{error:?}"),
                    _ => None,
                };
                if let Some(expected) = expected {
                    assert_eq!(alert[1], expected, "{error:?}");
                }
            }
            None => {}
        }
        assert!(warnings.iter().all(declined), "an alert too many");
    }
}

mod judge;

/// The same bytes to another subject, in the pieces that `cut` gives.
fn again(
    engine: &Engine,
    setup: &Setup,
    subject: &Subject,
    flights: &[Flight],
    mut cut: impl FnMut(usize) -> usize,
) -> End {
    Secrets::forget();
    let mut subject = subject.connect();
    let mut output = vec![subject.pop()];
    for flight in flights {
        let mut rest = &flight.bytes[..];
        let mut answer = Vec::new();
        while !rest.is_empty() {
            straumr_fuzz_engine::turn();
            let (piece, behind) = rest.split_at(cut(rest.len()).clamp(1, rest.len()));
            if let Err(error) = subject.feed(piece) {
                subject.pop_into(&mut answer);
                output.push(answer);
                return End::of(&mut subject, Some(&error), output);
            }
            rest = behind;
        }
        let _signed = sign(&mut subject, setup.keys.parties().of(engine.role));
        if let Some((what, said)) = flight.own {
            let before = match what {
                Own::Say(len) => said - len,
                Own::Update => said,
            };
            perform(&mut subject, what, before).unwrap();
        }
        subject.pop_into(&mut answer);
        output.push(answer);
    }
    End::of(&mut subject, None, output)
}

/// The scenario, the pieces for the last run, a seed for these, and then the changes.
fn parts(data: &[u8]) -> ([u8; 4], &[Change]) {
    let mut head = [0; 4];
    for (to, from) in head.iter_mut().zip(data) {
        *to = *from;
    }
    let (changes, _) = data.get(4..).unwrap_or_default().as_chunks();
    (head, &changes[..changes.len().min(64)])
}

fn run(engine: &Engine, data: &[u8], marks: &mut Marks) {
    let ([scenario, pieces, seed @ ..], changes) = parts(data);
    let scenario = usize::from(scenario) % engine.scenarios.len();
    let recording = engine.recording(scenario);
    let scenario = &engine.scenarios[scenario];
    let mut script = Script::new(&recording.items, scenario.setup.keys.parties());
    for change in changes {
        script.apply(engine.version, change);
    }

    let subject = &recording.subject;
    let changed = script.is_changed(&recording.items, engine.version);
    let mut talk = Conversation::new(engine, &scenario.setup, subject, changed);
    let error = talk.hold(&script.items);
    let output = std::mem::take(&mut talk.output);
    let first = End::of(&mut talk.subject, error.as_ref(), output);

    let expected = if first.complete { &talk.data[..] } else { &[] };
    assert_eq!(first.data, expected, "other data than was sent");
    if !talk.changed {
        assert_eq!(first.complete, scenario.completes, "{:?}", first.error);
        assert_eq!(first.error.is_none(), scenario.completes);
        assert_eq!(exported(&talk.subject), recording.exported);
    }

    // A client of both versions keeps what comes before the hello of the server, and only so much
    // of it that a read brings without the end of that.
    let spans = engine.role == Endpoint::Client && scenario.setup.client_versions.len() > 1;
    if !(spans && talk.undecided > VERSION_SELECTION) {
        let whole = again(engine, &scenario.setup, subject, &talk.flights, |left| left);
        // The answer to a KeyUpdate comes at the end of a read, and a failure comes before that.
        // An alert of the peer drops the answers that nobody has taken yet.
        let loose =
            error.is_some() && talk.asked || error.as_ref().and_then(Error::peer_alert).is_some();
        same(&first, &whole, loose, &talk);
        let most = [1, 3, 7, 40, 300, 3000, 20_000, 70_000][usize::from(pieces) % 8];
        let mut rng = Rng::from_seed(u64::from(u16::from_le_bytes(seed)));
        let pieces = again(engine, &scenario.setup, subject, &talk.flights, |left| {
            // Not more than a few thousand of them.
            1 + rng.below(most.max(left / 1000))
        });
        same(&first, &pieces, loose, &talk);
    }
    reached(&talk, &first, error.as_ref(), marks);
}

/// Two subjects that were told the same came to the same end. The answer to the last flight can
/// differ if `loose`. From [`uneven`](Conversation::uneven) on they are under other keys, and what is in
/// them is the same but for the answers to requests for new keys.
fn same(first: &End, other: &End, loose: bool, talk: &Conversation<'_>) {
    assert_eq!(first.error, other.error, "the cuts make a difference");
    assert_eq!(first.complete, other.complete);
    assert_eq!(first.closed, other.closed);
    assert_eq!(first.info, other.info);
    assert!(first.data == other.data, "other data");
    assert_eq!(first.output.len(), other.output.len());
    let compared = first.output.len() - usize::from(loose);
    let (first, other) = (&first.output[..compared], &other.output[..compared]);
    let even = talk.uneven.map_or(compared, |uneven| compared.min(uneven));
    assert!(first[..even] == other[..even], "other answers");
    if even == compared {
        return;
    }
    let suite = talk.talk.suite.unwrap();
    let [first, other] = [first, other].map(|output| contents(suite, talk.engine.role, output));
    // The first message of the subject is behind no flight.
    let mut debts = [Debt::default(), Debt::default()];
    for (at, flight) in (1..compared).zip(&talk.flights) {
        let first = but_answers(flight, &first[at], &mut debts[0]);
        let other = but_answers(flight, &other[at], &mut debts[1]);
        assert!(first == other, "other answers under other keys");
    }
}

/// What a subject still has to say to requests for new keys, as far as its answers tell.
#[derive(Default)]
struct Debt {
    /// There was none since the last request.
    owes: bool,
    /// So many can still come. One can answer several requests, and that does not show.
    left: usize,
}

/// What was said behind `flight` without the answers to requests for new keys, whose number can depend
/// on the cuts. There are no more of them than requests, and one that is owed comes before any data. The
/// KeyUpdate that the subject was told to send is no such answer, and stays.
fn but_answers(
    flight: &Flight,
    said: &[(wire::ContentType, Vec<u8>)],
    debt: &mut Debt,
) -> Vec<(wire::ContentType, Vec<u8>)> {
    debt.left += flight.requests;
    debt.owes |= flight.requests > 0;
    let told = matches!(flight.own, Some((Own::Update, _)));
    let told = said
        .iter()
        .rposition(|item| updates_in(item).is_some())
        .filter(|_| told);
    let mut kept: Vec<(wire::ContentType, Vec<u8>)> = Vec::new();
    for (at, item) in said.iter().enumerate() {
        if updates_in(item) == Some(false) {
            debt.owes = false;
            if told != Some(at) {
                assert!(debt.left > 0, "new keys for nothing");
                debt.left -= 1;
                continue;
            }
            debt.left = 0;
        }
        if item.0 == APPLICATION_DATA {
            assert!(!debt.owes, "data before the answer");
            debt.left = 0;
            // Only an answer can have cut them.
            if let Some((APPLICATION_DATA, data)) = kept.last_mut() {
                data.extend_from_slice(&item.1);
                continue;
            }
        }
        kept.push(item.clone());
    }
    if let Some((Own::Say(_), _)) = flight.own {
        let data = kept.iter().any(|(content, _)| *content == APPLICATION_DATA);
        assert!(data, "a write without a record");
    }
    kept
}

/// Comparison reads the other cut independently of the assertions
/// that the live listener makes as it consumes the original flight.
/// What one end says in TLS 1.3, flight by flight, by the secrets that were logged and its own
/// KeyUpdates: each message, and data that follow each other as one.
fn contents(
    suite: Suite,
    speaker: Endpoint,
    output: &[Vec<u8>],
) -> Vec<Vec<(wire::ContentType, Vec<u8>)>> {
    let talk = Talk {
        suite: Some(suite),
        ..Talk::default()
    };
    let (mut key, mut secret) = (None, Vec::new());
    let mut messages = Messages::default();
    let mut flights = Vec::new();
    for flight in output {
        let mut said: Vec<(wire::ContentType, Vec<u8>)> = Vec::new();
        for record in wire::records(flight) {
            if key.is_none() && record.content == APPLICATION_DATA {
                key = talk.key(speaker, Level::Handshake);
            }
            let sealed = record.content == APPLICATION_DATA;
            let (content, body) = match &mut key {
                Some(key) if sealed => key.open(&record).expect("a record under its keys"),
                _ => (record.content, record.body.to_vec()),
            };
            if content != HANDSHAKE {
                match said.last_mut() {
                    Some((APPLICATION_DATA, data)) if content == APPLICATION_DATA => {
                        data.extend(body);
                    }
                    _ => said.push((content, body)),
                }
                continue;
            }
            messages.push(&body);
            while let Some(raw) = messages.next() {
                straumr_fuzz_engine::turn();
                match wire::MessageKind(raw[0]) {
                    kind::FINISHED => {
                        secret = Secrets::get(application_label(speaker)).unwrap();
                        key = Some(RecordKey::tls13(suite, &secret));
                    }
                    kind::KEY_UPDATE => {
                        secret = suite.hash.next_secret(&secret);
                        key = Some(RecordKey::tls13(suite, &secret));
                    }
                    _ => {}
                }
                said.push((HANDSHAKE, raw));
            }
        }
        flights.push(said);
    }
    flights
}

fn reached(talk: &Conversation<'_>, end: &End, error: Option<&Error>, marks: &mut Marks) {
    if end.complete {
        marks.reached("complete");
        if !end.data.is_empty() {
            marks.reached("data");
        }
        if talk.changed && error.is_none() {
            marks.reached("changed");
        }
        let verify = |(client, raw): &(Endpoint, Vec<u8>)| {
            *client == Endpoint::Client && wire::MessageKind(raw[0]) == kind::CERTIFICATE_VERIFY
        };
        if talk.talk.said.iter().any(verify) {
            marks.reached("mutual");
        }
        match talk.setup.keys {
            Keys::P256 => {}
            Keys::Rsa => marks.reached("RSA"),
            Keys::MlDsa => marks.reached("ML-DSA"),
        }
        match talk.agreed {
            None => {}
            Some(Short::X25519) => marks.reached("X25519"),
            Some(Short::P256) => marks.reached("P-256"),
        }
        if talk.staple().is_some() {
            marks.reached("stapled");
        }
        if !talk.listener.data.is_empty() {
            marks.reached("own data");
        }
        if talk
            .flights
            .iter()
            .any(|flight| matches!(flight.own, Some((Own::Update, _))))
        {
            marks.reached("own keys");
        }
        if talk.engine.version == ProtocolVersion::TLSv1_3 {
            if let Exchange::X25519MlKem768 | Exchange::Secp384r1MlKem1024 = talk.setup.exchange {
                marks.reached("hybrid");
            }
            if talk.retried() {
                marks.reached("retry");
            }
            if talk.signed {
                marks.reached("signer");
            }
            if talk.subject.peer_key_updates() > 0 {
                marks.reached("key update");
            }
        }
    }
    if talk.alerts.first().is_some_and(|alert| *alert == [1, 100]) {
        marks.reached("declined");
    }
    marks.reached(match error {
        None => return,
        Some(Error::FinishedInvalid) => "wrong Finished",
        Some(Error::PeerSignatureInvalid(_)) => "wrong signature",
        Some(Error::Certificate(_)) => "wrong certificate",
        Some(Error::CertificateRequired) => "no certificate",
        Some(Error::Protocol(ProtocolFault::OutOfTurn(..))) => "wrong turn",
        Some(Error::Protocol(_)) => "broken rule",
        Some(Error::Limit(_)) => "limit",
        Some(Error::BadRecordMac) => "wrong key",
        Some(error) if error.peer_alert().is_some() => "alert",
        Some(_) => "refused",
    });
}

/// Works on whole changes, since single bytes hardly ever leave the ones behind them as they were.
fn mutate(input: &mut Vec<u8>, other: &[u8], rng: &mut Rng) {
    let (mut head, changes) = parts(input);
    let mut changes = changes.to_vec();
    let (_, others) = parts(other);
    for _ in 0..1 + rng.below(3) {
        let at = rng.below(changes.len() + 1);
        match rng.below(8) {
            0 => head[rng.below(4)] = rng.byte(),
            1 if at < changes.len() => drop(changes.remove(at)),
            2 if at < changes.len() => changes.insert(at, changes[at]),
            3 if !others.is_empty() => changes.insert(at, others[rng.below(others.len())]),
            4 | 5 if at < changes.len() => {
                let mut bytes = changes[at].to_vec();
                edit(&mut bytes, &[], &[], rng);
                bytes.resize(8, 0);
                changes[at].copy_from_slice(&bytes);
            }
            _ => {
                let mut change = [0; 8].map(|_: u8| rng.byte());
                // Small places and small numbers are where most of the structure is.
                if rng.below(2) == 0 {
                    change[3] = 0;
                }
                change[0] %= change::KINDS;
                changes.insert(at, change);
            }
        }
    }
    *input = [&head[..], changes.as_flattened()].concat();
}

mod seeds;
use seeds::seeds;
