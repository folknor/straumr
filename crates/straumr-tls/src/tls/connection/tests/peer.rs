//! A real connection whose outgoing records a test can see, drop, hold back and add to.
//!
//! Nothing in the engines misbehaves for a test. What a peer should not do is done here to what
//! it sent, with the secrets that it told its key log. There are two positions in the stream.
//! The `own` one is that of the connection, which goes on with each record that it makes. The
//! `told` one is that of whoever listens, which goes on with each record that is forwarded or
//! forged. As long as both are the same, a record that is forwarded is the one that was sent,
//! byte for byte.
//!
//! Two records can then have the same key and number. That is for keys that only tests have,
//! and says nothing about the nonces of the engines.
use super::pair::{Endpoint, obey};
use crate::tls::codec::Randoms;
use crate::tls::codec::{self, hs_type};
use crate::tls::crypto::MasterSecret;
use crate::tls::crypto::aead12::{RecordCrypter12, Slot};
use crate::tls::crypto::prf::finished_verify_data;
use crate::tls::crypto::{Opener, RecordCrypter, Sealer, TrafficSecret, TranscriptHash};
use crate::tls::{
    ClientTargetBuilder, Connection, ContentType, Error, KeyLog, KeyLogRecord, ProtocolVersion,
    Role, ServerConfigBuilder, Step,
};
use alloc::sync::Arc;
use alloc::vec::Vec;
use straumr_base::entropy::EntropySource;
use straumr_base::wipe::Zeroizing;

/// The same bytes in every run for the same seed.
pub(crate) fn seeded(seed: &[u8]) -> Arc<dyn EntropySource> {
    use straumr_crypto::rng::RngCore;
    let drbg = std::sync::Mutex::new(crate::test_util::drbg(seed, b"peer"));
    straumr_base::entropy::entropy_source(move |dest| {
        let mut drbg = drbg.lock().unwrap();
        drbg.try_fill_bytes(dest).unwrap();
        Ok(())
    })
}

/// What an end told its key log.
#[derive(Default)]
pub(crate) struct Secrets(std::sync::Mutex<Vec<Line>>);

/// The label, the random of the client, and the secret.
type Line = (&'static str, [u8; 32], Vec<u8>);

impl KeyLog for Secrets {
    fn log(&self, record: KeyLogRecord<'_>) {
        let random = *record.client_random();
        let line = (record.label(), random, record.secret().to_vec());
        self.0.lock().unwrap().push(line);
    }
}

impl Secrets {
    /// The random of the client, and the secret.
    fn find(&self, label: &str) -> Option<([u8; 32], Vec<u8>)> {
        let lines = self.0.lock().unwrap();
        let line = lines.iter().find(|line| line.0 == label)?;
        Some((line.1, line.2.clone()))
    }
    #[track_caller]
    pub(crate) fn get(&self, label: &str) -> ([u8; 32], Vec<u8>) {
        self.find(label)
            .unwrap_or_else(|| panic!("no {label} was logged"))
    }
}

/// One record that an end sent, opened.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Sent {
    pub(crate) kind: ContentType,
    pub(crate) content: Vec<u8>,
    pub(crate) protected: bool,
}

enum Keys<D> {
    Plain,
    Tls12(RecordCrypter12<D>),
    Tls13(TrafficSecret, RecordCrypter<D>),
}

/// Where somebody is in the records of one end.
struct Position<D> {
    keys: Keys<D>,
    /// The beginning of a handshake message.
    begun: Vec<u8>,
}

/// What both positions take their keys from.
struct Source {
    role: Role,
    secrets: Arc<Secrets>,
    server_random: Option<[u8; 32]>,
}

impl Source {
    fn traffic(&self, conn: &Connection, [client, server]: [&str; 2]) -> TrafficSecret {
        let suite = conn.negotiated_cipher_suite().unwrap();
        let label = if self.role == Role::Client {
            client
        } else {
            server
        };
        let (_, secret) = self.secrets.get(label);
        let aead = suite.params().aead;
        match secret.len() {
            32 => TrafficSecret::of(aead, Zeroizing::new(<[u8; 32]>::try_from(secret).unwrap())),
            _ => TrafficSecret::of(aead, Zeroizing::new(<[u8; 48]>::try_from(secret).unwrap())),
        }
    }
    fn handshake<D>(&self, conn: &Connection) -> Keys<D> {
        let labels = [
            "CLIENT_HANDSHAKE_TRAFFIC_SECRET",
            "SERVER_HANDSHAKE_TRAFFIC_SECRET",
        ];
        Keys::tls13(self.traffic(conn, labels))
    }
    fn application<D>(&self, conn: &Connection) -> Keys<D> {
        Keys::tls13(self.traffic(conn, ["CLIENT_TRAFFIC_SECRET_0", "SERVER_TRAFFIC_SECRET_0"]))
    }
    fn tls12<D>(&self, conn: &Connection) -> Keys<D> {
        let (random, master) = self.secrets.get("CLIENT_RANDOM");
        let suite = conn.negotiated_cipher_suite().unwrap().params();
        let pair = RecordCrypter12::derive_pair(
            suite.hash,
            suite.aead,
            &MasterSecret::from(<[u8; 48]>::try_from(master).unwrap()),
            Randoms {
                client: &codec::ClientRandom(random),
                server: &codec::ServerRandom(self.server_random.expect("a ServerHello")),
            },
        );
        Keys::Tls12(
            match self.role {
                Role::Client => *pair.client,
                Role::Server => *pair.server,
            }
            .into_direction(),
        )
    }
}

impl<D> Keys<D> {
    fn tls13(secret: TrafficSecret) -> Self {
        let crypter = RecordCrypter::new(&secret);
        Self::Tls13(secret, crypter)
    }
    /// What a KeyUpdate leads to.
    fn step(&mut self) {
        let Self::Tls13(secret, _) = self else {
            panic!("only TLS 1.3 has key updates");
        };
        *self = Self::tls13(secret.next());
    }
}
impl Keys<Opener> {
    fn open(&mut self, record: &codec::ParsedRecord<'_>) -> Sent {
        let mut content = record.fragment.to_vec();
        let (kind, protected) = match self {
            Self::Tls13(_, crypter) if record.content_type == ContentType::ApplicationData => {
                let opened = crypter.decrypt_in_place(&record.header, &mut content);
                let (kind, len) = opened.expect("a record of this end");
                content.truncate(len);
                (kind, true)
            }
            Self::Tls12(crypter) => {
                let opened = crypter.decrypt_in_place(&record.header, &mut content);
                let (kind, range) = opened.expect("a record of this end");
                content = content[range].to_vec();
                (kind, true)
            }
            _ => (record.content_type, false),
        };
        Sent {
            kind,
            content,
            protected,
        }
    }
}
impl Keys<Sealer> {
    fn seal(&mut self, kind: ContentType, content: &[u8], out: &mut Vec<u8>) {
        match self {
            Self::Plain => plain(kind, content, out),
            Self::Tls12(crypter) => crypter
                .encrypt_into(kind, content, Slot::Closing, out)
                .unwrap(),
            Self::Tls13(_, crypter) => crypter.encrypt_into(kind, content, out).unwrap(),
        }
    }
}

/// A record in the clear.
pub(crate) fn plain(kind: ContentType, content: &[u8], out: &mut Vec<u8>) {
    codec::write_record(out, kind, ProtocolVersion::TLSv1_2, content).unwrap();
}

/// The same alone.
pub(crate) fn record(kind: ContentType, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    plain(kind, content, &mut out);
    out
}

/// The records in `wire`, all of which are whole.
pub(crate) fn records(wire: &[u8]) -> Vec<&[u8]> {
    let (mut rest, mut out) = (wire, Vec::new());
    while !rest.is_empty() {
        let record = codec::read_record(rest).unwrap().expect("a whole record");
        let (first, behind) = rest.split_at(record.len);
        out.push(first);
        rest = behind;
    }
    out
}

/// Takes the first handshake message off `begun`, if it is all there.
pub(crate) fn message(begun: &mut Vec<u8>) -> Option<Vec<u8>> {
    let header = begun.first_chunk::<4>()?;
    let len = u32::from_be_bytes([0, header[1], header[2], header[3]]);
    let len = 4 + usize::try_from(len).unwrap();
    (begun.len() >= len).then(|| begun.drain(..len).collect())
}

impl<D> Position<D> {
    fn new() -> Self {
        Self {
            keys: Keys::Plain,
            begun: Vec::new(),
        }
    }

    /// What a record of its own means for the keys of the next.
    fn follow(&mut self, sent: &Sent, conn: &Connection, source: &Source) {
        let old = conn.negotiated_version() == Some(ProtocolVersion::TLSv1_2);
        match sent.kind {
            ContentType::ChangeCipherSpec if old => self.keys = source.tls12(conn),
            ContentType::Handshake => self.begun.extend_from_slice(&sent.content),
            _ => {}
        }
        while let Some(message) = message(&mut self.begun) {
            if old {
                continue;
            }
            match message[0] {
                hs_type::SERVER_HELLO if message[6..38] != codec::HRR_RANDOM.0 => {
                    self.keys = source.handshake(conn);
                }
                hs_type::FINISHED => self.keys = source.application(conn),
                hs_type::KEY_UPDATE => self.keys.step(),
                _ => {}
            }
        }
    }
}

pub(crate) struct Peer {
    conn: Connection,
    source: Source,
    own: Position<Opener>,
    told: Position<Sealer>,
    /// What goes out next.
    out: Vec<u8>,
    /// In the clear from the other end, as far as its hello.
    heard: Vec<u8>,
}

impl core::ops::Deref for Peer {
    type Target = Connection;
    fn deref(&self) -> &Connection {
        &self.conn
    }
}
impl core::ops::DerefMut for Peer {
    fn deref_mut(&mut self) -> &mut Connection {
        &mut self.conn
    }
}

impl Peer {
    pub(crate) fn client(config: ClientTargetBuilder) -> Self {
        let secrets = Arc::new(Secrets::default());
        let log = Arc::<Secrets>::clone(&secrets);
        let config = config.rng(seeded(b"client")).key_log(log).build().unwrap();
        Self::over(Connection::client(&config).unwrap(), Role::Client, secrets)
    }

    pub(crate) fn server(config: ServerConfigBuilder) -> Self {
        let secrets = Arc::new(Secrets::default());
        let log = Arc::<Secrets>::clone(&secrets);
        let config = config.rng(seeded(b"server")).key_log(log).build().unwrap();
        Self::over(Connection::server(&config), Role::Server, secrets)
    }

    fn over(conn: Connection, role: Role, secrets: Arc<Secrets>) -> Self {
        let source = Source {
            role,
            secrets,
            server_random: None,
        };
        Self {
            conn,
            source,
            own: Position::new(),
            told: Position::new(),
            out: Vec::new(),
            heard: Vec::new(),
        }
    }

    /// TLS 1.2 has its keys from the randoms of both hellos.
    fn note_server_random(&mut self, records: &[u8]) {
        let mut rest = records;
        while self.source.server_random.is_none()
            && let Ok(Some(record)) = codec::read_record(rest)
            && record.content_type == ContentType::Handshake
        {
            self.heard.extend_from_slice(record.fragment);
            rest = &rest[record.len..];
            while let Some(message) = message(&mut self.heard) {
                // One that was forged may have none.
                if message[0] == hs_type::SERVER_HELLO
                    && let Some(random) = message.get(6..38)
                {
                    self.source.server_random = Some(random.try_into().unwrap());
                }
            }
        }
    }

    pub(crate) fn feed(&mut self, wire: &[u8]) -> Result<(), Error> {
        if self.source.role == Role::Client {
            self.note_server_random(wire);
        }
        self.conn.feed(wire).map(drop)
    }

    /// Whether it has ended, so that it takes nothing any more.
    pub(crate) fn ended(&mut self) -> bool {
        self.conn.feed(&[]) == Err(Error::InappropriateState)
    }

    fn open(&mut self, wire: &[u8]) -> Vec<Sent> {
        if self.source.role == Role::Server {
            self.note_server_random(wire);
        }
        let mut all = Vec::new();
        for record in records(wire) {
            let record = codec::read_record(record).unwrap().unwrap();
            // A client has its first key in use when it has sent a record under it.
            if record.content_type == ContentType::ApplicationData
                && matches!(self.own.keys, Keys::Plain)
            {
                self.own.keys = self.source.handshake(&self.conn);
            }
            let sent = self.own.keys.open(&record);
            self.own.follow(&sent, &self.conn, &self.source);
            all.push(sent);
        }
        all
    }

    /// What it has sent since the last time, and nobody was told yet.
    pub(crate) fn sent(&mut self) -> Vec<Sent> {
        let wire = self.conn.pop();
        self.open(&wire)
    }

    /// Passes on a record that it has sent.
    pub(crate) fn forward(&mut self, sent: &Sent) {
        if sent.protected {
            if matches!(self.told.keys, Keys::Plain) {
                self.enter_handshake();
            }
            self.told.keys.seal(sent.kind, &sent.content, &mut self.out);
        } else {
            plain(sent.kind, &sent.content, &mut self.out);
        }
        self.told.follow(sent, &self.conn, &self.source);
    }

    fn pass(&mut self, wire: &[u8]) -> Vec<u8> {
        for sent in self.open(wire) {
            self.forward(&sent);
        }
        core::mem::take(&mut self.out)
    }

    /// What goes to the other end now: all that it sent, and what was forged in between.
    pub(crate) fn pop(&mut self) -> Vec<u8> {
        let wire = self.conn.pop();
        self.pass(&wire)
    }

    /// Passes on what it has sent, and then says `content` in one record as if it had. No key
    /// is changed for that.
    pub(crate) fn forge(&mut self, kind: ContentType, content: &[u8]) {
        self.forward_sent();
        self.told.keys.seal(kind, content, &mut self.out);
    }

    fn forward_sent(&mut self) {
        for sent in self.sent() {
            self.forward(&sent);
        }
    }

    /// The same with a whole KeyUpdate, and the next record has the key behind it.
    pub(crate) fn forge_key_update(&mut self, ask: u8) {
        self.forge(ContentType::Handshake, &[hs_type::KEY_UPDATE, 0, 0, 1, ask]);
        self.told.keys.step();
    }

    /// The next forged record is under the key behind a KeyUpdate that was forged in pieces.
    pub(crate) fn step_told_key(&mut self) {
        self.told.keys.step();
    }

    /// The next forged record is under the key for the handshake.
    pub(crate) fn enter_handshake(&mut self) {
        self.told.keys = self.source.handshake(&self.conn);
    }

    /// What the Finished of TLS 1.3 says of `transcript` in this end's place.
    pub(crate) fn finished13(&self, transcript: &TranscriptHash) -> Vec<u8> {
        let Keys::Tls13(secret, _) = self.source.handshake::<Sealer>(&self.conn) else {
            panic!("this is TLS 1.3")
        };
        let verify = secret.finished_verify_data(transcript);
        codec::Finished(verify.as_slice()).encode()
    }

    /// The master secret of TLS 1.2.
    pub(crate) fn master_secret(&self) -> Vec<u8> {
        self.source.secrets.get("CLIENT_RANDOM").1
    }

    /// What the Finished of TLS 1.2 says of `transcript` in this end's place.
    pub(crate) fn finished12(&self, transcript: &[u8]) -> Vec<u8> {
        let suite = self.conn.negotiated_cipher_suite().unwrap().params();
        let hash: TranscriptHash = suite.hash.hash(transcript);
        let master = <[u8; 48]>::try_from(self.master_secret()).unwrap();
        let data = finished_verify_data(
            suite.hash,
            &MasterSecret::from(master),
            self.source.role,
            &hash,
        );
        [&[hs_type::FINISHED, 0, 0, 12][..], &data].concat()
    }
}

impl Endpoint for Peer {
    fn outgoing(&mut self) -> Result<Option<Vec<u8>>, Error> {
        let step: Result<Step, Error> = self.conn.drive();
        let wire = obey(&mut self.conn, step)?;
        Ok(wire.map(|wire| self.pass(&wire)))
    }
    fn drain(&mut self) -> Vec<u8> {
        self.pop()
    }
    fn incoming(&mut self, wire: &[u8]) -> Result<(), Error> {
        self.feed(wire)
    }
    fn complete(&self) -> bool {
        self.conn.is_handshake_complete()
    }
}

/// As long as nobody interferes, what is passed on is what was sent.
#[test]
fn a_peer_passes_on_what_it_sent() {
    use super::fixtures::ends;
    for version in [ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3] {
        let (mut client, mut server) = ends(version);
        let mut flights = 0;
        for _ in 0..3 {
            for from_client in [true, false] {
                let (from, to) = if from_client {
                    (&mut client, &mut server)
                } else {
                    (&mut server, &mut client)
                };
                let wire = from.conn.pop();
                assert_eq!(from.pass(&wire), wire);
                flights += usize::from(!wire.is_empty());
                to.feed(&wire).unwrap();
            }
        }
        assert!(flights >= 3);
        assert!(client.is_handshake_complete() && server.is_handshake_complete());
        {
            let (from, to) = (&mut client, &mut server);
            from.send(b"one").unwrap();
            if version == ProtocolVersion::TLSv1_3 {
                from.request_key_update().unwrap();
            }
            from.send(b"two").unwrap();
            let wire = from.conn.pop();
            assert_eq!(from.pass(&wire), wire);
            to.feed(&wire).unwrap();
            from.forge(ContentType::ApplicationData, b"three");
            from.send(b"four").unwrap();
            to.feed(&from.pop()).unwrap();
            assert_eq!(to.recv(), b"onetwothreefour");
        }
    }
}
