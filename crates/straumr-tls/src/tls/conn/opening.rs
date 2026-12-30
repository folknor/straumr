//! Plaintext up to the first peer hello. The selected engine consumes the
//! exact handshake bytes from reassembly and continues at the next record.
use super::client::Client13;
use super::client12::{Client12, Ephemerals};
use super::engine::Received;
use super::records::Writer;
use super::records::{HandshakeReassembly, ReceiveBudget, RecordBuffers, drop_read};
use super::{
    ClientConfig, ClientConfig12, ClientConnection, ClientConnection12, ServerConnection,
    ServerConnection12,
};
use crate::tls::InternalFault;
use crate::tls::codec::ServerHello;
use crate::tls::codec::{
    AlertAction, Framing, InboundAlertPolicy, offer::DecodedHello, read_handshake, read_record_with,
};
use crate::tls::config::{
    AlpnList,
    compile::{ServerEngine, ServerEngines},
};
use crate::tls::connection::ConfigRng;
use crate::tls::crypto::{Transcript, kex::tls13::ClientExchange, sign::PreparedSigner};
use crate::tls::{Alert, ContentType, Error, RecordRule, VersionFault};
use crate::tls::{Due, Role, Versions};
use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;

/// Tests can inject a framed message straight into a single handshake.
pub(crate) enum First<T> {
    Decoded(Box<T>),
    #[cfg(test)]
    Fixture,
}
impl<T> First<T> {
    pub(super) fn get(
        self,
        _message: Received<'_>,
        _decode: impl FnOnce(&[u8]) -> Result<T, Error>,
    ) -> Result<T, Error> {
        match self {
            Self::Decoded(value) => Ok(*value),
            #[cfg(test)]
            Self::Fixture => _decode(_message.body()),
        }
    }
}
/// Keep the decoded offer paired with the exact message the engine will
/// charge, check for a handshake boundary and add to its transcript.
pub(crate) struct Opened {
    pub(super) offer: DecodedHello,
    pub(super) io: RecordBuffers,
}

/// Reads the records in front of a buffer that grows by appending, each once.
///
/// It keeps the message and none of the records, so whoever owns the buffer may drop what
/// was read ([`compact`](Self::compact)). A hello can be cut into records of a byte each and
/// takes six times its length then. The engine of the version it chooses goes on where this
/// stopped (`transfer`), as if it had read it all itself.
#[derive(Default)]
pub(crate) struct Opening {
    /// How much of the buffer was read, in whole records.
    at: usize,
    /// The hello, including any bytes behind it in the same record.
    hello: HandshakeReassembly,
    /// Charged for the alerts passed over. The hello is charged by the engine that takes it.
    budget: ReceiveBudget,
    /// First record-version or compatibility CCS violation to enforce
    /// if the selected version is TLS 1.2.
    invalid_for_12: Option<Error>,
    /// Work counter.
    #[cfg(test)]
    pub(crate) records: usize,
}

impl Opening {
    /// Goes on in `wire`, whose front is what the last call had. `Ok(None)` while the hello is
    /// incomplete. An incomplete record is looked at again by the next call, which costs its
    /// header alone.
    ///
    /// What cannot open a connection is an error: a record of another kind, a zero-length
    /// fragment, a message that is not a ClientHello, or an alert that ends the connection.
    /// Bytes behind the hello are not judged.
    pub(crate) fn read(&mut self, wire: &[u8]) -> Result<Option<DecodedHello>, Error> {
        if !self.scan(wire, Role::Server, Versions::Both)? {
            return Ok(None);
        }
        self.decode(DecodedHello::decode).map(Some)
    }

    fn decode<T>(&self, decode: impl FnOnce(&[u8]) -> Result<T, Error>) -> Result<T, Error> {
        let raw = self.hello.first().ok_or(InternalFault::OpeningBuffer)?;
        decode(read_handshake(raw)?.1)
    }

    fn scan(&mut self, wire: &[u8], role: Role, versions: Versions) -> Result<bool, Error> {
        let policy = match versions {
            Versions::Tls12 => InboundAlertPolicy::Tls12,
            Versions::Tls13 => InboundAlertPolicy::Tls13,
            Versions::Both => InboundAlertPolicy::Unversioned,
        };
        loop {
            let complete = self.hello.complete_len(None)?.is_some();
            if role == Role::Server
                && let Some((kind, _)) = self.hello.header()
            {
                Due::ClientHello.accept(kind)?;
            }
            if complete {
                if role == Role::Client {
                    let message =
                        Received::read(self.hello.first().ok_or(InternalFault::OpeningBuffer)?)?;
                    if versions == Versions::Tls12 && super::record12::hello_request(message)? {
                        self.budget.control()?;
                        self.hello.pop(None)?;
                        continue;
                    }
                    Due::ServerHello.accept(message.name())?;
                }
                return Ok(true);
            }
            let rest = wire.get(self.at..).ok_or(InternalFault::OpeningBuffer)?;
            let Some(record) = read_record_with(rest, Framing::Plaintext)? else {
                return Ok(false);
            };
            // A 1.3 peer may use any legacy record version. Remember
            // violations until a 1.2 selection makes them decisive.
            let valid = if role == Role::Client && record.content_type != ContentType::Alert {
                record.version.before_server_hello()
            } else {
                record.version.opening()
            };
            if !valid {
                self.invalid_for_12
                    .get_or_insert(VersionFault::OpeningRecord.into());
                if versions == Versions::Tls12 {
                    self.check_tls12_records()?;
                }
            }
            self.hello.allow_record(record.content_type)?;
            match record.content_type {
                ContentType::Alert => {
                    let alert = Alert::decode(record.fragment)?;
                    if self.budget.alert(
                        policy,
                        alert,
                        crate::tls::codec::ReceivePhase::Handshaking,
                    )? != AlertAction::Continue
                    {
                        return Err(Error::AlertReceived(alert.description));
                    }
                }
                // RFC 8446 §5.1: implementations MUST NOT send zero-length handshake
                // fragments. A peer could have us parse them forever.
                ContentType::Handshake if !record.fragment.is_empty() => {
                    self.hello.push(record.fragment);
                    #[cfg(test)]
                    {
                        self.records += 1;
                    }
                }
                ContentType::Handshake => return Err(RecordRule::EmptyHandshake.into()),
                ContentType::ApplicationData => {
                    return Err(RecordRule::ApplicationDataWithoutKey.into());
                }
                ContentType::ChangeCipherSpec
                    if role == Role::Client && versions != Versions::Tls12 =>
                {
                    self.budget.control()?;
                    if record.fragment != [1] {
                        return Err(RecordRule::ChangeCipherSpecContent.into());
                    }
                    self.invalid_for_12
                        .get_or_insert(RecordRule::ChangeCipherSpecTurn.into());
                }
                ContentType::ChangeCipherSpec => {
                    return Err(RecordRule::ChangeCipherSpecTurn.into());
                }
                ContentType::Unknown(_) => return Err(RecordRule::UnknownType.into()),
            }

            self.at += record.len;
        }
    }

    pub(crate) fn at(&self) -> usize {
        self.at
    }

    /// Drops from `wire` what was read, while the hello is incomplete.
    pub(crate) fn compact(&mut self, wire: &mut Vec<u8>) {
        drop_read(wire, &mut self.at);
    }

    /// Whether TLS 1.2 takes the records of the hello.
    fn check_tls12_records(&self) -> Result<(), Error> {
        self.invalid_for_12.clone().map_or(Ok(()), Err)
    }

    pub(super) fn transfer(self, io: &mut RecordBuffers) {
        io.in_off = self.at;
        io.hs_pending = self.hello;
        io.budget = self.budget;
    }

    pub(super) fn collect(
        &mut self,
        io: &mut RecordBuffers,
        role: Role,
        versions: Versions,
    ) -> Result<bool, Error> {
        if !self.scan(&io.inbuf, role, versions)? {
            io.in_off = core::mem::take(&mut self.at);
            io.compact();
            return Ok(false);
        }
        Ok(true)
    }
}

pub(super) struct Flight<K> {
    pub(super) transcript: Transcript<()>,
    pub(super) offer: super::hello::Advertisement,
    pub(super) prepared_signer: Option<PreparedSigner>,
    pub(super) keys: K,
}

impl Flight<ClientExchange> {
    pub(super) fn tls12(
        self,
        rng: &mut impl straumr_crypto::rng::CryptoRng,
    ) -> Result<Flight<Ephemerals>, Error> {
        // TLS 1.2 uses fresh keys in ClientKeyExchange. Only the first
        // transcript, signing reservation and exact advertisement survive.
        let keys = Ephemerals::try_generate(rng, &self.offer.groups)?;
        Ok(Flight {
            keys,
            offer: self.offer,
            prepared_signer: self.prepared_signer,
            transcript: self.transcript,
        })
    }
}

enum ClientOpening {
    Modern(Client13, Flight<ClientExchange>),
    Legacy(Client12, Flight<Ephemerals>),
}

enum Pending {
    Client {
        plan: Arc<crate::tls::Offer>,
        first: Box<ClientOpening>,
        rng: ConfigRng,
    },
    Server(Arc<ServerEngines>, AlpnList),
    Routed(Arc<ServerEngines>, AlpnList, Box<DecodedHello>),
}

pub(crate) enum Started {
    Client13(Box<ClientConnection>),
    Client12(Box<ClientConnection12>),
    Server13(Box<ServerConnection<ConfigRng>>),
    Server12(Box<ServerConnection12<ConfigRng>>),
}

pub(crate) struct Start {
    pending: Option<Pending>,
    reader: Opening,
    pub(crate) io: RecordBuffers,
    // Preserve the wire limit on an undecided offer without retaining records.
    received: usize,
}

impl Start {
    pub(crate) fn server(config: &crate::tls::ServerConfig) -> Self {
        Self {
            pending: Some(Pending::Server(
                Arc::clone(&config.engines),
                config.alpn.clone(),
            )),
            reader: Opening::default(),
            io: RecordBuffers::default(),
            received: 0,
        }
    }

    /// The peeker has already consumed every record through the hello.
    /// The message and any suffix in its record are in reassembly.
    pub(crate) fn routed(
        config: &crate::tls::ServerConfig,
        mut reader: Opening,
        offer: DecodedHello,
    ) -> Self {
        reader.at = 0;
        Self {
            pending: Some(Pending::Routed(
                Arc::clone(&config.engines),
                config.alpn.clone(),
                Box::new(offer),
            )),
            reader,
            io: RecordBuffers::default(),
            received: 0,
        }
    }

    pub(crate) fn client(config: &crate::tls::ClientConfig) -> Result<Self, Error> {
        let engines = &config.engines;
        let mut rng = ConfigRng::new(&engines.rng);
        let name = config.server_name.clone();
        let plan = Arc::clone(&engines.plan);
        let common = Arc::clone(&engines.common);
        let (first, hello) = match plan.versions {
            Versions::Tls12 => {
                let (side, flight, hello) = ClientConnection12::prepare(
                    ClientConfig12::new(common, Arc::clone(&plan)),
                    name,
                    &mut rng,
                )?;
                (ClientOpening::Legacy(side, flight), hello)
            }
            Versions::Both | Versions::Tls13 => {
                let (side, flight, hello) = ClientConnection::prepare(
                    ClientConfig::new(common, Arc::clone(&plan)),
                    name,
                    &mut rng,
                    #[cfg(test)]
                    None,
                )?;
                (ClientOpening::Modern(side, flight), hello)
            }
        };
        let mut io = RecordBuffers::default();
        io.output.plain(ContentType::Handshake, &hello)?;
        Ok(Self {
            pending: Some(Pending::Client {
                plan,
                first: Box::new(first),
                rng,
            }),
            reader: Opening::default(),
            io,
            received: 0,
        })
    }

    pub(crate) fn active(&self) -> bool {
        self.pending.is_some()
    }
    pub(crate) fn close(&mut self) -> Result<(), Error> {
        self.io.send_close_notify()?;
        self.end();
        Ok(())
    }
    fn end(&mut self) {
        self.pending = None;
        self.reader = Opening::default();
        self.io.discard_input();
    }
    pub(crate) fn abort(&mut self, description: crate::tls::AlertDescription) {
        self.io.send_alert(description);
        self.end();
    }

    pub(crate) fn advance(&mut self, chunk: &[u8]) -> Result<Option<Started>, Error> {
        let Some(pending) = &self.pending else {
            return Err(Error::InappropriateState);
        };
        let (role, versions) = match pending {
            Pending::Client { plan, .. } => (Role::Client, plan.versions),
            Pending::Server(config, _) | Pending::Routed(config, _, _) => {
                (Role::Server, config.plan.versions)
            }
        };
        self.io.feed(chunk);
        match self.read(role, versions, chunk.len()) {
            Err(Error::AlertReceived(alert)) => {
                let error = match &self.pending {
                    Some(Pending::Client { plan, .. }) => Error::OfferRefused(
                        crate::tls::OfferRefused::new(alert, Arc::clone(plan), None),
                    ),
                    _ => Error::AlertReceived(alert),
                };
                self.end();
                Err(error)
            }
            Err(error) => {
                self.abort(error.alert());
                Err(error)
            }
            result => result,
        }
    }

    fn read(
        &mut self,
        role: Role,
        versions: Versions,
        added: usize,
    ) -> Result<Option<Started>, Error> {
        if !self.reader.collect(&mut self.io, role, versions)? {
            if role == Role::Client && versions == Versions::Both {
                crate::tls::limits::MAX_VERSION_SELECTION.check_add(self.received, added)?;
                self.received += added;
            }
            return Ok(None);
        }
        let pending = self.pending.take().ok_or(InternalFault::HandshakeState)?;
        Ok(Some(match pending {
            Pending::Server(config, alpn) => {
                let offer = self.reader.decode(DecodedHello::decode)?;
                self.select_server(&config, alpn, offer)?
            }
            Pending::Routed(config, alpn, offer) => self.select_server(&config, alpn, *offer)?,
            Pending::Client {
                first,
                plan,
                mut rng,
            } => {
                let hello = self.reader.decode(ServerHello::decode)?;
                let version = super::client::server_version(&hello, versions, false)?;
                let (side, flight) = match *first {
                    ClientOpening::Legacy(side, flight) => (side, flight),
                    ClientOpening::Modern(side, flight) => {
                        if version == crate::tls::ProtocolVersion::TLSv1_3 {
                            return Ok(Some(Started::Client13(Box::new(
                                ClientConnection::opened(
                                    side,
                                    flight,
                                    plan,
                                    First::Decoded(Box::new(hello)),
                                    self.take_buffers(),
                                ),
                            ))));
                        }
                        self.reader.check_tls12_records()?;
                        (
                            Client12 {
                                common: side.common,
                                server_name: side.server_name,
                            },
                            flight.tls12(&mut rng)?,
                        )
                    }
                };
                Started::Client12(Box::new(ClientConnection12::opened(
                    side,
                    flight,
                    First::Decoded(Box::new(hello)),
                    self.take_buffers(),
                )))
            }
        }))
    }
    fn select_server(
        &mut self,
        config: &ServerEngines,
        alpn: AlpnList,
        offer: DecodedHello,
    ) -> Result<Started, Error> {
        let rng = ConfigRng::new(&config.rng);
        let tls12 = match &config.engine {
            ServerEngine::Tls12(old) => old,
            ServerEngine::Both { tls12, .. } if !offer.offers_tls13()? => tls12,
            ServerEngine::Both { tls13, .. } | ServerEngine::Tls13(tls13) => {
                let opened = Opened {
                    offer,
                    io: self.take_buffers(),
                };
                return Ok(Started::Server13(Box::new(ServerConnection::opened(
                    Arc::clone(tls13),
                    alpn,
                    rng,
                    opened,
                ))));
            }
        };
        self.reader.check_tls12_records()?;
        let opened = Opened {
            offer,
            io: self.take_buffers(),
        };
        Ok(Started::Server12(Box::new(ServerConnection12::opened(
            Arc::clone(tls12),
            alpn,
            rng,
            opened,
        ))))
    }

    fn take_buffers(&mut self) -> RecordBuffers {
        core::mem::take(&mut self.reader).transfer(&mut self.io);
        core::mem::take(&mut self.io)
    }
}
