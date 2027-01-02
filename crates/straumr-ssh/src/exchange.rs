//! Strict SSH transport with independent directional key changes.
use crate::{
    channel,
    identification::{self, Identification},
    limits, login,
    packet::{Marked, Offer, Outgoing},
    settings::{Scheme, Server},
    trust::{Candidates, HostTrust, PublicKey, Source, TrustError},
    wire::{self, Writer, clear},
};
use std::num::NonZeroUsize;
use straumr_base::{
    time::{Deadline, Reading},
    wipe::Zeroizing,
};
use straumr_crypto::{
    hash::{Digest, Sha256},
    rng::CryptoRng,
};

// path: keep the connection state beside the drivers while restricting access to exchange internals.
#[path = "client.rs"]
mod client;
mod messages;
mod session;
use client::{Action, Client, Kex, Running, Service};
use messages::{disconnect, extensions};
mod gcm;
mod hybrid;
mod offer;
mod verify;
use gcm::Direction;
pub use offer::Cipher;
use verify::Verified;

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Wire(wire::Error),
    Length,
    Entropy,
    Agreement,
    MissingStrict,
    NoMethod,
    NoHostScheme,
    NoCipher,
    Compression,
    Unexpected,
    Signature,
    Trust(TrustError),
    Authentication,
    Login(login::Error),
    Channel(channel::Error),
    SubsystemRefused,
    Exhausted,
    ChangedHost,
    ReplyLimit,
    Clock,
    Timeout,
    Disconnected(u32),
    Truncated,
    Identification(identification::Error),
    Closed,
}
type Result<T> = std::result::Result<T, Error>;
impl From<wire::Error> for Error {
    fn from(e: wire::Error) -> Self {
        Self::Wire(e)
    }
}

struct Reply {
    hybrid: hybrid::Hybrid,
    prefix: Sha256,
    choice: offer::Choice,
}

/// Only available after verification and matching encrypted SERVICE_ACCEPT.
pub struct Evidence<'a> {
    pub host: &'a PublicKey,
    pub source: Source,
    pub scheme: Scheme,
    pub send: Cipher,
    pub receive: Cipher,
    pub fingerprint: [u8; 32],
    pub session: &'a [u8; 32],
    pub server_sig_algs: Option<&'a str>,
}

/// Drives the initial exchange, login, channel and key renewals.
/// Each input call stops at the identification line or one binary packet.
/// Keep any unread suffix with its original mark and [`ReadState`].
/// Supply credentials through [`Self::login`] only after [`Turn::Accepted`].
pub struct Exchange<M = ()> {
    hosts: Candidates,
    now: Reading,
    deadline: Deadline,
    display: Option<String>,
    destination: Server,
    banner: Vec<(String, String)>,
    packet_state: ReadState,
    service_output: bool,
    renewals: u64,
    state: Client<M>,
    server: Vec<u8>,
    mark: Option<crate::packet::PacketMark<M>>,
    output: Option<Outgoing>,
    buffer: Zeroizing<Vec<u8>>,
    sent: u32,
    received: u32,
}
/// Requests fully on the wire when a raw read arrived. Keep this alongside
/// the caller's opaque mark even across coalesced packets and later writes.
#[derive(Default, Clone, Copy)]
pub struct ReadState {
    attempt: login::ReadMark,
    channel: Option<(u8, u8)>,
}

pub enum Turn<'a> {
    Write(Offer<'a>),
    Input,
    Accepted(Evidence<'a>),
}
impl<M: Clone> Exchange<M> {
    pub fn start(trust: &HostTrust, server: &Server, now: Reading) -> Result<Self> {
        let hosts = trust.resolve(server).map_err(Error::Trust)?;
        Ok(Self {
            hosts,
            now,
            display: None,
            destination: Server {
                host: server.host.clone(),
                port: server.port,
            },
            banner: Vec::new(),
            packet_state: Default::default(),
            service_output: false,
            renewals: 0,
            deadline: Deadline::after(now, limits::HANDSHAKE),
            server: Vec::new(),
            mark: None,
            state: Client::Identification(Identification::default()),
            output: Some(
                Outgoing::new(identification::GREETING.to_vec(), 0).map_err(|_| Error::Length)?,
            ),
            buffer: Zeroizing::new(Vec::new()),
            sent: 0,
            received: 0,
        })
    }
    /// Last requested DEBUG display, with untrusted control characters escaped.
    /// Only one message is retained. Escaping can expand it beyond the packet size.
    pub fn take_debug(&mut self) -> Option<String> {
        self.display.take()
    }
    pub fn deadline(&self) -> Deadline {
        let wake = match &self.state {
            Client::Running(r) => r.renew,
            Client::Rekey(_, _, end) => *end,
            _ => Deadline::Never,
        };
        self.deadline.earlier(wake).expect("one clock")
    }

    fn close(&mut self) {
        self.state = Client::Closed;
        self.output = None;
        self.mark = None;
        self.buffer.clear();
    }

    /// Advance before each turn, including after settling an offer. A key
    /// age wake starts a fresh renewal budget even after a long idle period.
    pub fn advance(&mut self, now: Reading, rng: &mut impl CryptoRng) -> Result<()> {
        let result = self.tick(now).and_then(|()| self.prepare(rng));
        if result.is_err() {
            self.close();
        }
        result
    }

    fn tick(&mut self, now: Reading) -> Result<()> {
        if matches!(self.state, Client::Closed) {
            return Err(Error::Closed);
        }
        if now
            .partial_cmp(&self.now)
            .is_none_or(std::cmp::Ordering::is_lt)
        {
            return Err(Error::Clock);
        }
        self.now = now;
        if self.deadline.passed(now).ok_or(Error::Clock)?
            || matches!(self.state, Client::Rekey(_, _, end) if end.passed(now) == Some(true))
        {
            return Err(Error::Timeout);
        }
        self.settled()?;
        // Check the final operation against the phase cap before retiring
        // it. A renewal crossing acceptance retains its own absolute end.
        if self
            .state
            .running()
            .is_some_and(|r| matches!(r.service, Service::Accepted))
            || self.channel().is_some_and(channel::Channel::ready)
        {
            self.deadline = Deadline::Never;
        }
        Ok(())
    }

    fn settled(&mut self) -> Result<()> {
        let Some(out) = &self.output else {
            return Ok(());
        };
        if !out.remaining().map_err(|_| Error::Closed)?.is_empty() {
            return Ok(());
        }
        self.output = None;
        if std::mem::take(&mut self.service_output) {
            match &mut self.state.running_mut().ok_or(Error::Closed)?.service {
                Service::Login(m) => m.sent().map_err(Error::Login)?,
                Service::Channel(c) => c.written().map_err(Error::Channel)?,
                _ => return Err(Error::Unexpected),
            }
        }
        self.state = match std::mem::replace(&mut self.state, Client::Closed) {
            Client::Initial(Kex::WriteNewKeys(keys)) => {
                self.sent = 0;
                Client::Initial(Kex::AwaitNewKeys((
                    keys,
                    Deadline::after(self.now, limits::KEY_AGE),
                )))
            }
            Client::Rekey(mut r, Kex::WriteNewKeys(mut keys), end) => {
                // Only TX changes now. Keep authenticating with the old RX
                // until the peer's NEWKEYS, even across a partial header.
                std::mem::swap(&mut keys.receive, &mut r.keys.receive);
                keys.algorithms = r.keys.algorithms.take();
                let pending = r.keys.receive;
                r.keys = keys;
                r.renew = Deadline::after(self.now, limits::KEY_AGE);
                Client::Rekey(r, Kex::AwaitNewKeys(Box::new(pending)), end)
            }
            state => state,
        };
        Ok(())
    }

    pub fn turn(&mut self, cap: NonZeroUsize) -> Result<Turn<'_>> {
        if matches!(self.state, Client::Closed) || self.settled().is_err() {
            self.close();
            return Err(Error::Closed);
        }
        if let Some(out) = &mut self.output {
            return Ok(Turn::Write(out.offer(cap).map_err(|_| Error::Closed)?));
        }
        Ok(match &self.state {
            Client::Running(r) if matches!(r.service, Service::Accepted) => {
                Turn::Accepted(r.keys.evidence())
            }
            _ => Turn::Input,
        })
    }

    pub(crate) fn evidence(&self) -> Option<Evidence<'_>> {
        if self.output.is_some() {
            return None;
        }
        match &self.state {
            Client::Running(r) if matches!(r.service, Service::Accepted) => Some(r.keys.evidence()),
            _ => None,
        }
    }

    pub(crate) fn duplex(&self) -> bool {
        if let Client::Running(r) = &self.state {
            // The first encrypted output is SERVICE_REQUEST. Keep its
            // acceptance behind the write, and stop at the service handoff.
            return !matches!(
                r.service,
                Service::AwaitAccept { extensions: true } | Service::Accepted
            );
        }
        matches!(
            self.state,
            Client::Rekey(
                _,
                Kex::Start(_, None) | Kex::AwaitOffer(_) | Kex::AwaitNewKeys(_),
                _
            )
        )
    }

    pub fn at_boundary(&self) -> bool {
        !matches!(self.state, Client::Identification(_)) && self.buffer.is_empty()
    }

    pub fn input_ended(&mut self) -> Result<()> {
        self.close();
        Err(Error::Truncated)
    }

    /// For the initial exchange. Only input_marked can authorize answers
    /// to login and channel requests.
    pub fn input(&mut self, read: &Marked<'_, M>, rng: &mut impl CryptoRng) -> Result<usize> {
        self.input_marked(read, ReadState::default(), rng)
    }

    pub fn input_marked(
        &mut self,
        read: &Marked<'_, M>,
        attempt: ReadState,
        rng: &mut impl CryptoRng,
    ) -> Result<usize> {
        let result = self.receive(read, attempt, rng).and_then(|n| {
            self.prepare(rng)?;
            Ok(n)
        });
        if result.is_err() {
            self.close();
        }
        result
    }

    fn receive(
        &mut self,
        read: &Marked<'_, M>,
        attempt: ReadState,
        rng: &mut impl CryptoRng,
    ) -> Result<usize> {
        self.settled()?;
        if self.output.is_some() && !self.duplex() {
            return Err(Error::Unexpected);
        }
        let bytes = read.bytes();
        if let Client::Identification(id) = &mut self.state {
            let n = id.feed(bytes).map_err(Error::Identification)?;
            if id.server().is_some() {
                self.server = std::mem::take(id).finish().map_err(Error::Identification)?;
                let ours = offer::encode(&self.hosts, None, rng)?;
                self.queue(None, &ours, rng)?;
                self.state = Client::Initial(Kex::AwaitOffer(ours));
            }
            return Ok(n);
        }
        if matches!(self.state, Client::Closed) {
            return Err(Error::Closed);
        }
        if self.buffer.is_empty() {
            self.packet_state = attempt;
            self.mark = crate::packet::PacketMark::first(read);
        }
        let n = bytes.len().min(4usize.saturating_sub(self.buffer.len()));
        self.buffer.extend_from_slice(&bytes[..n]);
        let Some(prefix) = self.buffer.first_chunk::<4>().copied() else {
            return Ok(n);
        };
        let len = if self.state.running().is_some() {
            gcm::length(prefix)?
        } else {
            4 + clear::Length::parse(prefix)?.body_len()
        };
        let more = (len - self.buffer.len()).min(bytes.len() - n);
        // Grow with actual input. Cap the last geometric growth at the
        // validated frame length, even if the tag arrives one byte at a time.
        let used = self.buffer.len();
        let capacity = self.buffer.capacity();
        if used + more > capacity && capacity > len / 2 {
            self.buffer.reserve_exact(len - used);
        }
        self.buffer.extend_from_slice(&bytes[n..n + more]);
        if self.buffer.len() == len {
            let mut packet = std::mem::replace(&mut self.buffer, Zeroizing::new(Vec::new()));
            let mut state = std::mem::replace(&mut self.state, Client::Closed);
            let (payload, sequence) = match &mut state {
                Client::Running(r) | Client::Rekey(r, ..) => {
                    let sequence = r.keys.receive.sequence;
                    (r.keys.receive.open(&mut packet)?, sequence)
                }
                _ => {
                    let payload = clear::Length::parse(prefix)?.payload(&packet[4..])?;
                    let sequence = self.received;
                    self.received = sequence.checked_add(1).ok_or(Error::Exhausted)?;
                    (payload, sequence)
                }
            };
            let marked = self
                .mark
                .take()
                .and_then(|m| m.data(payload))
                .ok_or(Error::Length)?;
            self.state = self.dispatch(state, &marked, sequence, rng)?;
        }
        Ok(n + more)
    }

    fn queue(
        &mut self,
        keys: Option<&mut Verified>,
        payload: &[u8],
        rng: &mut impl CryptoRng,
    ) -> Result<()> {
        if self.output.is_some() {
            return Err(Error::Unexpected);
        }
        let wire = if let Some(v) = keys {
            v.send.seal(payload, rng)?
        } else {
            self.sent = self.sent.checked_add(1).ok_or(Error::Exhausted)?;
            clear::encode(payload, rng).map_err(|e| match e {
                clear::EncodeError::Entropy(_) => Error::Entropy,
                clear::EncodeError::Length => Error::Length,
            })?
        };
        self.output = Some(Outgoing::new(wire, 0).map_err(|_| Error::Length)?);
        Ok(())
    }

    fn prepare(&mut self, rng: &mut impl CryptoRng) -> Result<()> {
        let mut state = std::mem::replace(&mut self.state, Client::Closed);
        if let Client::Running(r) = &state
            && (r.renew.passed(self.now) == Some(true) || r.keys.send.due() || r.keys.receive.due())
        {
            let ours = offer::encode(&self.hosts, Some(&r.keys), rng)?;
            let Client::Running(r) = state else {
                return Err(Error::Closed);
            };
            state = Client::Rekey(
                r,
                Kex::Start(ours, None),
                Deadline::after(self.now, limits::REKEY),
            );
        }
        if self.output.is_none() {
            state = match state {
                Client::Rekey(mut r, Kex::Start(ours, reply), end) => {
                    self.queue(Some(&mut r.keys), &ours, rng)?;
                    let k = match reply {
                        Some(reply) => Kex::Init(reply),
                        None => Kex::AwaitOffer(ours),
                    };
                    Client::Rekey(r, k, end)
                }
                Client::Rekey(mut r, Kex::Init(reply), end) => {
                    self.queue(Some(&mut r.keys), &reply.hybrid.init()?, rng)?;
                    Client::Rekey(r, Kex::initiated(reply), end)
                }
                _ => {
                    if let Some(r) = state.sender() {
                        if let Some(payload) = r.replies.pop() {
                            self.queue(Some(&mut r.keys), &payload, rng)?;
                        } else if let Some(payload) = r.payload()? {
                            self.queue(Some(&mut r.keys), &payload, rng)?;
                            self.service_output = true;
                        }
                    }
                    state
                }
            };
        }
        self.state = state;
        Ok(())
    }
    fn negotiate(
        &self,
        prior: Option<&Verified>,
        ours: &[u8],
        peer: &[u8],
        rng: &mut impl CryptoRng,
    ) -> Result<Box<Reply>> {
        let choice = offer::negotiate(&self.hosts, prior, peer)?;
        let prefix = hybrid::transcript([identification::CLIENT, &self.server, ours, peer])?;
        Ok(Box::new(Reply {
            choice,
            prefix,
            hybrid: hybrid::Hybrid::start(rng)?,
        }))
    }

    fn method<T>(
        &mut self,
        k: Kex<T>,
        prior: Option<&mut Verified>,
        payload: &[u8],
        rng: &mut impl CryptoRng,
    ) -> Result<Kex<T>> {
        match k {
            Kex::Start(ours, None) => {
                let reply = self.negotiate(prior.as_deref(), &ours, payload, rng)?;
                Ok(Kex::Start(ours, Some(reply)))
            }
            Kex::AwaitOffer(ours) => {
                let reply = self.negotiate(prior.as_deref(), &ours, payload, rng)?;
                if self.output.is_some() {
                    return Ok(Kex::Init(reply));
                }
                self.queue(prior, &reply.hybrid.init()?, rng)?;
                Ok(Kex::initiated(reply))
            }
            Kex::DiscardGuess(reply) => Ok(Kex::AwaitReply(reply)),
            Kex::AwaitReply(reply) => {
                let keys = reply.verify(&self.hosts, &payload[1..], prior.as_deref())?;
                self.queue(prior, &[21], rng)?;
                Ok(Kex::WriteNewKeys(keys))
            }
            _ => Err(Error::Unexpected),
        }
    }

    fn dispatch(
        &mut self,
        mut state: Client<M>,
        marked: &Marked<'_, M>,
        sequence: u32,
        rng: &mut impl CryptoRng,
    ) -> Result<Client<M>> {
        let payload = marked.bytes();
        let action = state.action(payload[0])?;
        if action == Action::Disconnect {
            return Err(disconnect(&payload[1..])?);
        }
        if let Client::Running(r) | Client::Rekey(r, ..) = &mut state {
            if let Service::AwaitAccept { extensions } = &mut r.service {
                *extensions = false;
            }
            if !matches!(
                action,
                Action::Offer | Action::Reply | Action::Discard | Action::NewKeys
            ) {
                self.service(r, action, sequence, marked)?;
                return Ok(state);
            }
        }
        match (action, state) {
            (Action::Offer, Client::Running(r)) => {
                let ours = offer::encode(&self.hosts, Some(&r.keys), rng)?;
                let reply = self.negotiate(Some(&r.keys), &ours, payload, rng)?;
                Ok(Client::Rekey(
                    r,
                    Kex::Start(ours, Some(reply)),
                    Deadline::after(self.now, limits::REKEY),
                ))
            }
            (Action::NewKeys, Client::Initial(Kex::AwaitNewKeys((mut keys, renew))))
                if payload.len() == 1 =>
            {
                self.received = 0;
                self.queue(Some(&mut keys), b"\x05\0\0\0\x0cssh-userauth", rng)?;
                Ok(Client::Running(Running {
                    keys,
                    service: Service::AwaitAccept { extensions: true },
                    replies: Default::default(),
                    renew,
                }))
            }
            (Action::NewKeys, Client::Rekey(mut r, Kex::AwaitNewKeys(receive), _))
                if payload.len() == 1 =>
            {
                self.renewals += 1;
                r.keys.receive = *receive;
                Ok(Client::Running(r))
            }
            (_, Client::Initial(k)) => Ok(Client::Initial(self.method(k, None, payload, rng)?)),
            (_, Client::Rekey(mut r, k, end)) => {
                let next = self.method(k, Some(&mut r.keys), payload, rng)?;
                Ok(Client::Rekey(r, next, end))
            }
            _ => Err(Error::Unexpected),
        }
    }

    fn service(
        &mut self,
        r: &mut Running<M>,
        action: Action,
        sequence: u32,
        marked: &Marked<'_, M>,
    ) -> Result<()> {
        let body = &marked.bytes()[1..];
        match action {
            Action::Login | Action::Channel => self.deliver(r, marked)?,
            Action::Accept => {
                if wire::decode(body, wire::Reader::string)? != b"ssh-userauth" {
                    return Err(Error::Unexpected);
                }
                r.service = Service::Accepted;
            }
            Action::Extensions => r.keys.algorithms = extensions(body)?,
            Action::Ignore => {
                wire::decode(body, wire::Reader::string)?;
            }
            Action::Unimplemented => {
                wire::decode(body, wire::Reader::uint32)?;
            }
            Action::Debug => {
                let (show, text, _) =
                    wire::decode(body, |r| Ok((r.boolean()?, r.string()?, r.string()?)))?;
                if show {
                    self.display = Some(String::from_utf8_lossy(text).escape_debug().to_string());
                }
            }
            Action::Unknown => {
                let mut reply = vec![3; 5];
                reply[1..].copy_from_slice(&sequence.to_be_bytes());
                r.replies.push(reply)?;
            }
            #[cfg(test)]
            Action::Echo => {
                let Service::Echo { received } = &mut r.service else {
                    return Err(Error::Unexpected);
                };
                *received += 1;
                if marked.bytes()[0] == 80 {
                    r.replies.push(marked.bytes().to_vec())?;
                }
            }
            _ => return Err(Error::Unexpected),
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;

#[cfg(straumr_sftp_peer)]
pub mod fixture;
