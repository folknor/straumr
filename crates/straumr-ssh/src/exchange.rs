//! Strict first exchange through acceptance of ssh-userauth.
use crate::{
    identification::{self, Identification},
    limits,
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
    Exhausted,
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

enum State {
    Identification(Identification),
    AwaitOffer(Vec<u8>, Vec<u8>),
    DiscardGuess(Box<Reply>),
    AwaitReply(Box<Reply>),
    WriteNewKeys(Box<Verified>),
    AwaitNewKeys(Box<Verified>),
    Service(Box<Verified>, bool),
    Accepted(Box<Verified>),
    Closed,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Action {
    Disconnect,
    Offer,
    Discard,
    Reply,
    NewKeys,
    Extensions,
    Accept,
    Ignore,
    Debug,
    Unimplemented,
    Unknown,
}
impl State {
    fn action(&self, n: u8) -> Result<Action> {
        use Action::*;
        match (self, n) {
            (Self::DiscardGuess(_), _) => Ok(Discard),
            (_, 1) => Ok(Disconnect),
            (Self::AwaitOffer(..), 20) => Ok(Offer),
            (Self::AwaitReply(_), 31) => Ok(Reply),
            (Self::AwaitNewKeys(_), 21) => Ok(NewKeys),
            (Self::Service(_, true), 7) => Ok(Extensions),
            (Self::Service(..), 6) => Ok(Accept),
            (Self::Service(..), 2) => Ok(Ignore),
            (Self::Service(..), 3) => Ok(Unimplemented),
            (Self::Service(..), 4) => Ok(Debug),
            (
                Self::Service(..),
                5 | 7 | 8 | 20 | 21 | 30..=49 | 50..=53 | 60..=82 | 90..=100 | 192 | 193,
            ) => Err(Error::Unexpected),
            (Self::Service(..), _) => Ok(Unknown),
            _ => Err(Error::Unexpected),
        }
    }
}

/// Each call to input stops at one identification or binary packet.
/// Retain its unread suffix until the next Input turn. No credential
/// material enters the transport during this exchange.
pub struct Exchange<'a> {
    hosts: Candidates<'a>,
    now: Reading,
    deadline: Deadline,
    display: Option<String>,
    state: State,
    output: Option<Outgoing>,
    buffer: Zeroizing<Vec<u8>>,
    sent: u32,
    received: u32,
}
pub enum Turn<'a> {
    Write(Offer<'a>),
    Input,
    Accepted(Evidence<'a>),
}
impl<'a> Exchange<'a> {
    pub fn start(trust: &'a HostTrust, server: &Server, now: Reading) -> Result<Self> {
        let hosts = trust.resolve(server).map_err(Error::Trust)?;
        Ok(Self {
            hosts,
            now,
            display: None,
            deadline: Deadline::after(now, limits::HANDSHAKE),
            state: State::Identification(Identification::default()),
            output: Some(
                Outgoing::new(identification::GREETING.to_vec(), 0).map_err(|_| Error::Length)?,
            ),
            buffer: Zeroizing::new(Vec::new()),
            sent: 0,
            received: 0,
        })
    }
    /// Last requested DEBUG display, with untrusted control characters escaped.
    /// A caller that does not consume these retains at most one packet.
    pub fn take_debug(&mut self) -> Option<String> {
        self.display.take()
    }
    pub fn deadline(&self) -> Deadline {
        self.deadline
    }
    /// Supply a reading on entry and after each wait, even during partial I/O.
    pub fn advance(&mut self, now: Reading) -> Result<()> {
        if matches!(self.state, State::Closed) {
            return Err(Error::Closed);
        }
        let error = match self.deadline.passed(now) {
            Some(false) if now >= self.now => {
                self.now = now;
                return Ok(());
            }
            Some(true) => Error::Timeout,
            _ => Error::Clock,
        };
        self.state = State::Closed;
        self.output = None;
        Err(error)
    }
    pub fn turn(&mut self, cap: NonZeroUsize) -> Result<Turn<'_>> {
        if matches!(self.state, State::Closed) {
            return Err(Error::Closed);
        }
        if let Some(out) = &self.output {
            match out.remaining() {
                Err(_) => {
                    self.state = State::Closed;
                    return Err(Error::Closed);
                }
                Ok([]) => {
                    self.output = None;
                    if matches!(self.state, State::WriteNewKeys(_)) {
                        let State::WriteNewKeys(keys) =
                            std::mem::replace(&mut self.state, State::Closed)
                        else {
                            return Err(Error::Closed);
                        };
                        self.sent = 0;
                        self.state = State::AwaitNewKeys(keys);
                    }
                }
                Ok(_) => {}
            }
        }
        if let Some(out) = &mut self.output {
            return Ok(Turn::Write(out.offer(cap).map_err(|_| Error::Closed)?));
        }
        Ok(match &self.state {
            State::Accepted(v) => Turn::Accepted(v.evidence()),
            _ => Turn::Input,
        })
    }

    pub(crate) fn evidence(&self) -> Option<Evidence<'_>> {
        match &self.state {
            State::Accepted(v) => Some(v.evidence()),
            _ => None,
        }
    }
    /// True after a completed inbound identification or packet.
    pub fn at_boundary(&self) -> bool {
        !matches!(self.state, State::Identification(_)) && self.buffer.is_empty()
    }
    pub fn input_ended(&mut self) -> Result<()> {
        self.state = State::Closed;
        self.output = None;
        Err(Error::Truncated)
    }
    pub fn input<M: Clone>(
        &mut self,
        read: &Marked<'_, M>,
        rng: &mut impl CryptoRng,
    ) -> Result<usize> {
        let mut state = std::mem::replace(&mut self.state, State::Closed);
        if self.output.is_some() {
            return Err(Error::Unexpected);
        }
        let bytes = read.bytes();
        if let State::Identification(mut id) = state {
            let n = id.feed(bytes).map_err(Error::Identification)?;
            self.state = if id.server().is_some() {
                let ours = offer::encode(&self.hosts, rng)?;
                self.clear(&ours, rng)?;
                State::AwaitOffer(id.finish().map_err(Error::Identification)?, ours)
            } else {
                State::Identification(id)
            };
            return Ok(n);
        }
        if matches!(
            state,
            State::Closed | State::Accepted(_) | State::WriteNewKeys(_)
        ) {
            return Err(Error::Closed);
        }
        let encrypted = matches!(state, State::Service(..));
        let mut n = 0;
        if self.buffer.len() < 4 {
            n = bytes.len().min(4 - self.buffer.len());
            self.buffer.extend_from_slice(&bytes[..n]);
        }
        let Some(prefix) = self.buffer.first_chunk::<4>().copied() else {
            self.state = state;
            return Ok(n);
        };
        let len = if encrypted {
            gcm::length(prefix)?
        } else {
            4 + clear::Length::parse(prefix)?.body_len()
        };
        let more = (len - self.buffer.len()).min(bytes.len() - n);
        self.buffer.extend_from_slice(&bytes[n..n + more]);
        if self.buffer.len() == len {
            let mut packet = std::mem::replace(&mut self.buffer, Zeroizing::new(Vec::new()));
            self.state = if let State::Service(ref mut v, _) = state {
                let sequence = v.receive.sequence;
                let payload = v.receive.open(&mut packet)?;

                let action = state.action(payload[0])?;
                let State::Service(v, _) = state else {
                    return Err(Error::Unexpected);
                };
                self.service(v, action, sequence, &payload[1..], rng)?
            } else {
                let payload = clear::Length::parse(prefix)?.payload(&packet[4..])?;
                self.received = self.received.checked_add(1).ok_or(Error::Exhausted)?;
                self.initial(state, payload, rng)?
            };
        } else {
            self.state = state;
        }
        Ok(n + more)
    }
    fn clear(&mut self, bytes: &[u8], rng: &mut impl CryptoRng) -> Result<()> {
        self.sent = self.sent.checked_add(1).ok_or(Error::Exhausted)?;
        let wire = clear::encode(bytes, rng).map_err(|e| match e {
            clear::EncodeError::Entropy(_) => Error::Entropy,
            clear::EncodeError::Length => Error::Length,
        })?;
        self.queue(wire)
    }
    fn queue(&mut self, wire: Vec<u8>) -> Result<()> {
        self.output = Some(Outgoing::new(wire, 0).map_err(|_| Error::Length)?);
        Ok(())
    }
    fn initial(&mut self, state: State, payload: &[u8], rng: &mut impl CryptoRng) -> Result<State> {
        match (state.action(payload[0])?, state) {
            (Action::Disconnect, _) => Err(disconnect(&payload[1..])?),
            (Action::Offer, State::AwaitOffer(server, ours)) => {
                let choice = offer::select(self.hosts.schemes(), payload)?;
                let prefix = hybrid::transcript([identification::CLIENT, &server, &ours, payload])?;
                let hybrid = hybrid::Hybrid::start(rng)?;
                self.clear(&hybrid.init()?, rng)?;
                let reply = Box::new(Reply {
                    hybrid,
                    prefix,
                    choice,
                });
                Ok(if reply.choice.discard {
                    State::DiscardGuess(reply)
                } else {
                    State::AwaitReply(reply)
                })
            }
            (Action::Discard, State::DiscardGuess(reply)) => Ok(State::AwaitReply(reply)),
            (Action::Reply, State::AwaitReply(reply)) => {
                let keys = reply.verify(&self.hosts, &payload[1..])?;
                self.clear(&[21], rng)?;
                Ok(State::WriteNewKeys(keys))
            }
            (Action::NewKeys, State::AwaitNewKeys(mut v)) if payload.len() == 1 => {
                self.received = 0;
                self.queue(v.send.seal(b"\x05\0\0\0\x0cssh-userauth", rng)?)?;
                Ok(State::Service(v, true))
            }
            _ => Err(Error::Unexpected),
        }
    }
    fn service(
        &mut self,
        mut v: Box<Verified>,
        action: Action,
        sequence: u32,
        body: &[u8],
        rng: &mut impl CryptoRng,
    ) -> Result<State> {
        match action {
            Action::Disconnect => return Err(disconnect(body)?),
            Action::Accept => {
                if wire::decode(body, wire::Reader::string)? != b"ssh-userauth" {
                    return Err(Error::Unexpected);
                }
                return Ok(State::Accepted(v));
            }
            Action::Extensions => v.algorithms = extensions(body)?,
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
                let mut reply = [3; 5];
                reply[1..].copy_from_slice(&sequence.to_be_bytes());
                self.queue(v.send.seal(&reply, rng)?)?;
            }
            _ => return Err(Error::Unexpected),
        }
        Ok(State::Service(v, false))
    }
}
// Never quote unauthenticated or untrusted text in a terminal error.
fn disconnect(body: &[u8]) -> wire::Result<Error> {
    wire::decode(body, |r| {
        let code = r.uint32()?;
        r.string()?;
        r.string()?;
        Ok(Error::Disconnected(code))
    })
}
fn extensions(body: &[u8]) -> wire::Result<Option<String>> {
    wire::decode(body, |r| {
        let mut algorithms = None;
        for _ in 0..r.uint32()? {
            if r.name()? == "server-sig-algs" {
                if algorithms.is_some() {
                    return Err(wire::Error::Invalid);
                }
                let value = r.string()?;
                algorithms = Some(wire::names(value)?.to_owned());
            } else {
                r.string()?;
            }
        }
        Ok(algorithms)
    })
}

#[cfg(test)]
mod tests;
