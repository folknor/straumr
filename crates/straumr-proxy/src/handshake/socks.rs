//! SOCKS 4/4a and SOCKS 5 handshakes.
use crate::auth::{LastVerdict, LoginVerdict};
use crate::error::{HandshakeError as Error, HandshakeResult as Result};
use crate::handshake::Phase;
use crate::proxy::Proxy;
use crate::secret::SecretBuf;
use crate::socks::SocksReply;
use crate::target::Target;
use std::net::IpAddr;
use url::Host;

pub(super) struct Socks4 {
    reply: Vec<u8>,
    pub carries_user: bool,
}
impl Socks4 {
    pub fn new(
        proxy: &Proxy,
        target: &Target,
        user: Option<&crate::credentials::SocksUser>,
    ) -> Result<(Self, Phase)> {
        let mut out = SecretBuf::default();
        out.push(&[4, 1]);
        out.push(&target.port().to_be_bytes());
        let name = match (target.ip(), target.host.identity()) {
            // In 4a the marker is never a literal destination. Send even
            // a numeric host in that range in the trailing name field.
            (Some(IpAddr::V4(v4)), _)
                if !proxy.scheme().resolves_locally()
                    && matches!(v4.octets(), [0, 0, 0, 1..=255]) =>
            {
                out.push(&[0, 0, 0, 1]);
                Some(v4.to_string())
            }
            (Some(IpAddr::V4(v4)), _) => {
                out.push(&v4.octets());
                None
            }
            (None, Host::Domain(name)) if !proxy.scheme().resolves_locally() => {
                // 0.0.0.x with x set announces a name after the user.
                out.push(&[0, 0, 0, 1]);
                Some(name.clone())
            }
            (None, _) => {
                return Err(Error::Invalid(
                    crate::error::HandshakeInput::UnresolvedSocks4Target,
                ));
            }
            _ => {
                return Err(Error::Unsupported(
                    crate::error::Incompatibility::Ipv6ThroughSocks4,
                ));
            }
        };
        // Proxy::with_credentials refused a NUL in the user and a password.
        if let Some(c) = user {
            out.push(c.bytes());
        }
        out.push(&[0]);
        if let Some(name) = name {
            out.push(name.as_bytes());
            out.push(&[0]);
        }

        let carries_user = user.is_some_and(|c| !c.bytes().is_empty());
        Ok((
            Self {
                reply: Vec::with_capacity(8),
                carries_user,
            },
            Phase::send(out),
        ))
    }
    pub fn needed(&self) -> usize {
        8 - self.reply.len()
    }
    pub fn receive(&mut self, bytes: &[u8], heard: &mut super::Observation) -> Result<Phase> {
        self.reply.extend_from_slice(bytes);
        if self.reply[0] != 0 {
            return Err(Error::Protocol(crate::error::ProxyViolation::Socks(
                crate::error::SocksViolation::NotAReply,
            )));
        }
        if let Some(&code) = self.reply.get(1)
            && let Err(reply) = crate::socks::Socks4Reply::decode(code)
        {
            heard.reply = Some(super::Reply::SocksDestination);
            return Err(Error::Socks(SocksReply::V4(reply)));
        }
        Ok(if self.needed() == 0 {
            heard.reply = Some(super::Reply::SocksDestination);
            Phase::Open
        } else {
            Phase::Read
        })
    }
}

const ANONYMOUS: u8 = 0;
const PASSWORD: u8 = 2;
const NO_METHOD: u8 = 0xff;

#[derive(Clone, Copy)]
#[repr(u8)]
enum AddressType {
    V4 = 1,
    Name = 3,
    V6 = 4,
}
impl AddressType {
    fn parse(byte: u8) -> Result<Self> {
        match byte {
            1 => Ok(Self::V4),
            3 => Ok(Self::Name),
            4 => Ok(Self::V6),
            _ => Err(Error::Protocol(crate::error::ProxyViolation::Socks(
                crate::error::SocksViolation::AddressType,
            ))),
        }
    }
    fn reply_len(self, length: Option<&u8>) -> usize {
        match self {
            Self::V4 => 10,
            Self::V6 => 22,
            Self::Name => length.map_or(5, |&n| 7 + usize::from(n)),
        }
    }
}
pub(super) struct Socks5 {
    state: State,
    request: SecretBuf,
    buf: Vec<u8>,
    address: Option<AddressType>,
    pub news: LastVerdict,
}
enum State {
    Method(Option<crate::credentials::SocksPassword>),
    Login,
    Reply,
}

impl Socks5 {
    pub fn new(
        proxy: &Proxy,
        target: &Target,
        login: Option<crate::credentials::SocksPassword>,
    ) -> Result<(Self, Phase)> {
        if proxy.scheme().resolves_locally() && target.ip().is_none() {
            return Err(Error::Invalid(
                crate::error::HandshakeInput::UnresolvedSocks5Target,
            ));
        }
        let methods = if login.is_some() {
            &[5, 2, ANONYMOUS, PASSWORD][..]
        } else {
            &[5, 1, ANONYMOUS]
        };
        let mut out = SecretBuf::default();
        out.push(methods);
        let this = Self {
            state: State::Method(login),
            request: Self::request(target)?,
            buf: Vec::new(),
            address: None,
            news: LastVerdict::none(),
        };
        Ok((this, Phase::send(out)))
    }

    pub fn login(&self) -> bool {
        matches!(self.state, State::Login)
    }

    fn request(target: &Target) -> Result<SecretBuf> {
        let mut out = SecretBuf::default();
        out.push(&[5, 1, 0]);
        match (target.ip(), target.host.identity()) {
            (Some(IpAddr::V4(v4)), _) => {
                out.push(&[AddressType::V4 as u8]);
                out.push(&v4.octets());
            }
            (Some(IpAddr::V6(v6)), _) => {
                out.push(&[AddressType::V6 as u8]);
                out.push(&v6.octets());
            }
            (None, _) => {
                let name = target.host();
                out.push(&[
                    AddressType::Name as u8,
                    u8::try_from(name.len())
                        .map_err(|_| Error::Invalid(crate::error::HandshakeInput::TargetHost))?,
                ]);
                out.push(name.as_bytes());
            }
        }
        out.push(&target.port().to_be_bytes());

        Ok(out)
    }

    pub fn needed(&self) -> usize {
        let total = match self.state {
            State::Method(_) | State::Login => 2,
            State::Reply => self
                .address
                .map_or(4, |kind| kind.reply_len(self.buf.get(4))),
        };
        total.saturating_sub(self.buf.len())
    }

    pub fn receive(&mut self, bytes: &[u8], heard: &mut super::Observation) -> Result<Phase> {
        self.buf.extend_from_slice(bytes);
        // The login has its own subnegotiation version (RFC 1929 section 2), but
        // some servers put that of SOCKS there. Only the status says how it went.
        let known = match self.buf[0] {
            5 => true,
            1 => self.login(),
            _ => false,
        };
        if !known {
            return Err(Error::Protocol(crate::error::ProxyViolation::Socks(
                crate::error::SocksViolation::NotAReply,
            )));
        }
        let Some(&code) = self.buf.get(1) else {
            return Ok(Phase::Read);
        };
        heard.reply = match self.state {
            State::Method(_) => Some(super::Reply::SocksMethod),
            State::Login => Some(super::Reply::SocksPassword),
            State::Reply => None,
        };
        let phase = match &self.state {
            State::Method(credentials) => match (code, credentials) {
                (ANONYMOUS, _) => self.connect(),
                (PASSWORD, Some(c)) => {
                    let login = c.encode();
                    self.state = State::Login;
                    Phase::send(login)
                }
                (NO_METHOD, _) => return Err(Error::AuthenticationRequired),
                _ => {
                    return Err(Error::Protocol(crate::error::ProxyViolation::Socks(
                        crate::error::SocksViolation::UnofferedLogin,
                    )));
                }
            },

            State::Login => {
                if code != 0 {
                    let refusal = crate::auth::Refusal::Password;
                    self.news.is(refusal.verdict());
                    return Err(refusal.error());
                }
                self.news.is(LoginVerdict::Accepted);
                self.connect()
            }
            State::Reply => {
                if let Err(reply) = crate::socks::Socks5Reply::decode(code) {
                    heard.reply = Some(super::Reply::SocksDestination);
                    return Err(Error::Socks(SocksReply::V5(reply)));
                }
                if self.buf.get(2).is_some_and(|&reserved| reserved != 0) {
                    return Err(Error::Protocol(crate::error::ProxyViolation::Socks(
                        crate::error::SocksViolation::Reserved,
                    )));
                }
                if self.address.is_none()
                    && let Some(&kind) = self.buf.get(3)
                {
                    self.address = Some(AddressType::parse(kind)?);
                }
                if self.needed() > 0 {
                    return Ok(Phase::Read);
                }
                heard.reply = Some(super::Reply::SocksDestination);
                Phase::Open
            }
        };
        heard.release_turn =
            matches!(phase, Phase::Send { .. }) && matches!(self.state, State::Reply);
        self.buf.clear();
        Ok(phase)
    }

    fn connect(&mut self) -> Phase {
        self.state = State::Reply;
        Phase::send(std::mem::take(&mut self.request))
    }
}
