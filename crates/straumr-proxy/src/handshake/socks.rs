//! SOCKS 4/4a and SOCKS 5 handshakes.
use crate::{
    Credentials, Error, Proxy, Result, Target,
    auth::{LoginVerdict, News},
    handshake::Phase,
    secret::SecretBuf,
};
use std::net::IpAddr;
use straumr_time::SocksReply;
use url::Host;

pub(super) struct Socks4 {
    reply: Vec<u8>,
    pub carries_user: bool,
}
impl Socks4 {
    pub fn new(proxy: &Proxy, target: &Target) -> Result<(Self, Phase)> {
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
            (None, _) => return Err(Error::Invalid(crate::InvalidInput::UnresolvedSocks4Target)),
            _ => {
                return Err(Error::Unsupported(
                    crate::UnsupportedFeature::Ipv6ThroughSocks4,
                ));
            }
        };
        // Proxy::with_credentials refused a NUL in the user and a password.
        if let Some(c) = &proxy.credentials {
            out.push(&c.user);
        }
        out.push(&[0]);
        if let Some(name) = name {
            out.push(name.as_bytes());
            out.push(&[0]);
        }

        let carries_user = proxy
            .credentials
            .as_ref()
            .is_some_and(|c| !c.user.is_empty());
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
            return Err(Error::Protocol(crate::ProxyViolation::Socks(
                crate::SocksViolation::NotAReply,
            )));
        }
        if let Some(&code) = self.reply.get(1)
            && let Err(reply) = crate::Socks4Reply::decode(code)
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

pub(super) struct Socks5 {
    state: State,
    request: SecretBuf,
    buf: Vec<u8>,
    pub news: News,
}
enum State {
    Method(Option<Credentials>),
    Login,
    Reply,
}

impl Socks5 {
    pub fn new(proxy: &Proxy, target: &Target) -> Result<(Self, Phase)> {
        if proxy.scheme().resolves_locally() && target.ip().is_none() {
            return Err(Error::Invalid(crate::InvalidInput::UnresolvedSocks5Target));
        }
        let methods = if proxy.has_credentials() {
            &[5, 2, 0, 2][..]
        } else {
            &[5, 1, 0]
        };
        let mut out = SecretBuf::default();
        out.push(methods);
        let this = Self {
            state: State::Method(proxy.credentials.clone()),
            request: Self::request(target)?,
            buf: Vec::new(),
            news: News::none(),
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
                out.push(&[1]);
                out.push(&v4.octets());
            }
            (Some(IpAddr::V6(v6)), _) => {
                out.push(&[4]);
                out.push(&v6.octets());
            }
            (None, _) => {
                let name = target.host();
                out.push(&[
                    3,
                    u8::try_from(name.len())
                        .map_err(|_| Error::Invalid(crate::InvalidInput::TargetHost))?,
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
            State::Reply => match *self.buf.as_slice() {
                [_, _, _, 1, ..] => 10,
                [_, _, _, 4, ..] => 22,
                [_, _, _, 3] => 5,
                [_, _, _, 3, n, ..] => 7 + usize::from(n),
                _ => 4,
            },
        };
        total - self.buf.len()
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
            return Err(Error::Protocol(crate::ProxyViolation::Socks(
                crate::SocksViolation::NotAReply,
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
                (0, _) => self.connect(),
                (2, Some(c)) => {
                    let lengths = c.socks_lengths()?;
                    let mut login = SecretBuf::with_capacity(3 + c.user.len() + c.password.len());
                    login.push(&[1, lengths.user.get()]);
                    login.push(&c.user);
                    login.push(&[lengths.password]);
                    login.push(&c.password);

                    self.state = State::Login;
                    Phase::send(login)
                }
                (0xff, _) => return Err(Error::AuthenticationRequired),
                _ => {
                    return Err(Error::Protocol(crate::ProxyViolation::Socks(
                        crate::SocksViolation::UnofferedLogin,
                    )));
                }
            },

            State::Login => {
                if code != 0 {
                    self.news.is(LoginVerdict::Refused);
                    return Err(Error::REFUSED);
                }
                self.news.is(LoginVerdict::Accepted);
                self.connect()
            }
            State::Reply => {
                if let Err(reply) = crate::Socks5Reply::decode(code) {
                    heard.reply = Some(super::Reply::SocksDestination);
                    return Err(Error::Socks(SocksReply::V5(reply)));
                }
                if self.buf.get(2).is_some_and(|&reserved| reserved != 0) {
                    return Err(Error::Protocol(crate::ProxyViolation::Socks(
                        crate::SocksViolation::Reserved,
                    )));
                }
                if self.buf.len() >= 4 && !matches!(self.buf[3], 1 | 3 | 4) {
                    return Err(Error::Protocol(crate::ProxyViolation::Socks(
                        crate::SocksViolation::AddressType,
                    )));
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
