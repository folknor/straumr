//! Protocol dispatch, output cursor and handshake-wide byte budget.
mod connect;
mod socks;

use crate::auth::{LoginProvider, LoginVerdict, Nonces};
use crate::error::{HandshakeError as Error, HandshakeResult as Result};
use crate::proxy::Proxy;
use crate::secret::SecretBuf;
use crate::target::Target;
use crate::tuning::handshake::{HANDSHAKE_BYTES, HEAD_BYTES, LOGIN_REQUESTS};
use std::{fmt, num::NonZeroUsize, sync::Arc};
use straumr_http_core::Limits as HttpLimits;

/// What the driver has to do next. `Debug` shows no bytes, since they can hold a
/// password.
#[derive(PartialEq, Eq)]
pub enum Step<'a> {
    /// Write some of these bytes, then call `sent`.
    Send {
        bytes: &'a [u8],
        disclosure: crate::auth::Disclosure,
    },
    /// Flush the stream, then call `flushed`. The proxy may be waiting for what a
    /// stream still holds, so nothing is read before that.
    Flush,
    /// Read at least one and at most this many bytes, then call `received`,
    /// or `eof` at the end of the stream. No valid reply ends in fewer bytes
    /// than this, so the first byte of the tunnel is never read here.
    Receive(usize),
    /// Call `log_in`. That can ask the `LoginProvider`, which may take its time and
    /// may try the credentials, so whoever has a limit on either looks at it first.
    /// Several can follow each other.
    Login { needs_credentials: bool },
    /// Open a fresh connection to the same proxy, then call `reconnected`.
    Reconnect,
    /// The connection is the tunnel.
    Open,
    /// A prior error ended this handshake.
    Failed,
}

impl fmt::Debug for Step<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Send { bytes, .. } => write!(f, "Send({} bytes)", bytes.len()),
            Self::Flush => f.write_str("Flush"),
            Self::Receive(max) => f.debug_tuple("Receive").field(max).finish(),
            Self::Login { .. } => f.write_str("Login"),
            Self::Reconnect => f.write_str("Reconnect"),
            Self::Open => f.write_str("Open"),
            Self::Failed => f.write_str("Failed"),
        }
    }
}

/// Bounds on what a proxy may send, apart from any time limit.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    response: HttpLimits,
    total: NonZeroUsize,
    legs: NonZeroUsize,
}

/// Inputs checked together when constructing handshake limits.
#[derive(Clone, Copy, Debug)]
pub struct HandshakeBudget {
    pub head_bytes: usize,
    pub total_bytes: usize,
    pub login_requests: usize,
}

impl Limits {
    /// Configures the byte budget for one response head, the total bytes read
    /// across the handshake (including reconnections), and the request budget
    /// for a login (including the initial CONNECT).
    ///
    /// The head budget must be between 16 bytes and 16 MiB, inclusive. Below the
    /// defaults of the core for the trailers and the chunk framing of a reply it
    /// lowers those as well, and above them it leaves them as they are.
    /// The total and request budgets must both be nonzero.
    pub fn new(budget: HandshakeBudget) -> Result<Self> {
        let HandshakeBudget {
            head_bytes,
            total_bytes,
            login_requests,
        } = budget;
        let total = NonZeroUsize::new(total_bytes)
            .ok_or(Error::Invalid(crate::error::HandshakeInput::TotalLimit))?;
        let legs = NonZeroUsize::new(login_requests)
            .ok_or(Error::Invalid(crate::error::HandshakeInput::LoginLimit))?;
        let response = HttpLimits::for_head(straumr_http_core::ByteCount(head_bytes))
            .map_err(Error::InvalidLimit)?
            // The total bounds what is read. As a limit on the declared length it
            // would hide what the head says.
            .with_max_body(straumr_http_core::BodyLimit(u64::MAX));
        Ok(Self {
            response,
            total,
            legs,
        })
    }

    /// Maximum bytes in one response head.
    pub fn head_bytes(&self) -> usize {
        self.response.max_head_bytes().0
    }

    /// Maximum bytes read across the handshake.
    pub fn total_bytes(&self) -> usize {
        self.total.get()
    }

    /// Maximum requests for one login, including the initial CONNECT.
    pub fn login_requests(&self) -> usize {
        self.legs.get()
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self::new(HandshakeBudget {
            head_bytes: HEAD_BYTES,
            total_bytes: HANDSHAKE_BYTES,
            login_requests: LOGIN_REQUESTS,
        })
        .expect("valid default proxy limits")
    }
}

/// The complete decision heard from the proxy on this transition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reply {
    Connect,
    SocksMethod,
    SocksPassword,
    SocksDestination,
}

/// One fact learned by a handshake. A single reply can establish all three.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Observation {
    Answered(Reply),
    Judged(LoginVerdict),
    /// SOCKS has finished negotiating authentication, possibly without a password.
    PasswordDone,
}

#[derive(Default)]
struct Evidence {
    reply: Option<Reply>,
    login: Option<LoginVerdict>,
    password_done: bool,
}

/// A standalone tunnel handshake. Separate handshakes do not coordinate password
/// attempts, remember refusals or share Digest challenges. The connector does that
/// for attempts with the same login.
pub struct Handshake {
    observation: Evidence,
    protocol: Protocol,
    phase: Phase,
    left: usize,
}

enum Protocol {
    Connect(Box<connect::Connect>),
    Socks4(socks::Socks4),
    Socks5(socks::Socks5),
}

enum Phase {
    /// The bytes are wiped as soon as the last of them is taken.
    Send {
        bytes: SecretBuf,
        offset: usize,
    },
    Flush,
    Read,
    Login(Box<connect::Due>),
    Reconnect(SecretBuf),
    Open,
    Failed,
}

impl Phase {
    fn send(bytes: SecretBuf) -> Self {
        Self::Send { bytes, offset: 0 }
    }
}

impl Handshake {
    /// Supplies entropy for HTTP Digest client nonces.
    pub fn with_entropy(mut self, entropy: straumr_base::entropy::SharedEntropy) -> Self {
        if let Protocol::Connect(connect) = &mut self.protocol {
            connect.entropy = entropy;
        }
        self
    }

    /// A tunnel to `target` through `proxy`. For a scheme that resolves
    /// locally, the host of `target` has to be an address already.
    pub fn new(proxy: &Proxy, target: &Target) -> Result<Self> {
        Self::with(proxy, target, Limits::default(), None)
    }
    pub fn with(
        proxy: &Proxy,
        target: &Target,
        limits: Limits,
        // shared: Take the reference into Shared on entry.
        provider: Option<Arc<dyn LoginProvider>>,
    ) -> Result<Self> {
        let login = crate::auth::RouteLogin::select(proxy, provider.map(straumr_base::Shared::new));
        Self::selected(
            proxy,
            target,
            limits,
            login,
            straumr_base::entropy::SharedEntropy::default(),
            Arc::default(),
        )
    }

    pub(crate) fn selected(
        proxy: &Proxy,
        target: &Target,
        limits: Limits,
        login: crate::auth::RouteLogin,
        entropy: straumr_base::entropy::SharedEntropy,
        nonces: Arc<Nonces>,
    ) -> Result<Self> {
        let left = limits.total_bytes();
        let (protocol, phase) = match login {
            crate::credentials::Login::Http(http) => {
                let (connect, phase) =
                    connect::Connect::new(proxy, target, limits, http, entropy, nonces)?;
                (Protocol::Connect(Box::new(connect)), phase)
            }
            crate::credentials::Login::Socks4(login) => {
                let (socks, phase) = socks::Socks4::new(proxy, target, login.as_ref())?;
                (Protocol::Socks4(socks), phase)
            }
            crate::credentials::Login::Socks5(login) => {
                let (socks, phase) = socks::Socks5::new(proxy, target, login)?;
                (Protocol::Socks5(socks), phase)
            }
        };
        Ok(Self {
            observation: Evidence::default(),
            protocol,
            phase,
            left,
        })
    }

    /// Ask again immediately before each write, including after a pending write.
    /// A change to the login can replace a request until its first byte goes out.
    /// An error ends the handshake.
    pub fn step(&mut self) -> Result<Step<'_>> {
        if let Err(error) = self.before_write() {
            self.fail();
            return Err(error);
        }
        Ok(self.current())
    }
    fn current(&self) -> Step<'_> {
        match &self.phase {
            Phase::Send { bytes, offset } => Step::Send {
                bytes: &bytes[*offset..],
                disclosure: self.disclosure(),
            },
            Phase::Read => {
                let needed = match &self.protocol {
                    Protocol::Connect(h) => h.needed(),
                    Protocol::Socks4(h) => h.needed(),
                    Protocol::Socks5(h) => h.needed(),
                };
                Step::Receive(needed.min(self.left))
            }
            Phase::Flush => Step::Flush,
            Phase::Login(due) => Step::Login {
                needs_credentials: due.needs_credentials(),
            },
            Phase::Reconnect(_) => Step::Reconnect,
            Phase::Open => Step::Open,
            Phase::Failed => Step::Failed,
        }
    }

    fn misuse(&mut self) -> Result<()> {
        self.fail();
        Err(Error::Misuse(crate::error::Misuse::OutOfOrder))
    }

    /// Acknowledge a nonempty prefix of the outstanding write. Misuse is terminal.
    pub fn sent(&mut self, n: usize) -> Result<()> {
        let Phase::Send { bytes, offset } = &mut self.phase else {
            return self.misuse();
        };
        if n == 0 || n > bytes.len() - *offset {
            return self.misuse();
        }
        *offset += n;
        if *offset == bytes.len() {
            self.phase = Phase::Flush;
        }
        Ok(())
    }

    pub fn flushed(&mut self) -> Result<()> {
        if !matches!(self.phase, Phase::Flush) {
            return self.misuse();
        }
        self.phase = Phase::Read;
        Ok(())
    }

    /// Prepare the answer to the proxy's challenge. An error is final.
    pub fn log_in(&mut self) -> Result<()> {
        self.observation = Evidence::default();
        let result = match (
            std::mem::replace(&mut self.phase, Phase::Failed),
            &mut self.protocol,
        ) {
            (Phase::Login(due), Protocol::Connect(h)) => h.log_in(*due),
            _ => Err(Error::Misuse(crate::error::Misuse::OutOfOrder)),
        };
        self.settle(result)
    }

    /// The login has these nonces, from its turn to use the credentials on.
    // Only the connector can tie a nonce history to its login and proxy.
    pub(crate) fn share(&mut self, nonces: Arc<Nonces>) {
        if let Protocol::Connect(connect) = &mut self.protocol {
            connect.share(nonces);
        }
    }

    /// The stream is broken, and no other one takes its place.
    pub(crate) fn fail(&mut self) {
        self.phase = Phase::Failed;
        // An answer that was made and never goes out. What the login has learned stays,
        // since it is still to be asked for.
        if let Protocol::Connect(connect) = &mut self.protocol {
            connect.abandon();
        }
    }

    /// An error is final. Do not start another request when the current
    /// reply has already used the last byte of the total budget.
    pub fn received(&mut self, bytes: &[u8]) -> Result<()> {
        self.observation = Evidence::default();
        let result = self.accept(bytes);
        self.settle(result)
    }

    fn settle(&mut self, result: Result<Phase>) -> Result<()> {
        let result = result.and_then(|phase| {
            if self.left == 0
                && !matches!(phase, Phase::Open)
                && !matches!(&phase,Phase::Login(due) if matches!(**due,connect::Due::Finish{..}))
            {
                return Err(Error::Protocol(crate::error::ProxyViolation::ReplyTooLong));
            }
            self.phase = phase;
            Ok(())
        });
        self.observation.login = self.news();
        if let Err(error) = &result {
            if let Protocol::Connect(connect) = &mut self.protocol {
                connect.failed(error);
            }
            self.fail();
        }
        result
    }

    fn accept(&mut self, bytes: &[u8]) -> Result<Phase> {
        let max = match self.current() {
            Step::Receive(max) => max,
            Step::Failed => return Err(Error::Misuse(crate::error::Misuse::OutOfOrder)),
            _ => return Err(Error::Misuse(crate::error::Misuse::BytesBeforeRequest)),
        };
        if bytes.is_empty() || bytes.len() > max {
            return Err(Error::Misuse(crate::error::Misuse::OutOfOrder));
        }
        self.left -= bytes.len();
        match &mut self.protocol {
            Protocol::Connect(h) => h.receive(bytes, &mut self.observation),
            Protocol::Socks4(h) => h.receive(bytes, &mut self.observation),
            Protocol::Socks5(h) => h.receive(bytes, &mut self.observation),
        }
    }

    /// The proxy closed the connection.
    pub fn eof(&mut self) -> Error {
        self.fail();
        Error::Closed
    }

    pub fn reconnected(&mut self) -> Result<()> {
        if let Phase::Reconnect(bytes) = &mut self.phase {
            self.phase = Phase::send(std::mem::take(bytes));
            Ok(())
        } else {
            self.misuse()
        }
    }

    fn disclosure(&self) -> crate::auth::Disclosure {
        use crate::auth::Disclosure;
        if !matches!(self.phase, Phase::Send { .. }) {
            return Disclosure::Public;
        }
        match &self.protocol {
            Protocol::Connect(h) => h.disclosure(),
            Protocol::Socks4(h) if h.carries_user => Disclosure::Private,
            Protocol::Socks5(h) if h.login() => Disclosure::Password,
            Protocol::Socks4(_) | Protocol::Socks5(_) => Disclosure::Public,
        }
    }

    /// Asked right before a write. What is to be sent can have been made before
    /// another request learned something of this login.
    fn before_write(&mut self) -> Result<()> {
        let untouched = match &self.phase {
            Phase::Send { offset, .. } => *offset == 0,
            _ => return Ok(()),
        };
        if let Protocol::Connect(h) = &mut self.protocol
            && let Some(bytes) = h.before_write(untouched)?
        {
            self.phase = Phase::send(bytes);
        }
        Ok(())
    }

    /// All facts from the most recent call to `received` or `log_in`, even
    /// if it failed. Process them in order before acting on that result.
    pub fn observations(&self) -> impl Iterator<Item = Observation> + use<> {
        let evidence = &self.observation;
        [
            evidence.reply.map(Observation::Answered),
            evidence.login.map(Observation::Judged),
            evidence.password_done.then_some(Observation::PasswordDone),
        ]
        .into_iter()
        .flatten()
    }

    pub(crate) fn receiving(&self) -> bool {
        matches!(self.phase, Phase::Read)
    }

    /// An HTTP proxy may open a tunnel without examining the credentials,
    /// which this cannot distinguish from a successful login.
    pub fn accepted(&self) -> bool {
        self.verdict() == LoginVerdict::Accepted
    }

    fn verdict(&self) -> LoginVerdict {
        match &self.protocol {
            Protocol::Connect(h) => h.news.verdict(),
            Protocol::Socks4(_) => LoginVerdict::Unknown,
            Protocol::Socks5(h) => h.news.verdict(),
        }
    }

    /// What was learned about the credentials since this was last asked.
    fn news(&mut self) -> Option<LoginVerdict> {
        match &mut self.protocol {
            Protocol::Connect(h) => h.news.take(),
            Protocol::Socks4(_) => None,
            Protocol::Socks5(h) => h.news.take(),
        }
    }
}

impl fmt::Debug for Handshake {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let protocol = match self.protocol {
            Protocol::Connect(_) => "CONNECT",
            Protocol::Socks4(_) => "SOCKS4",
            Protocol::Socks5(_) => "SOCKS5",
        };
        f.debug_struct("Handshake")
            .field("protocol", &protocol)
            .field("remaining", &self.left)
            .finish_non_exhaustive()
    }
}
