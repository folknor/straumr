//! RFC 4252 client after encrypted acceptance of ssh-userauth.
//! The exchange owns login state. Dropping it drops any pending signing operation.
use crate::{
    limits,
    settings::{
        Credential, Login, LoginSigner, Scheme, Server, SignError, SignOp, SignProgress,
        SignRequest,
    },
    trust::PublicKey,
    wire::{self, Writer},
};
use std::{fmt, task::Context};
use straumr_base::wipe::Zeroizing;

mod identity;
mod reply;
mod request;
pub use identity::Identity;
pub use reply::{Banner, Expect, Reply, decode};

// GCM pads the body to 16. PACKET is aligned, with one length byte and
// at least four padding bytes inside it.
const MAX_PAYLOAD: usize = limits::PACKET - 5;

/// Constructed inside the connection only after service acceptance.
/// Never turn externally supplied exchange evidence into a destination.
pub(crate) struct Destination {
    pub(crate) server: Server,
    pub(crate) host: PublicKey,
    pub(crate) session: [u8; 32],
    pub(crate) algorithms: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method {
    NoCredentials,
    Password,
    PublicKey(Scheme),
}
impl Method {
    fn name(self) -> &'static str {
        match self {
            Self::NoCredentials => "none",
            Self::Password => "password",
            Self::PublicKey(_) => "publickey",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Attempt {
    /// Zero-based index in the application's original plan.
    pub slot: usize,
    pub method: Method,
}

#[derive(PartialEq, Eq)]
pub struct Refused {
    pub completed: Vec<Attempt>,
    pub last: Attempt,
    methods: String,
}
impl Refused {
    /// Latest server list, including methods unknown to this client.
    pub fn methods(&self) -> &str {
        &self.methods
    }
}
impl fmt::Debug for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Refused")
            .field("completed", &self.completed)
            .field("last", &self.last)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Unexpected,
    TooLong,
    BannerLimit,
    NoCommonSignature,
    Signer(SignError),
    InvalidSignature,
    PasswordChangeRequired,
    Refused(Refused),
    Closed,
}
type Result<T> = std::result::Result<T, Error>;
impl From<wire::Error> for Error {
    fn from(_: wire::Error) -> Self {
        Self::TooLong
    }
}

enum State {
    Choose,
    Selected(Attempt, Credential<Identity>),
    Signing(Attempt, request::Pending),
    Ready(Attempt, Zeroizing<Vec<u8>>),
    Writing(Attempt),
    Await(Attempt),
    MustSucceed(Attempt),
}

/// Snapshot at the first byte of a packet. Default covers reads made
/// before the service started, including read-ahead across acceptance.
#[derive(Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ReadMark(Option<Attempt>);

pub(crate) enum Event<'a> {
    Banner(Banner<'a>),
    Continue,
    Authenticated { server_sig_algs: Option<String> },
}

struct Active {
    dest: Destination,
    user: String,
    remaining: std::iter::Enumerate<std::vec::IntoIter<Credential<Identity>>>,
    state: State,
    banner_bytes: usize,
    completed: Vec<Attempt>,
    completed_keys: Vec<PublicKey>,
    current_key: Option<PublicKey>,
}

impl Active {
    fn choose(&mut self, methods: Option<&str>) -> bool {
        for (slot, credential) in self.remaining.by_ref() {
            let method = match &credential {
                Credential::NoCredentials => Method::NoCredentials,
                Credential::Password(_) => Method::Password,
                Credential::PublicKey(identity) => {
                    if self.completed_keys.contains(&identity.key) {
                        continue;
                    }
                    let Some(scheme) = identity.select(self.dest.algorithms.as_deref()) else {
                        continue;
                    };
                    Method::PublicKey(scheme)
                }
            };
            // "none" is explicitly configured and can never be advertised.
            if method != Method::NoCredentials
                && methods.is_some_and(|list| !list.split(',').any(|m| m == method.name()))
            {
                continue;
            }
            self.current_key = match &credential {
                Credential::PublicKey(i) => Some(i.key.clone()),
                _ => None,
            };
            self.state = State::Selected(Attempt { slot, method }, credential);
            return true;
        }
        false
    }

    fn mark(&self) -> ReadMark {
        ReadMark(match self.state {
            State::Await(a) | State::MustSucceed(a) => Some(a),
            _ => None,
        })
    }
}

/// An error or success consumes all credentials and pending work.
pub(crate) struct Machine(Option<Active>);
impl Machine {
    pub(crate) fn start(plan: Login<Identity>, dest: Destination) -> Self {
        let (user, attempts) = plan.into_parts();
        Self(Some(Active {
            dest,
            user,
            remaining: attempts.into_iter().enumerate(),
            state: State::Choose,
            banner_bytes: 0,
            completed: Vec::new(),
            completed_keys: Vec::new(),
            current_key: None,
        }))
    }

    /// Start once and poll immediately. Repeat with the latest waker
    /// while signing, including while transport output is suspended.
    pub(crate) fn advance(&mut self, cx: &mut Context<'_>) -> Result<()> {
        let mut a = self.0.take().ok_or(Error::Closed)?;
        if matches!(a.state, State::Choose) && !a.choose(None) {
            return Err(Error::NoCommonSignature);
        }
        if let State::Selected(attempt, credential) = a.state {
            a.state = request::prepare(&a.user, credential, attempt, &a.dest)?;
        }
        if let State::Signing(attempt, pending) = a.state {
            a.state = pending.resume(attempt, cx)?;
        }
        self.0 = Some(a);
        Ok(())
    }
    pub(crate) fn signing(&self) -> bool {
        self.0
            .as_ref()
            .is_some_and(|a| matches!(a.state, State::Signing(..)))
    }

    /// Take once when the send gate opens. Encrypt and drop immediately.
    pub(crate) fn take_payload(&mut self) -> Option<Zeroizing<Vec<u8>>> {
        let a = self.0.as_mut()?;
        let State::Ready(attempt, bytes) = &mut a.state else {
            return None;
        };
        let bytes = std::mem::replace(bytes, Zeroizing::new(Vec::new()));
        a.state = State::Writing(*attempt);
        Some(bytes)
    }

    /// Only after the write that settled the last byte of the packet tag.
    pub(crate) fn sent(&mut self) -> Result<()> {
        let mut a = self.0.take().ok_or(Error::Closed)?;
        let State::Writing(attempt) = a.state else {
            return Err(Error::Unexpected);
        };
        a.state = State::Await(attempt);
        self.0 = Some(a);
        Ok(())
    }

    pub(crate) fn read_mark(&self) -> ReadMark {
        self.0.as_ref().map(Active::mark).unwrap_or_default()
    }

    /// While true, route the very next packet here before transport
    /// dispatch (including IGNORE, DEBUG and renewal), or terminate.
    pub(crate) fn requires_success(&self) -> bool {
        self.0
            .as_ref()
            .is_some_and(|a| matches!(a.state, State::MustSucceed(_)))
    }

    pub(crate) fn input<'a>(&mut self, payload: &'a [u8], mark: ReadMark) -> Result<Event<'a>> {
        let mut a = self.0.take().ok_or(Error::Closed)?;
        let expect = match a.state {
            State::MustSucceed(_) if mark != a.mark() => return Err(Error::Unexpected),
            State::MustSucceed(_) => Expect::SuccessOnly,
            State::Await(attempt) if mark == a.mark() => Expect::Response(attempt.method),
            _ => Expect::BannerOnly,
        };
        let event = match decode(payload, expect).map_err(|_| Error::Unexpected)? {
            Reply::Banner(b) => {
                // Include both strings and framing, so empty banners also cost space.
                a.banner_bytes += payload.len();
                if a.banner_bytes > limits::BANNER_BYTES {
                    return Err(Error::BannerLimit);
                }
                Event::Banner(b)
            }
            Reply::Extensions(algorithms) => {
                let State::Await(attempt) = a.state else {
                    return Err(Error::Unexpected);
                };
                a.dest.algorithms = algorithms.map(str::to_owned);
                a.state = State::MustSucceed(attempt);
                Event::Continue
            }
            Reply::Failure { methods, partial } => {
                let State::Await(last) = a.state else {
                    return Err(Error::Unexpected);
                };
                if partial {
                    a.completed.push(last);
                    if let Some(key) = a.current_key.take() {
                        a.completed_keys.push(key);
                    }
                }
                if !a.choose(Some(methods)) {
                    return Err(Error::Refused(Refused {
                        completed: a.completed,
                        last,
                        methods: methods.to_owned(),
                    }));
                }
                Event::Continue
            }
            Reply::Success => {
                return Ok(Event::Authenticated {
                    server_sig_algs: a.dest.algorithms,
                });
            }
            Reply::PasswordChangeRequired => return Err(Error::PasswordChangeRequired),
        };
        self.0 = Some(a);
        Ok(event)
    }
}

#[cfg(test)]
mod tests;
