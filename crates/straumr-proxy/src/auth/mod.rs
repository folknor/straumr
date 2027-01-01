//! Authentication schemes and the progression of one CONNECT login.
mod challenge;
mod digest;
mod exchange;
mod judgement;
mod nonces;
mod ntlm;
mod policy;
mod request;
mod route;
#[cfg(windows)]
mod sspi;
mod verdict;

use crate::credentials::LoginIdentity;
use crate::error::{HandshakeInput, Incompatibility, ProxyViolation};
use crate::proxy::Proxy;
use crate::secret::{LoginToken, SecretBuf};
use std::fmt;

pub(crate) use challenge::Challenges;
use digest::Session;
pub(crate) use exchange::Active;
pub(crate) use judgement::{Judgement, LoginAction, Refusal, Sent};
pub(crate) use nonces::{Answer, FollowUp, Nonces, Offer, Opening, Seen, Stale};
pub use ntlm::Ntlm;
pub use policy::{InvalidLoginHost, LoginPolicy};
pub use request::Disclosure;
pub(crate) use request::{Change, Prepared, PreparedStep, RequestLogin, Unsent};
pub(crate) use route::{Gate, RouteLogin, Selected};
#[cfg(windows)]
pub use sspi::{Sspi, SspiFailure, SspiOperation};
pub(crate) use verdict::LastVerdict;
pub use verdict::LoginVerdict;

/// As it is sent. That of a peer is compared without regard to case.
const DIGEST: &str = "Digest";

/// A scheme whose token exchange is bound to the connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum LoginScheme {
    Negotiate,
    Ntlm,
}
impl LoginScheme {
    pub fn name(self) -> &'static str {
        match self {
            Self::Negotiate => "Negotiate",
            Self::Ntlm => "NTLM",
        }
    }
    pub(crate) fn header(self, token: &[u8]) -> http::HeaderValue {
        let mut value = SecretBuf::default();
        value.push(self.name().as_bytes());
        value.push(b" ");
        value.push_base64(token);
        value.into_header().expect("Base64 fits in a field")
    }
}
/// Why a [`LoginProvider`] has no answer for a proxy.
///
/// All but the last are statements about this very login. An error of anything
/// else is [`Other`](Self::Other). A provider can use a connection of its own, and
/// what that one says of a proxy is not about this one, so `?` makes that of an
/// error of this crate.
#[non_exhaustive]
pub enum LoginError {
    /// There is no login for this proxy.
    AuthenticationRequired,
    /// The proxy refused this login.
    AuthenticationRejected,
    /// The provider refused it, or whom it asked, such as a domain controller, and
    /// this is what they said. If the login is one with the credentials of the
    /// proxy, it is remembered as refused and not tried again, so that it does not
    /// lock an account. Anything else that keeps a provider from answering is
    /// [`Other`](Self::Other), and is not remembered.
    Denied(straumr_base::SharedCause),
    /// The credentials cannot be used.
    Invalid(HandshakeInput),
    Unsupported(Incompatibility),
    /// What the proxy sent breaks the rules of the scheme.
    Protocol(ProxyViolation),
    Entropy(straumr_base::entropy::EntropyError),
    Other(straumr_base::SharedCause),
}
impl fmt::Debug for LoginError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AuthenticationRequired => f.write_str("AuthenticationRequired"),
            Self::AuthenticationRejected => f.write_str("AuthenticationRejected"),
            Self::Denied(e) => f
                .debug_tuple("Denied")
                .field(&straumr_base::Shown::new(&**e))
                .finish(),
            Self::Invalid(what) => f.debug_tuple("Invalid").field(what).finish(),
            Self::Unsupported(what) => f.debug_tuple("Unsupported").field(what).finish(),
            Self::Protocol(what) => f.debug_tuple("Protocol").field(what).finish(),
            Self::Entropy(e) => f.debug_tuple("Entropy").field(e).finish(),
            Self::Other(e) => f
                .debug_tuple("Other")
                .field(&straumr_base::Shown::new(&**e))
                .finish(),
        }
    }
}
impl fmt::Display for LoginError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AuthenticationRequired => f.write_str("there is no login for the proxy"),
            Self::AuthenticationRejected => {
                fmt::Display::fmt(&crate::error::HandshakeError::ExchangeRejected, f)
            }
            Self::Denied(_) => f.write_str(crate::error::HandshakeError::PROVIDER_DENIED),
            Self::Invalid(what) => write!(f, "invalid {what}"),
            Self::Unsupported(what) => write!(f, "unsupported: {what}"),
            Self::Protocol(what) => write!(f, "proxy protocol error: {what}"),
            Self::Entropy(_) => f.write_str("no random numbers for the login"),
            Self::Other(_) => f.write_str(crate::error::HandshakeError::PROVIDER_FAILED),
        }
    }
}
impl std::error::Error for LoginError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Protocol(ProxyViolation::HttpResponse(error)) => Some(error),
            Self::Entropy(error) => Some(error),
            Self::Other(error) | Self::Denied(error) => Some(&**error),
            _ => None,
        }
    }
}
impl straumr_base::QuotesNobody for LoginError {}
impl LoginError {
    /// A failure that says nothing about this login.
    pub fn other(cause: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> Self {
        Self::Other(straumr_base::SharedCause::from_error(cause))
    }
    /// [`Denied`](Self::Denied) for this reason.
    pub fn denied(cause: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> Self {
        Self::Denied(straumr_base::SharedCause::from_error(cause))
    }
}
impl From<crate::error::HandshakeError> for LoginError {
    fn from(error: crate::error::HandshakeError) -> Self {
        Self::other(error)
    }
}
impl From<std::io::Error> for LoginError {
    fn from(error: std::io::Error) -> Self {
        Self::other(error)
    }
}
impl LastVerdict {
    /// Interpret a provider failure with the identity and proof of this exchange.
    fn provider(
        &mut self,
        identity: LoginIdentity,
        proof: Proof,
        error: LoginError,
    ) -> crate::error::HandshakeError {
        use crate::error::HandshakeError as Error;
        match error {
            LoginError::AuthenticationRequired => Error::AuthenticationRequired,
            LoginError::AuthenticationRejected => {
                let reason = Refusal::exchange(identity.disclosed(proof));
                self.is(reason.verdict());
                reason.error()
            }
            LoginError::Denied(cause) => {
                if identity.is_configured() {
                    self.is(LoginVerdict::Refused);
                }
                Error::LoginDenied { identity, cause }
            }
            LoginError::Invalid(what) => Error::Invalid(what),
            LoginError::Unsupported(what) => Error::Unsupported(what),
            LoginError::Protocol(what) => Error::Protocol(what),
            LoginError::Entropy(error) => Error::Entropy(error),
            LoginError::Other(error) => Error::LoginProvider(error),
        }
    }
}

/// The client side of one login. It proves the user to the proxy. What proves
/// the proxy is TLS: a tunnel opens on a 2xx whether or not the proxy sent a
/// last token, since many leave it out.
pub trait Exchange: Send {
    fn initial(&mut self) -> Result<LoginOutput, LoginError>;
    fn respond(&mut self, challenge: &[u8]) -> Result<LoginOutput, LoginError>;
    /// A final server token can only complete or fail this exchange.
    /// The driver drops the exchange immediately after this call, even on error.
    fn finish(&mut self, token: &[u8]) -> Result<(), LoginError>;
}

/// The proof is a property of the bytes just produced.
pub struct LoginOutput {
    pub token: LoginToken,
    pub proof: Proof,
}

impl LoginIdentity {
    /// That of the password of this proxy, if it has one.
    pub fn configured(proxy: &Proxy) -> Option<Self> {
        proxy.http_password().is_some().then_some(Self::CONFIGURED)
    }
    fn disclosed(self, proof: Proof) -> bool {
        self.is_configured() && proof != Proof::None
    }
}

/// How far an [`Exchange`] has got with proving who the user is. It decides what the
/// proxy's next answer says about the credentials.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Proof {
    /// Nothing that depends on the credentials has been given out, such as after the
    /// first message of NTLM. The answer proves and refuses none.
    None,
    /// Something has, and there may be more to come.
    Partial,
    /// All of it has. A proxy that asks for a login once more has refused this one,
    /// whatever token it sends along.
    Complete,
}
/// Where Negotiate and NTLM tokens come from. On Windows `Sspi` asks the
/// operating system. `Ntlm` computes NTLMv2 everywhere. An application can
/// plug in its own.
pub trait LoginProvider: Send + Sync {
    /// Whether to log in to this proxy at all. Digest or Basic is then sent
    /// only when the proxy offers none of `schemes`.
    fn select(&self, proxy: &Proxy) -> Option<LoginIdentity>;
    /// What `start` can do, best first.
    fn schemes(&self) -> &[LoginScheme] {
        &[LoginScheme::Negotiate, LoginScheme::Ntlm]
    }
    fn start(&self, scheme: LoginScheme, proxy: &Proxy) -> Result<Box<dyn Exchange>, LoginError>;
}

/// Whether a token has the first message of NTLM in it, bare or inside of
/// Negotiate. That one is the same for every user.
#[cfg(any(windows, test))]
pub(crate) fn begins_ntlm(token: &[u8]) -> bool {
    let first = ntlm::first_message();
    token.windows(first.len()).any(|part| part == first)
}

fn draw(
    source: &dyn straumr_base::entropy::EntropySource,
    bytes: &mut [u8],
) -> std::result::Result<(), straumr_base::entropy::EntropyError> {
    source.try_fill(bytes).inspect_err(|_| {
        straumr_diagnostics::report!(straumr_diagnostics::EntropyEvent::EntropyUnavailable);
    })
}

pub(crate) fn windows_account(user: &str) -> (&str, &str) {
    // A UPN is passed intact with an empty domain.
    user.split_once('\\').unwrap_or(("", user))
}

/// Always release the resource, including when diagnostics are disabled.
/// A cleanup status cannot change the outcome of an exchange.
#[cfg(any(windows, test))]
fn release(operation: crate::model::SspiCleanup, call: impl FnOnce() -> i32) {
    let status = call();
    if status != 0 {
        straumr_diagnostics::report!(crate::telemetry::Event::ProxySspiCleanupFailed {
            operation,
            status
        });
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn each_cleanup_runs_once_and_only_failures_are_reported() {
        use crate::model::SspiCleanup::*;
        use crate::telemetry::Event;
        for operation in [
            FreeContextBuffer,
            DeleteSecurityContext,
            FreeCredentialsHandle,
        ] {
            let mut calls = 0;
            let (_, events) = straumr_diagnostics::gather(|| {
                for status in [0, -1] {
                    release(operation, || {
                        calls += 1;
                        status
                    });
                }
            });
            assert_eq!(calls, 2);
            assert_eq!(
                &*events,
                &[Event::ProxySspiCleanupFailed {
                    operation,
                    status: -1
                }]
            );
        }
    }

    use super::*;

    #[test]
    fn each_login_cause_is_protected_even_after_the_provider_returns() {
        use crate::{ConnectError, ConnectFailure, FailedRoute, RouteError, RouteTaken};
        use std::error::Error as _;
        use straumr_test_wait::hostile::Payload;

        let route = |login: LoginError| {
            let original =
                std::ptr::from_ref(login.source().unwrap().downcast_ref::<Payload>().unwrap());
            let handshake =
                LastVerdict::none().provider(LoginIdentity::INDEPENDENT, Proof::None, login);
            assert_eq!(
                original,
                std::ptr::from_ref(
                    handshake
                        .source()
                        .unwrap()
                        .downcast_ref::<Payload>()
                        .unwrap()
                )
            );
            FailedRoute {
                route: RouteTaken::Direct,
                error: RouteError::Handshake(handshake),
            }
        };
        let (denied, first) = Payload::counted();
        let (other, second) = Payload::counted();
        let error = ConnectError::new(
            ConnectFailure::Route(route(LoginError::denied(denied))),
            std::sync::Arc::new(vec![route(LoginError::other(other))]),
        );
        let error = std::io::Error::from(error);
        assert_eq!((first.count(), second.count()), (0, 0));
        drop(error);
        assert_eq!((first.count(), second.count()), (1, 1));

        let (cause, drops) = Payload::counted();
        let LoginError::Denied(held) = LoginError::denied(cause) else {
            panic!()
        };
        let last = held.clone();
        drop(held);
        assert_eq!(drops.count(), 0);
        let outer = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let _cause = last;
            panic!("outer");
        }))
        .unwrap_err();
        assert_eq!(outer.downcast_ref::<&str>(), Some(&"outer"));
        assert_eq!(drops.count(), 1);
    }

    #[test]
    fn login_refusal_and_provider_causes_survive_conversion() {
        for cause in [
            LoginError::AuthenticationRejected,
            LoginError::denied("private"),
            LoginError::other("private"),
        ] {
            let message = cause.to_string();
            assert!(!message.contains("private"));
            assert_eq!(
                LastVerdict::none()
                    .provider(LoginIdentity::INDEPENDENT, Proof::None, cause)
                    .to_string(),
                message
            );
        }
    }

    #[test]
    fn the_first_message_of_ntlm_is_found_in_what_wraps_it() {
        let first = b"NTLMSSP\0\x01\0\0\0flags".to_vec();
        let last = b"NTLMSSP\0\x03\0\0\0proof".to_vec();
        let wrapped = |inner: &[u8]| [b"\x60\x40\x06\x06", inner].concat();
        for (token, expected) in [
            (first.clone(), true),
            (wrapped(&first), true),
            (last.clone(), false),
            (wrapped(&last), false),
            (b"a ticket".to_vec(), false),
            (Vec::new(), false),
        ] {
            assert_eq!(begins_ntlm(&token), expected);
        }
    }
}
