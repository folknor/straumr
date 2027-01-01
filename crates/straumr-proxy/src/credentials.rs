//! The logins that a proxy can be configured with, as values. How one is proven to a proxy is the
//! business of `auth`.
use crate::error::{LookupError as Error, LookupResult as Result};
use crate::secret::SecretBuf;
use std::{convert::Infallible, fmt, sync::Arc};

/// As it is sent. That of a peer is compared without regard to case.
pub(crate) const BASIC: &str = "Basic";

/// A user name and password as raw bytes. Debug shows neither. Both are overwritten
/// with zeros when this is dropped, but not the copies that others made.
#[derive(Clone)]
pub struct Credentials {
    pub(crate) user: straumr_base::wipe::Zeroizing<Vec<u8>>,
    pub(crate) password: straumr_base::wipe::Zeroizing<Vec<u8>>,
}
impl PartialEq for Credentials {
    fn eq(&self, other: &Self) -> bool {
        *self.user == *other.user && *self.password == *other.password
    }
}
impl Eq for Credentials {}
impl Credentials {
    /// A Windows account is written `DOMAIN\user` or `user@REALM`.
    pub fn new(user: impl Into<Vec<u8>>, password: impl Into<Vec<u8>>) -> Self {
        Self {
            user: straumr_base::wipe::Zeroizing::new(user.into()),
            password: straumr_base::wipe::Zeroizing::new(password.into()),
        }
    }
    /// The `Proxy-Authorization` value.
    pub(crate) fn basic(&self) -> crate::error::HandshakeResult<http::HeaderValue> {
        let invalid = || {
            crate::error::HandshakeError::Invalid(crate::error::HandshakeInput::BasicCredentials)
        };
        // RFC 7617 cannot express these, so the proxy would read another login.
        if self.user.contains(&b':')
            || self
                .user
                .iter()
                .chain(self.password.iter())
                .any(u8::is_ascii_control)
        {
            return Err(invalid());
        }
        let mut pair = straumr_base::wipe::Zeroizing::new(Vec::with_capacity(
            self.user.len() + 1 + self.password.len(),
        ));
        pair.extend_from_slice(&self.user);
        pair.push(b':');
        pair.extend_from_slice(&self.password);
        let mut value = SecretBuf::default();
        value.push(BASIC.as_bytes());
        value.push(b" ");
        value.push_base64(&pair);
        value.into_header().map_err(|_| invalid())
    }
}

#[derive(Clone)]
pub(crate) struct SocksUser(straumr_base::wipe::Zeroizing<Vec<u8>>);
impl PartialEq for SocksUser {
    fn eq(&self, other: &Self) -> bool {
        *self.0 == *other.0
    }
}
impl Eq for SocksUser {}
impl SocksUser {
    pub fn new(credentials: Credentials) -> Result<Self> {
        if credentials.user.contains(&0) {
            return Err(Error::Invalid(crate::error::InvalidInput::SocksCredentials));
        }
        if !credentials.password.is_empty() {
            return Err(Error::Unsupported(
                crate::error::UnsupportedFeature::Socks4Password,
            ));
        }
        Ok(Self(credentials.user))
    }
    pub fn bytes(&self) -> &[u8] {
        &self.0
    }
}

/// Only constructed together with the lengths used on the wire.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct SocksPassword {
    credentials: Arc<Credentials>,
    user: std::num::NonZeroU8,
    password: u8,
}
impl SocksPassword {
    pub fn new(credentials: Credentials) -> Result<Self> {
        // RFC 1929 has one length octet per field. Like curl we allow
        // an empty password for socks5h://user@host.
        let invalid = || Error::Invalid(crate::error::InvalidInput::SocksCredentials);
        let user = u8::try_from(credentials.user.len())
            .ok()
            .and_then(std::num::NonZeroU8::new)
            .ok_or_else(invalid)?;
        let password = u8::try_from(credentials.password.len()).map_err(|_| invalid())?;
        Ok(Self {
            credentials: Arc::new(credentials),
            user,
            password,
        })
    }
    pub fn credentials(&self) -> &Arc<Credentials> {
        &self.credentials
    }
    pub fn encode(&self) -> SecretBuf {
        let mut out =
            SecretBuf::with_capacity(3 + usize::from(self.user.get()) + usize::from(self.password));
        out.push(&[1, self.user.get()]);
        out.push(&self.credentials.user);
        out.push(&[self.password]);
        out.push(&self.credentials.password);
        out
    }
}
impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Credentials(***)")
    }
}

/// What a proxy is configured with, by the protocol that it speaks. A configured login cannot have
/// a provider: choosing one for an attempt adds that possibility, and only for HTTP.
#[derive(Clone, PartialEq, Eq)]
pub(crate) enum Login<P = Infallible> {
    Http(HttpLogin<P>),
    Socks4(Option<SocksUser>),
    Socks5(Option<SocksPassword>),
}
#[derive(Clone, PartialEq, Eq)]
pub(crate) enum HttpLogin<P = Infallible> {
    Anonymous,
    Header(http::HeaderValue),
    Password(Arc<Credentials>),
    Provider(P),
}
impl Login {
    /// Only passwords have a history. No reply judges a SOCKS 4 user.
    pub fn password(&self) -> Option<&Arc<Credentials>> {
        match self {
            Self::Http(HttpLogin::Password(c)) => Some(c),
            Self::Socks5(Some(c)) => Some(c.credentials()),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Identity {
    Configured,
    Independent,
}
/// Whether the provider uses the password guarded by this proxy's login turn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoginIdentity(Identity);
impl LoginIdentity {
    pub const INDEPENDENT: Self = Self(Identity::Independent);
    pub(crate) const CONFIGURED: Self = Self(Identity::Configured);
    /// Whether a provider denial blocks the configured password.
    pub fn is_configured(self) -> bool {
        self.0 == Identity::Configured
    }
}
