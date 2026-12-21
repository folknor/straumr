use crate::{Error, Result, Scheme};
use std::fmt;

/// A user name and password as raw bytes. Debug shows neither.
#[derive(Clone)]
pub struct Credentials {
    pub(crate) user: Vec<u8>,
    pub(crate) password: straumr_tls::Zeroizing<Vec<u8>>,
}
impl PartialEq for Credentials {
    fn eq(&self, other: &Self) -> bool {
        self.user == other.user && *self.password == *other.password
    }
}
impl Eq for Credentials {}
impl Credentials {
    /// A Windows account is written `DOMAIN\user` or `user@REALM`.
    pub fn new(user: impl Into<Vec<u8>>, password: impl Into<Vec<u8>>) -> Self {
        Self {
            user: user.into(),
            password: straumr_tls::Zeroizing::new(password.into()),
        }
    }

    /// Whether the wire format `scheme` fixes can carry this login. SOCKS
    /// fixes it when the proxy is named, so a bad login is refused before any
    /// dial. HTTP does not: the proxy's challenge picks Basic, Digest or a
    /// Windows scheme, each with its own limits, so an HTTP login is checked
    /// by the scheme that is chosen, when it is chosen.
    pub(crate) fn check(&self, scheme: Scheme) -> Result<()> {
        match scheme {
            Scheme::Http | Scheme::Https => Ok(()),
            // SOCKS 4 carries a NUL-terminated user and no password, so a
            // configured password would never be sent.
            Scheme::Socks4 | Scheme::Socks4a if self.user.contains(&0) => {
                Err(Error::Invalid(crate::InvalidInput::SocksCredentials))
            }
            Scheme::Socks4 | Scheme::Socks4a if !self.password.is_empty() => Err(
                Error::Unsupported(crate::UnsupportedFeature::Socks4Password),
            ),
            Scheme::Socks4 | Scheme::Socks4a => Ok(()),
            // RFC 1929 gives each field one length octet. It asks for a
            // password of at least one byte, but curl sends an empty one for
            // `socks5h://user@host` and servers take it, so that is allowed.
            Scheme::Socks5 | Scheme::Socks5h => {
                if (1..=255).contains(&self.user.len()) && self.password.len() <= 255 {
                    Ok(())
                } else {
                    Err(Error::Invalid(crate::InvalidInput::SocksCredentials))
                }
            }
        }
    }
}
impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Credentials(***)")
    }
}
