use crate::{Error, Proxy, Result, Route, Scheme, proxy::ProxyAddress};
use std::fmt;

/// A user name and password as raw bytes. Debug shows neither. Both are overwritten
/// with zeros when this is dropped, but not the copies that others made.
#[derive(Clone)]
pub struct Credentials {
    pub(crate) user: straumr_crypto::Zeroizing<Vec<u8>>,
    pub(crate) password: straumr_crypto::Zeroizing<Vec<u8>>,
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
            user: straumr_crypto::Zeroizing::new(user.into()),
            password: straumr_crypto::Zeroizing::new(password.into()),
        }
    }

    /// Whether the wire format `scheme` fixes can carry this login. SOCKS
    /// fixes it when the proxy is named, so a bad login is refused before any
    /// dial. HTTP does not: the proxy's challenge picks Basic, Digest or a
    /// Windows scheme, each with its own limits, so an HTTP login is checked
    /// by the scheme that is chosen, when it is chosen.
    pub(crate) fn check(&self, scheme: Scheme) -> Result<()> {
        use crate::proxy::Protocol;
        match scheme.protocol() {
            Protocol::Http(_) => Ok(()),
            // SOCKS 4 carries a NUL-terminated user and no password, so a
            // configured password would never be sent.
            Protocol::Socks4(_) if self.user.contains(&0) => {
                Err(Error::Invalid(crate::InvalidInput::SocksCredentials))
            }
            Protocol::Socks4(_) if !self.password.is_empty() => Err(Error::Unsupported(
                crate::UnsupportedFeature::Socks4Password,
            )),
            Protocol::Socks4(_) => Ok(()),
            // RFC 1929 gives each field one length octet. It asks for a
            // password of at least one byte, but curl sends an empty one for
            // `socks5h://user@host` and servers take it, so that is allowed.
            Protocol::Socks5(_) => self.socks_lengths().map(drop),
        }
    }

    pub(crate) fn socks_lengths(&self) -> Result<SocksLengths> {
        let invalid = || Error::Invalid(crate::InvalidInput::SocksCredentials);
        let user = u8::try_from(self.user.len())
            .ok()
            .and_then(std::num::NonZeroU8::new)
            .ok_or_else(invalid)?;
        let password = u8::try_from(self.password.len()).map_err(|_| invalid())?;
        Ok(SocksLengths { user, password })
    }
}

pub(crate) struct SocksLengths {
    pub user: std::num::NonZeroU8,
    pub password: u8,
}
impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Credentials(***)")
    }
}

/// Credential defaults are applied after route selection. First match wins,
/// including an explicit entry without credentials. A discovered login
/// always takes precedence over a default.
#[derive(Default)]
pub(crate) struct ConfiguredLogins {
    entries: Vec<(ProxyAddress, Option<Credentials>)>,
    pub duplicates: usize,
}

impl ConfiguredLogins {
    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub fn add(&mut self, proxy: Proxy) -> Result<()> {
        if proxy.authorization.is_some() || !proxy.connect_headers.is_empty() {
            return Err(Error::Invalid(crate::InvalidInput::LoginHeaders));
        }
        if self
            .entries
            .iter()
            .any(|(address, _)| address == proxy.address())
        {
            self.duplicates += 1;
        } else {
            self.entries.push((proxy.address, proxy.credentials));
        }
        Ok(())
    }

    pub fn apply(&self, routes: &mut [Route]) {
        for route in routes {
            if let Route::Proxy(proxy) = route
                && proxy.credentials.is_none()
                && let Some((_, login)) = self
                    .entries
                    .iter()
                    .find(|(address, _)| address == proxy.address())
            {
                proxy.credentials.clone_from(login);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_fill_only_missing_credentials_on_the_exact_peer() {
        let mut defaults = ConfiguredLogins::default();
        for proxy in ["u:p@p:81", "other:p@p:81", "q:81", "u:p@q:81"] {
            defaults.add(Proxy::parse(proxy).unwrap()).unwrap();
        }
        defaults.add(Proxy::parse("u:p@10.0.0.1").unwrap()).unwrap();
        for (endpoint, expected) in [
            ("[::ffff:10.0.0.1]", "u:p@10.0.0.1"),
            ("[::10.0.0.1]", "[::10.0.0.1]"),
            ("p:81", "u:p@p:81"),
            ("discovered:p@p:81", "discovered:p@p:81"),
            ("p:80", "p:80"),
            ("q:81", "q:81"),
            ("https://p:81", "https://p:81"),
            ("p.:81", "u:p@p:81"),
            ("p.:80", "p:80"),
            ("sub.p.:81", "sub.p:81"),
        ] {
            let mut routes = [Route::Direct, Route::Proxy(Proxy::parse(endpoint).unwrap())];
            defaults.apply(&mut routes);
            assert_eq!(
                routes,
                [Route::Direct, Route::Proxy(Proxy::parse(expected).unwrap())]
            );
        }
    }
}
