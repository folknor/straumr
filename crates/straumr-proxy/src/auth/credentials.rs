use crate::{Error, Proxy, Result, Route, Scheme, proxy::ProxyAddress};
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

/// Credential defaults are applied after route selection. First match wins,
/// including an explicit entry without credentials. A discovered login
/// always takes precedence over a default.
#[derive(Default)]
pub(crate) struct ConfiguredLogins(Vec<(ProxyAddress, Option<Credentials>)>);

impl ConfiguredLogins {
    pub fn add(&mut self, proxy: Proxy) {
        self.0.push((proxy.address(), proxy.credentials));
    }

    pub fn apply(&self, routes: &mut [Route]) {
        for route in routes {
            if let Route::Proxy(proxy) = route
                && proxy.credentials.is_none()
                && let Some((_, login)) = self.0.iter().find(|(address, _)| address.matches(proxy))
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
            defaults.add(Proxy::parse(proxy).unwrap());
        }
        for (endpoint, expected) in [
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
