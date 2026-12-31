use super::{HttpLogin, Login};
use crate::{LookupError as Error, LookupResult as Result, Proxy, Route};
use std::{fmt, sync::Arc};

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
            return Err(Error::Invalid(crate::InvalidInput::SocksCredentials));
        }
        if !credentials.password.is_empty() {
            return Err(Error::Unsupported(
                crate::UnsupportedFeature::Socks4Password,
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
        let invalid = || Error::Invalid(crate::InvalidInput::SocksCredentials);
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
    pub fn encode(&self) -> crate::secret::SecretBuf {
        let mut out = crate::secret::SecretBuf::with_capacity(
            3 + usize::from(self.user.get()) + usize::from(self.password),
        );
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

/// Credential defaults are applied after route selection. First match wins,
/// including an explicit entry without credentials. A discovered login
/// always takes precedence over a default.
#[derive(Default)]
pub(crate) struct ConfiguredLogins {
    entries: Vec<Proxy>,
    pub duplicates: usize,
}

impl ConfiguredLogins {
    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub fn add(&mut self, proxy: Proxy) -> Result<()> {
        if matches!(proxy.login(), Login::Http(HttpLogin::Header(_)))
            || !proxy.connect_headers.is_empty()
        {
            return Err(Error::Invalid(crate::InvalidInput::LoginHeaders));
        }
        if self
            .entries
            .iter()
            .any(|other| other.address() == proxy.address())
        {
            self.duplicates += 1;
        } else {
            self.entries.push(proxy);
        }
        Ok(())
    }

    pub fn apply(&self, routes: &mut [Route]) {
        for route in routes {
            if let Route::Proxy(proxy) = route
                && let Some(default) = self
                    .entries
                    .iter()
                    .find(|other| other.address() == proxy.address())
            {
                proxy.fill_login(default);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_header_replaces_credentials_and_prevents_a_default() {
        let mut defaults = ConfiguredLogins::default();
        let password = Proxy::parse("user:password@p").unwrap();
        defaults.add(password.clone()).unwrap();
        let header = password
            .with_header("Proxy-Authorization", "Bearer chosen")
            .unwrap();
        assert!(!header.has_credentials());
        assert!(header.basic_authorization().unwrap().is_none());
        assert!(matches!(
            header
                .clone()
                .with_credentials(Credentials::new("other", "login")),
            Err(Error::Invalid(crate::InvalidInput::ConflictingLogin))
        ));
        let mut routes = [Route::Proxy(header.clone())];
        defaults.apply(&mut routes);
        assert_eq!(routes, [Route::Proxy(header)]);
    }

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
