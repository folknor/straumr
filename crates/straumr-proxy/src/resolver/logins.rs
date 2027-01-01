//! The logins that the application gives for proxies that it does not know yet.
use crate::credentials::{HttpLogin, Login};
use crate::error::{LookupError as Error, LookupResult as Result};
use crate::proxy::{Proxy, Route};

/// Credential defaults are applied after route selection. First match wins,
/// including an explicit entry without credentials. A discovered login
/// always takes precedence over a default.
#[derive(Default)]
pub(super) struct ConfiguredLogins {
    entries: Vec<Proxy>,
    pub(super) duplicates: usize,
}

impl ConfiguredLogins {
    pub(super) fn len(&self) -> usize {
        self.entries.len()
    }
    pub(super) fn add(&mut self, proxy: Proxy) -> Result<()> {
        if matches!(proxy.login(), Login::Http(HttpLogin::Header(_)))
            || !proxy.connect_headers.is_empty()
        {
            return Err(Error::Invalid(crate::error::InvalidInput::LoginHeaders));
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

    pub(super) fn apply(&self, routes: &mut [Route]) {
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
    use crate::Credentials;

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
