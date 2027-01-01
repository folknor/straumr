//! The login for one route. A configured one cannot contain a provider. Selection adds that
//! possibility only for HTTP. Ordering can force selection early.
use super::LoginProvider;
use crate::credentials::{Credentials, HttpLogin, Login, LoginIdentity};
use crate::proxy::Proxy;
use std::sync::Arc;

pub(crate) type RouteLogin = Login<Selected>;
#[derive(Clone)]
pub(crate) struct Selected {
    pub provider: straumr_base::Shared<dyn LoginProvider>,
    account: Account,
}
#[derive(Clone)]
enum Account {
    Configured(Arc<Credentials>),
    Independent { fallback: Option<Arc<Credentials>> },
}
impl Selected {
    pub fn identity(&self) -> LoginIdentity {
        match self.account {
            Account::Configured(_) => LoginIdentity::CONFIGURED,
            Account::Independent { .. } => LoginIdentity::INDEPENDENT,
        }
    }
    pub fn fallback(self) -> Option<Arc<Credentials>> {
        match self.account {
            Account::Configured(c) => Some(c),
            Account::Independent { fallback } => fallback,
        }
    }
}
impl RouteLogin {
    pub fn select(
        proxy: &Proxy,
        provider: Option<straumr_base::Shared<dyn LoginProvider>>,
    ) -> Self {
        let password = match proxy.login() {
            Login::Socks4(user) => return Self::Socks4(user.clone()),
            Login::Socks5(login) => return Self::Socks5(login.clone()),
            Login::Http(HttpLogin::Header(value)) => {
                return Self::Http(HttpLogin::Header(value.clone()));
            }
            Login::Http(HttpLogin::Anonymous) => None,
            Login::Http(HttpLogin::Password(c)) => Some(Arc::clone(c)),
            Login::Http(HttpLogin::Provider(never)) => match *never {},
        };
        if let Some(provider) = provider
            && let Some(identity) = provider.select(proxy)
        {
            let account = if identity.is_configured() {
                // Even a provider returning a decision made for another
                // proxy cannot select missing credentials.
                let Some(c) = password else {
                    return Self::Http(HttpLogin::Anonymous);
                };
                Account::Configured(c)
            } else {
                Account::Independent { fallback: password }
            };
            return Self::Http(HttpLogin::Provider(Selected { provider, account }));
        }
        Self::Http(password.map_or(HttpLogin::Anonymous, HttpLogin::Password))
    }
    pub fn gate(&self) -> Gate<'_> {
        match self {
            Self::Http(HttpLogin::Provider(selected)) => match &selected.account {
                Account::Configured(c) => Gate::Immediate(c),
                Account::Independent { fallback: Some(c) } => Gate::Deferred(c),
                Account::Independent { fallback: None } => Gate::None,
            },
            Self::Http(HttpLogin::Password(c)) => Gate::Immediate(c),
            Self::Socks5(Some(c)) => Gate::Immediate(c.credentials()),
            Self::Http(HttpLogin::Header(_) | HttpLogin::Anonymous)
            | Self::Socks4(_)
            | Self::Socks5(None) => Gate::None,
        }
    }
}

/// When an attempt needs the password turn. Only a challenge that
/// bypasses an independent provider can activate a deferred turn.
#[derive(Clone, Copy)]
pub(crate) enum Gate<'a> {
    None,
    Immediate(&'a Arc<Credentials>),
    Deferred(&'a Arc<Credentials>),
}
