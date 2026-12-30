//! A configured endpoint cannot contain a provider. Selection adds that
//! possibility only for HTTP. Ordering can force selection early.
use super::{Credentials, LoginIdentity, LoginProvider, SocksPassword};
use crate::{
    Proxy,
    forward::{Forward, Mode},
    logins::Key,
};
use std::{convert::Infallible, sync::Arc};

#[derive(Clone, PartialEq, Eq)]
pub(crate) enum Login<P = Infallible> {
    Http(HttpLogin<P>),
    Socks4(Option<super::SocksUser>),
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

pub(crate) type RouteLogin = Login<Selected>;
#[derive(Clone)]
pub(crate) struct Selected {
    pub provider: Arc<dyn LoginProvider>,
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
            Account::Configured(_) => LoginIdentity(super::Identity::Configured),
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
    pub fn select(proxy: &Proxy, provider: Option<Arc<dyn LoginProvider>>) -> Self {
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
            let account = match identity.0 {
                super::Identity::Independent => Account::Independent { fallback: password },
                super::Identity::Configured => {
                    // Even a provider returning a decision made for another
                    // proxy cannot select missing credentials.
                    let Some(c) = password else {
                        return Self::Http(HttpLogin::Anonymous);
                    };
                    Account::Configured(c)
                }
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

/// The complete route choice. A forwarding connection can carry
/// neither a provider nor a SOCKS login.
#[derive(Clone)]
pub(crate) enum Decision<F = Forward> {
    Tunnel(RouteLogin),
    Forward(F),
}
impl Decision {
    pub fn select(mode: Mode, proxy: &Proxy, provider: Option<Arc<dyn LoginProvider>>) -> Self {
        let login = RouteLogin::select(proxy, provider);
        if !mode.allows_forwarding(proxy) {
            return Self::Tunnel(login);
        }
        match login {
            Login::Http(HttpLogin::Anonymous) => Self::Forward(Forward::Anonymous),
            Login::Http(HttpLogin::Header(header)) => Self::Forward(Forward::Header(header)),
            Login::Http(HttpLogin::Password(c)) => {
                Self::Forward(Forward::Password(Key::new(proxy.address(), &c)))
            }
            Login::Http(HttpLogin::Provider(_)) | Login::Socks4(_) | Login::Socks5(_) => {
                Self::Tunnel(login)
            }
        }
    }
    pub fn needs_turn(&self) -> bool {
        match self {
            Self::Tunnel(login) => matches!(login.gate(), Gate::Immediate(_)),
            Self::Forward(Forward::Password(_)) => true,
            Self::Forward(Forward::Anonymous | Forward::Header(_)) => false,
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
