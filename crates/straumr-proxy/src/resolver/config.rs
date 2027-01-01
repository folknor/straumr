//! Proxies that are given as texts, by the application or in the environment.
use crate::bypass::{Bypass, Context, Dialect};
use crate::environment::EnvironmentSnapshot;
use crate::error::{LookupError as Error, LookupResult as Result};
use crate::proxy::Proxy;
use crate::routing::{
    ConfigField, ManualProxies, ProxySlot, ProxyVariable, RouteSlot, VariableProblem,
};
use crate::secret::SecretText;
use std::fmt;

/// Explicit routing that replaces the environment and the system. The values
/// have the syntax of `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY` and
/// `NO_PROXY`. With every field empty all connections are direct. Loopback
/// is not special here: list it in `no_proxy` to keep it direct.
///
/// The three that can have a login are wiped when this is dropped. `no_proxy` is not, and
/// [`Resolver::skipped_bypass_entries`](crate::Resolver::skipped_bypass_entries) shows parts of it, so it is no place for a secret.
#[derive(Clone, Default)]
pub struct ProxyConfig {
    /// For http and ws.
    pub http: SecretText,
    /// For https and wss.
    pub https: SecretText,
    /// For every scheme without its own proxy.
    pub all: SecretText,
    pub no_proxy: String,
}
/// A malformed endpoint in a named field of [`ProxyConfig`].
#[non_exhaustive]
#[derive(Debug)]
pub struct ConfigError {
    /// The field name, one of `http`, `https` or `all`.
    pub field: crate::routing::ConfigField,
    /// What is wrong with it, without its text.
    pub source: Error,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ProxyConfig.{} names no usable proxy", self.field.name())
    }
}

impl std::error::Error for ConfigError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}
impl straumr_base::QuotesNobody for ConfigError {}

impl fmt::Debug for ProxyConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyConfig")
            .field("http", &!self.http.trim().is_empty())
            .field("https", &!self.https.trim().is_empty())
            .field("all", &!self.all.trim().is_empty())
            .field("no_proxy", &!self.no_proxy.trim().is_empty())
            .finish()
    }
}

impl ProxyConfig {
    fn field(&self, field: ConfigField) -> &str {
        match field {
            ConfigField::Http => &self.http,
            ConfigField::Https => &self.https,
            ConfigField::All => &self.all,
        }
    }
}

/// What the texts say, each slot by itself.
pub(super) struct Table {
    pub(super) context: Context,
    pub(super) proxies: ManualProxies<VariableProblem>,
    pub(super) bypass: Bypass,
}
impl Table {
    fn new(context: Context) -> Self {
        Self {
            context,
            proxies: Default::default(),
            bypass: Default::default(),
        }
    }

    /// The first malformed field is the error, in the order http, https, all.
    pub(super) fn explicit(config: &ProxyConfig) -> std::result::Result<Self, ConfigError> {
        let mut table = Self::new(Context::Explicit);
        for &slot in RouteSlot::ALL {
            let Some(field) = slot.explicit() else {
                continue;
            };
            let proxy = parse_proxy_setting(config.field(field))
                .map_err(|source| ConfigError { field, source })?;
            table.proxies.set(slot, proxy);
        }
        table.bypass = Bypass::parse(&config.no_proxy, Dialect::NoProxy);
        Ok(table)
    }

    pub(super) fn environment(vars: &EnvironmentSnapshot) -> Self {
        let get = |name: &str| vars.proxy(name);
        let mut table = Self::new(Context::Standalone);
        for &slot in RouteSlot::ALL {
            let Some(variable) = slot.variable() else {
                continue;
            };
            if let Some((key, value)) = get(variable) {
                let proxy = std::str::from_utf8(value)
                    .map_err(|_| crate::routing::SettingCause::Encoding)
                    .and_then(|value| parse_proxy_setting(value).map_err(Into::into))
                    .unwrap_or_else(|cause| {
                        let name = key.to_str().expect("matched ASCII key");
                        let variable = ProxyVariable::matched(slot, name)
                            .expect("matched environment variable");
                        ProxySlot::Invalid(VariableProblem {
                            variable,
                            slot,
                            cause,
                        })
                    });
                table.proxies.set(slot, proxy);
            }
        }
        if let Some((_, bytes)) = get(crate::environment::BYPASS) {
            table.bypass = Bypass::bytes(bytes, Dialect::NoProxy);
        }
        table
    }
}

fn parse_proxy_setting(value: &str) -> Result<ProxySlot<VariableProblem>> {
    if value.trim().is_empty() {
        Ok(ProxySlot::Unset)
    } else {
        Proxy::parse(value).map(ProxySlot::from)
    }
}
