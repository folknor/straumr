//! Manual routing and the redacted evidence for failed settings.
use crate::bypass::Dialect;
use crate::error::LookupError as Error;
use crate::proxy::{Proxy, Route, Scheme, Vocabulary};
use crate::target::{Target, TargetScheme};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingCause {
    Encoding,
    Malformed,
    Invalid(crate::error::InvalidInput),
    Unsupported(crate::error::UnsupportedFeature),
}
impl From<Error> for SettingCause {
    fn from(error: Error) -> Self {
        match error {
            Error::Invalid(input) => Self::Invalid(input),
            Error::Unsupported(feature) => Self::Unsupported(feature),
            _ => Self::Malformed,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VariableProblem {
    pub variable: ProxyVariable,
    pub slot: RouteSlot,
    pub cause: SettingCause,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlotFailure {
    Malformed,
    Endpoint {
        cause: SettingCause,
        index: Option<EndpointIndex>,
    },
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingField {
    Source,
    Pac,
    Slot(RouteSlot),
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SystemProblem {
    pub origin: Origin,
    pub field: SettingField,
    pub cause: SettingCause,
    /// Where in the list of the slot the proxy is that cannot be used, counted from zero. If a
    /// setting assigns to a slot more than once, as `http=a;http=b` does, the assignments
    /// make one list and are counted through.
    pub index: Option<EndpointIndex>,
}
impl SystemProblem {
    pub(crate) fn new(origin: Origin, field: SettingField) -> Self {
        Self {
            origin,
            field,
            cause: SettingCause::Malformed,
            index: None,
        }
    }
    pub(crate) fn slot(origin: Origin, key: RouteSlot, failure: SlotFailure) -> Self {
        let mut problem = Self::new(origin, SettingField::Slot(key));
        match failure {
            SlotFailure::Malformed => {}
            SlotFailure::Endpoint { cause, index } => {
                problem.cause = cause;
                problem.index = index;
            }
        }
        problem
    }
}
// FTP can be selected by desktop settings. Giving it an environment
// variable would suppress desktop discovery for every other destination.
macro_rules! slots {
    ($($slot:ident => $field:ident, $variable:expr, $($name:ident $explicit:ident)?;)+) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum RouteSlot { $($slot,)+ }
        /// An endpoint field of ProxyConfig.
        #[derive(Clone,Copy,Debug,PartialEq,Eq)]
        pub enum ConfigField { $($($name,)?) + }
        impl ConfigField {
            pub fn name(self)->&'static str {match self {$($(Self::$name=>stringify!($explicit),)?)+}}
        }
        impl RouteSlot {
            pub const ALL: &'static [Self] = &[$(Self::$slot,)+];
            pub const fn variable(self) -> Option<&'static str> {
                match self { $(Self::$slot => $variable,)+ }
            }
            pub fn field(self) -> &'static str {
                match self { $(Self::$slot => stringify!($field),)+ }
            }
            /// None for a slot that only the settings of a system have.
            pub(crate) fn explicit(self) -> Option<ConfigField> {
                match self { $(Self::$slot => slots!(@input $($name)?),)+ }
            }
        }
        impl<F> crate::routing::ManualProxies<F> {
            pub(crate) fn get(&self, key: RouteSlot) -> &crate::routing::ProxySlot<F> {
                match key { $(RouteSlot::$slot => &self.$field,)+ }
            }
            pub(crate) fn get_mut(&mut self, key: RouteSlot) -> &mut crate::routing::ProxySlot<F> {
                match key { $(RouteSlot::$slot => &mut self.$field,)+ }
            }
            pub(crate) fn set(&mut self, key: RouteSlot, value: crate::routing::ProxySlot<F>) {
                *self.get_mut(key) = value;
            }
        }
    };
    (@input $name:ident) => {Some(ConfigField::$name)};
    (@input) => {None};
}
slots! {
    Http => http, Some("HTTP_PROXY"), Http http;
    Https => https, Some("HTTPS_PROXY"), Https https;
    Ftp => ftp, None, ;
    Fallback => fallback, Some("ALL_PROXY"), All all;
}

impl RouteSlot {
    /// Of a destination with this scheme.
    fn of(scheme: &TargetScheme) -> Self {
        match scheme {
            TargetScheme::Web(scheme) => match scheme.transport() {
                straumr_http_core::Transport::Plain => Self::Http,
                straumr_http_core::Transport::Tls => Self::Https,
            },
            // In lower case, as `parse` leaves it. No system has a field for
            // `ftps`.
            TargetScheme::Other(scheme) if scheme.is("ftp") => Self::Ftp,
            TargetScheme::Other(_) => Self::Fallback,
        }
    }
}

/// Of the longest name.
const fn variable_bytes() -> usize {
    let mut max = 0;
    let mut i = 0;
    while i < RouteSlot::ALL.len() {
        if let Some(name) = RouteSlot::ALL[i].variable()
            && name.len() > max
        {
            max = name.len();
        }
        i += 1;
    }
    max
}

/// An environment variable that selects a proxy, in the spelling that was found.
/// Padded with zeros to the longest of the names, so that it can be copied.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ProxyVariable([u8; variable_bytes()]);

impl ProxyVariable {
    #[cfg(test)]
    pub(crate) fn new(name: &str) -> Self {
        RouteSlot::ALL
            .iter()
            .find_map(|slot| Self::matched(*slot, name))
            .unwrap()
    }
    pub(crate) fn matched(slot: RouteSlot, name: &str) -> Option<Self> {
        if !slot.variable()?.eq_ignore_ascii_case(name) {
            return None;
        }
        let mut bytes = [0; variable_bytes()];
        bytes[..name.len()].copy_from_slice(name.as_bytes());
        Some(Self(bytes))
    }

    /// The name of the variable, such as `https_proxy`.
    pub fn name(&self) -> &str {
        std::str::from_utf8(&self.0)
            .expect("ASCII variable")
            .trim_end_matches(char::from(0))
    }
}

impl fmt::Debug for ProxyVariable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ProxyVariable({})", self.name())
    }
}

impl fmt::Display for ProxyVariable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Where the selected proxy settings came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Origin {
    Windows,
    MacOs,
    /// The GSettings schema `org.gnome.system.proxy`, which MATE and other
    /// desktops share with GNOME.
    Gnome,
    Kde,
    NetworkManager,
    Application,
}

impl Origin {
    pub(crate) fn default_scheme(self, slot: RouteSlot) -> Scheme {
        match slot {
            // Destination keys, including FTP gateways without an explicit scheme.
            RouteSlot::Http | RouteSlot::Https | RouteSlot::Ftp => Scheme::Http,
            RouteSlot::Fallback => match self {
                Self::Windows | Self::Application => Scheme::Socks4,
                Self::Gnome | Self::Kde | Self::NetworkManager | Self::MacOs => Scheme::Socks5h,
            },
        }
    }
    /// What its words for a scheme mean.
    pub(crate) fn vocabulary(self) -> Vocabulary {
        Vocabulary::System {
            socks: self.default_scheme(RouteSlot::Fallback),
        }
    }
    pub(crate) fn dialect(self) -> Dialect {
        match self {
            Self::Windows => Dialect::WinInet,
            Self::MacOs => Dialect::MacOs,
            Self::Gnome => Dialect::GSettings,
            Self::Kde => Dialect::Kde,
            Self::Application | Self::NetworkManager => Dialect::NoProxy,
        }
    }
}

impl From<Origin> for crate::model::ProxySettingsOrigin {
    fn from(origin: Origin) -> Self {
        match origin {
            Origin::Windows => Self::Windows,
            Origin::MacOs => Self::MacOs,
            Origin::Gnome => Self::Gnome,
            Origin::Kde => Self::Kde,
            Origin::NetworkManager => Self::NetworkManager,
            Origin::Application => Self::Application,
        }
    }
}

/// A configured but unreadable proxy must prevent fallback.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum ProxySlot<F = SlotFailure> {
    #[default]
    Unset,
    Set(ProxyList),
    Invalid(F),
}

/// A nonempty list in failover order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProxyList(Vec<Proxy>);
impl ProxyList {
    pub fn as_slice(&self) -> &[Proxy] {
        &self.0
    }
}
impl<F> From<Proxy> for ProxySlot<F> {
    fn from(proxy: Proxy) -> Self {
        Self::Set(ProxyList(vec![proxy]))
    }
}
impl<F> ProxySlot<F> {
    pub fn is_unset(&self) -> bool {
        matches!(self, Self::Unset)
    }
    pub fn push(&mut self, proxy: Proxy) {
        match self {
            Self::Unset => *self = proxy.into(),
            Self::Set(list) => list.0.push(proxy),
            Self::Invalid(_) => {}
        }
    }
    #[cfg(test)]
    pub(crate) fn expect_proxy(&self) -> &Proxy {
        if let Self::Set(list) = self
            && let [proxy] = list.as_slice()
        {
            return proxy;
        }
        panic!("expected one proxy")
    }
}

/// Manual proxies by destination scheme.
///
/// Where a system uses one proxy, with its login, for more than one of these,
/// each slot has its own copy when the settings are read. A change to one slot
/// then changes no other. A destination whose own slot is unset uses whatever
/// `fallback` holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManualProxies<F = SlotFailure> {
    /// HTTP and WebSocket destinations.
    pub http: ProxySlot<F>,
    /// HTTPS and secure WebSocket destinations.
    pub https: ProxySlot<F>,
    /// `ftp` destinations, which `ftps` is not. These are proxies that make a
    /// tunnel, as in the other slots. A gateway that speaks FTP itself makes
    /// none, and one in the system's settings leaves this slot unreadable.
    pub ftp: ProxySlot<F>,
    /// All other destinations and any unset scheme above.
    pub fallback: ProxySlot<F>,
}

impl<F> Default for ManualProxies<F> {
    fn default() -> Self {
        Self {
            http: ProxySlot::Unset,
            https: ProxySlot::Unset,
            ftp: ProxySlot::Unset,
            fallback: ProxySlot::Unset,
        }
    }
}
impl<F: Copy> ManualProxies<F> {
    pub(crate) fn names_https(&self) -> bool {
        RouteSlot::ALL.iter().any(|&key| match self.get(key) {
            ProxySlot::Set(list) => list.as_slice().iter().any(|p| p.scheme().secure()),
            ProxySlot::Unset | ProxySlot::Invalid(_) => false,
        })
    }
    pub(crate) fn is_empty(&self) -> bool {
        RouteSlot::ALL.iter().all(|&slot| self.get(slot).is_unset())
    }

    pub(crate) fn routes(
        &self,
        bypass: &crate::bypass::Bypass,
        context: crate::bypass::Context,
        target: &Target,
    ) -> std::result::Result<Vec<Route>, (RouteSlot, F)> {
        let mut slot = RouteSlot::of(target.scheme());
        if self.get(slot).is_unset() {
            slot = RouteSlot::Fallback;
        }
        // Recovering a neighbouring exception from a damaged system list
        // cannot turn a refused endpoint into a direct connection.
        if matches!(context, crate::bypass::Context::AlreadyApplied)
            && let ProxySlot::Invalid(failure) = self.get(slot)
            && bypass.damaged()
        {
            return Err((slot, *failure));
        }
        if bypass.in_context(target, context) {
            return Ok(vec![Route::Direct]);
        }
        match self.get(slot) {
            ProxySlot::Unset => Ok(vec![Route::Direct]),
            ProxySlot::Set(list) => Ok(list.as_slice().iter().cloned().map(Route::Proxy).collect()),
            ProxySlot::Invalid(failure) => Err((slot, *failure)),
        }
    }
}

/// Zero-based position within a proxy settings slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EndpointIndex(pub usize);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manual_routes_select_only_the_applicable_slot() {
        use crate::Bypass;
        let proxy = |name| Proxy::parse(name).unwrap();
        let bypass = Bypass::parse("direct.test", Dialect::NoProxy);
        let mut table = ManualProxies {
            http: ProxySlot::Invalid(SlotFailure::Malformed),
            https: ProxySlot::from(proxy("secure")),
            ftp: ProxySlot::from(proxy("files")),
            fallback: ProxySlot::from(proxy("fallback")),
        };
        let resolve = |table: &ManualProxies, scheme: &str, host: &str| {
            let target = Target::new(scheme, host, 81).unwrap();
            table
                .routes(&bypass, crate::bypass::Context::Standalone, &target)
                .map_err(|(slot, failure)| {
                    assert_eq!(slot, RouteSlot::of(target.scheme()));
                    Error::InvalidSystemSettings(SystemProblem::slot(
                        crate::Origin::Application,
                        slot,
                        failure,
                    ))
                })
        };
        for (scheme, expected) in [
            ("http", None),
            ("ws", None),
            ("https", Some("secure")),
            ("wss", Some("secure")),
            ("FTP", Some("files")),
            ("ftps", Some("fallback")),
            ("imap", Some("fallback")),
        ] {
            let result = resolve(&table, scheme, "a.test");
            if let Some(name) = expected {
                assert_eq!(result.unwrap(), [Route::Proxy(proxy(name))]);
            } else {
                assert!(matches!(result, Err(Error::InvalidSystemSettings(_))));
            }
            assert_eq!(
                resolve(&table, scheme, "direct.test").unwrap(),
                [Route::Direct]
            );
        }
        table.ftp = ProxySlot::Invalid(SlotFailure::Malformed);
        assert!(resolve(&table, "ftp", "a.test").is_err());
        assert!(resolve(&table, "imap", "a.test").is_ok());
        table.http = ProxySlot::default();
        table.ftp = ProxySlot::default();
        for scheme in ["http", "ws", "ftp"] {
            assert_eq!(
                resolve(&table, scheme, "a.test").unwrap(),
                [Route::Proxy(proxy("fallback"))]
            );
        }
        table.fallback = ProxySlot::default();
        assert_eq!(resolve(&table, "http", "a.test").unwrap(), [Route::Direct]);
    }
}
