//! Destination schemes, routing slots and the URL exposed to PAC.
use crate::{
    Error, Result,
    host::{bare, ip, parse_host},
};
use std::{fmt, net::IpAddr};
use url::{Host, Url};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum RouteSlot {
    Http,
    Https,
    Fallback,
}

/// The destination scheme, independent of the protocol spoken by the proxy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetScheme {
    Web(straumr_http_core::WebScheme),
    Other(String),
}
impl TargetScheme {
    pub(crate) fn parse(scheme: &str) -> Result<Self> {
        if scheme.is_empty() || !scheme.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Err(Error::Invalid(crate::InvalidInput::TargetScheme));
        }
        let scheme = scheme.to_ascii_lowercase();
        Ok(straumr_http_core::WebScheme::parse(&scheme).map_or(Self::Other(scheme), Self::Web))
    }

    pub fn as_str(&self) -> &str {
        match self {
            Self::Web(scheme) => scheme.as_str(),
            Self::Other(scheme) => scheme,
        }
    }

    pub(crate) fn slot(&self) -> RouteSlot {
        match self {
            Self::Web(scheme) => match scheme.transport() {
                straumr_http_core::Transport::Plain => RouteSlot::Http,
                straumr_http_core::Transport::Tls => RouteSlot::Https,
            },
            Self::Other(_) => RouteSlot::Fallback,
        }
    }
}

/// What a route is chosen for: a scheme, a host and a port.
#[derive(Clone, PartialEq, Eq)]
pub struct Target {
    scheme: TargetScheme,
    pub(crate) host: Host<String>,
    pub(crate) port: u16,
    pub(crate) path: String,
}
impl Target {
    /// A target with no URL, such as `("imap", "mail.example", 143)`.
    pub fn new(scheme: &str, host: &str, port: u16) -> Result<Self> {
        let scheme = TargetScheme::parse(scheme)?;
        if port == 0 {
            return Err(Error::Invalid(crate::InvalidInput::TargetPort));
        }
        Ok(Self {
            scheme,
            host: parse_host(host).ok_or(Error::Invalid(crate::InvalidInput::TargetHost))?,
            port,
            path: "/".into(),
        })
    }
    pub fn from_url(url: &Url) -> Result<Self> {
        let mut target = Self::new(
            url.scheme(),
            url.host_str()
                .ok_or(Error::Invalid(crate::InvalidInput::TargetHost))?,
            url.port_or_known_default()
                .ok_or(Error::Invalid(crate::InvalidInput::TargetPort))?,
        )?;
        target.path = url.path().into();
        Ok(target)
    }
    pub fn parse(url: &str) -> Result<Self> {
        Self::from_url(
            &Url::parse(url).map_err(|_| Error::Invalid(crate::InvalidInput::TargetUrl))?,
        )
    }
    pub fn scheme(&self) -> &TargetScheme {
        &self.scheme
    }
    /// The host without brackets.
    pub fn host(&self) -> String {
        bare(&self.host)
    }
    pub fn port(&self) -> u16 {
        self.port
    }
    pub(crate) fn ip(&self) -> Option<IpAddr> {
        ip(&self.host)
    }
    pub(crate) fn at_address(&self, address: std::net::SocketAddr) -> Result<Self> {
        if address.port() == 0 {
            return Err(Error::Invalid(crate::InvalidInput::TargetPort));
        }
        let host = match address.ip() {
            IpAddr::V4(ip) => Host::Ipv4(ip),
            IpAddr::V6(ip) => Host::Ipv6(ip),
        };
        Ok(Self {
            host,
            port: address.port(),
            ..self.clone()
        })
    }

    /// What a PAC script may see. Never userinfo, a query or a fragment, and
    /// only the origin of a secure URL.
    #[cfg(any(
        test,
        windows,
        target_os = "macos",
        feature = "pac",
        straumr_check_macos
    ))]
    pub(crate) fn pac_url(&self) -> String {
        let (path, default) = match self.scheme {
            TargetScheme::Web(scheme) => {
                let transport = scheme.transport();
                let path = if transport == straumr_http_core::Transport::Plain {
                    self.path.as_str()
                } else {
                    "/"
                };
                (path, transport.default_port())
            }
            TargetScheme::Other(_) => ("/", 0),
        };
        if self.port == default {
            format!("{}://{}{path}", self.scheme().as_str(), self.host)
        } else {
            format!(
                "{}://{}:{}{path}",
                self.scheme().as_str(),
                self.host,
                self.port
            )
        }
    }
}
impl fmt::Debug for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Target({}://{}:{})",
            self.scheme().as_str(),
            self.host,
            self.port
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn scripts_see_no_secrets() {
        let see = |u| Target::parse(u).unwrap().pac_url();
        assert_eq!(see("https://u:p@h.x/secret?token=1"), "https://h.x/");
        assert_eq!(
            see("http://u:p@h.x:81/path?token=1#f"),
            "http://h.x:81/path"
        );
        assert_eq!(see("wss://[::1]/x"), "wss://[::1]/");
        assert_eq!(
            Target::new("imap", "mail.x", 143).unwrap().pac_url(),
            "imap://mail.x:143/"
        );
        assert!(Target::new("imap", "a\r\nb", 143).is_err());
        assert!(Target::new("imap", "a\0b", 143).is_err());
    }
}
