//! Web schemes share transport and default port semantics.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Transport {
    Plain,
    Tls,
}
impl Transport {
    pub const fn default_port(self) -> u16 {
        match self {
            Self::Plain => 80,
            Self::Tls => 443,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum WebScheme {
    Http,
    Https,
    Ws,
    Wss,
}

impl WebScheme {
    pub fn parse(name: &str) -> Option<Self> {
        [Self::Http, Self::Https, Self::Ws, Self::Wss]
            .into_iter()
            .find(|s| s.as_str().eq_ignore_ascii_case(name))
    }
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
            Self::Ws => "ws",
            Self::Wss => "wss",
        }
    }
    pub const fn transport(self) -> Transport {
        match self {
            Self::Http | Self::Ws => Transport::Plain,
            Self::Https | Self::Wss => Transport::Tls,
        }
    }
}

/// An HTTP request scheme, excluding WebSocket URLs.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scheme {
    /// `http`.
    Http,
    /// `https`.
    Https,
}

impl From<Transport> for Scheme {
    fn from(transport: Transport) -> Self {
        match transport {
            Transport::Plain => Self::Http,
            Transport::Tls => Self::Https,
        }
    }
}

impl Scheme {
    /// Parse an HTTP scheme, excluding WebSocket URL schemes.
    pub fn parse(name: &str) -> Option<Self> {
        match WebScheme::parse(name)? {
            scheme @ (WebScheme::Http | WebScheme::Https) => {
                Some(scheme.transport().into())
            }
            WebScheme::Ws | WebScheme::Wss => None,
        }
    }

    const fn web_scheme(self) -> WebScheme {
        match self {
            Self::Http => WebScheme::Http,
            Self::Https => WebScheme::Https,
        }
    }

    /// The transport used by this scheme.
    pub const fn transport(self) -> Transport {
        self.web_scheme().transport()
    }

    /// The scheme's name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        self.web_scheme().as_str()
    }
}
