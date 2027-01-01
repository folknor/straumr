//! What a server or a driver refuses to be set up with.
use std::{error::Error, fmt, io};

/// A setting that cannot be used, or two that do not go together. Each variant is one
/// reason. The `validate` methods return it, and it is the direct payload of the
/// [`io::Error`] with the kind [`InvalidInput`](io::ErrorKind::InvalidInput) that
/// binding or serving returns for it, see [`of`](Self::of).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum InvalidSetting {
    /// The selected clock requires an executor to advance.
    BlockingClock,
    /// No handoff in this declaration is available on the driver.
    #[cfg(feature = "web")]
    UnsupportedUpgrade(Upgrades),
    /// The end of the client's input cannot mean both that it has left and that it sends
    /// no further request.
    CancelWithKeepAlive,
    /// `web::App::request_timeout` cannot interrupt work on a blocking driver.
    #[cfg(all(feature = "web", feature = "tokio"))]
    RequestTimeoutWithoutTokio,
    /// A stub may only serve loopback clients.
    #[cfg(feature = "stub")]
    NotLoopback,
    /// The server was given no listener.
    NoListener,
    /// The last listener would have a number above [`usize::MAX`].
    ListenerNumbers,
    /// The TLS configuration names a protocol this build cannot serve.
    UnknownProtocol,
    /// The TLS configuration does not offer `http/1.1`, which not every client and not
    /// every driver can do without.
    Http11Missing,
}
impl InvalidSetting {
    /// The setting if `error` was made of one, as this crate does.
    pub fn of(error: &io::Error) -> Option<Self> {
        error.get_ref()?.downcast_ref().copied()
    }
    /// Its path below this crate, for people to read. Where two settings do not go
    /// together it is the one that is in the way.
    pub fn setting(self) -> &'static str {
        match self {
            #[cfg(feature = "web")]
            Self::UnsupportedUpgrade(_) => "web::Routes::require_upgrade",
            Self::BlockingClock => "Clocks::monotonic",
            Self::CancelWithKeepAlive => "blocking::Monitoring::Disconnect",
            #[cfg(all(feature = "web", feature = "tokio"))]
            Self::RequestTimeoutWithoutTokio => "web::App::request_timeout",
            #[cfg(feature = "stub")]
            Self::NotLoopback => "stub::Stub::from_listener",
            Self::NoListener => "listeners",
            Self::ListenerNumbers => "listener",
            Self::UnknownProtocol | Self::Http11Missing => "tls::ServerConfig::alpn_protocols",
        }
    }
}
impl fmt::Display for InvalidSetting {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            #[cfg(feature = "web")]
            Self::UnsupportedUpgrade(group) => {
                return write!(f, "driver supports none of the required upgrades {group:?}");
            }
            Self::BlockingClock => "a blocking server needs an independent clock",
            Self::CancelWithKeepAlive => {
                "disconnect monitoring requires exchange.keep_alive to be false"
            }
            #[cfg(all(feature = "web", feature = "tokio"))]
            Self::RequestTimeoutWithoutTokio => "request_timeout cannot run on a blocking driver",
            #[cfg(feature = "stub")]
            Self::NotLoopback => "a stub requires a loopback address",
            Self::NoListener => "the server needs at least one listener",
            Self::ListenerNumbers => {
                "the number of the first listener leaves too few for the others"
            }
            Self::UnknownProtocol => {
                "the TLS configuration names an unsupported application protocol"
            }
            Self::Http11Missing => "a TLS listener cannot leave out http/1.1",
        })
    }
}
impl Error for InvalidSetting
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for InvalidSetting {}
impl From<InvalidSetting> for io::Error {
    fn from(error: InvalidSetting) -> Self {
        Self::new(io::ErrorKind::InvalidInput, error)
    }
}

#[cfg(feature = "web")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
/// The HTTP/1 handoff a route or layer needs from its driver.
pub enum UpgradeKind {
    /// Return the upgraded stream and state to the caller.
    State,
    /// Run a blocking takeover on the threaded server.
    Takeover,
    /// Run a parked session on the threaded server.
    Session,
    /// Run an asynchronous takeover on the Tokio server.
    #[cfg(feature = "tokio")]
    Tokio,
}
/// Alternatives in one upgrade declaration.
#[cfg(feature = "web")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Upgrades {
    pub state: bool,
    pub takeover: bool,
    pub session: bool,
    #[cfg(feature = "tokio")]
    pub tokio: bool,
}
#[cfg(feature = "web")]
impl Upgrades {
    pub(crate) fn new(first: UpgradeKind, others: &[UpgradeKind]) -> Self {
        let has = |kind| first == kind || others.contains(&kind);
        Self {
            state: has(UpgradeKind::State),
            takeover: has(UpgradeKind::Takeover),
            session: has(UpgradeKind::Session),
            #[cfg(feature = "tokio")]
            tokio: has(UpgradeKind::Tokio),
        }
    }
}
