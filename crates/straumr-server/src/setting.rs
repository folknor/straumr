//! What a server or a driver refuses to be set up with.
use std::{error::Error, fmt, io};

/// A setting that cannot be used, or two that do not go together. Each variant is one
/// reason. The `validate` methods return it, and it is the direct payload of the
/// [`io::Error`] with the kind [`InvalidInput`](io::ErrorKind::InvalidInput) that
/// binding, serving or making an acceptor fails with for it, see [`of`](Self::of).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum InvalidSetting {
    /// The selected clock requires an executor to advance.
    BlockingClock,
    /// The end of the client's input cannot mean both that it has left and that it sends
    /// no further request.
    CancelWithKeepAlive,
    /// The handler has no way to hear that the client has left. That takes
    /// [`serve_with_context`](crate::blocking::Server::serve_with_context).
    CancelWithoutContext,
    /// `web::App::request_timeout` cannot interrupt work on a blocking driver.
    #[cfg(all(feature = "web", feature = "tokio"))]
    RequestTimeoutWithoutTokio,
    /// The server was given no listener.
    NoListener,
    /// The last listener would have a number above [`usize::MAX`].
    ListenerNumbers,
    /// The TLS configuration names a protocol this build cannot serve.
    UnknownProtocol,
    /// The TLS configuration does not offer `http/1.1`, which not every client and not
    /// every driver can do without.
    Http11Missing,
    /// The handshake has settled on HTTP/2, and `web::Config::http2` is off.
    #[cfg(feature = "h2")]
    Http2Off,
    /// The handshake has settled on HTTP/2, and this driver speaks only HTTP/1.1,
    /// whatever the settings are.
    #[cfg(feature = "h2")]
    Http2Unsupported,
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
            Self::BlockingClock => "Clocks::monotonic",
            Self::CancelWithKeepAlive | Self::CancelWithoutContext => {
                "blocking::Config::cancel_on_disconnect"
            }
            #[cfg(all(feature = "web", feature = "tokio"))]
            Self::RequestTimeoutWithoutTokio => "web::App::request_timeout",
            Self::NoListener => "listeners",
            Self::ListenerNumbers => "listener",
            Self::UnknownProtocol | Self::Http11Missing => "tls::ServerConfig::alpn_protocols",
            #[cfg(feature = "h2")]
            Self::Http2Off => "web::Config::http2",
            #[cfg(feature = "h2")]
            Self::Http2Unsupported => "web::ContextInfo::tls",
        }
    }
}
impl fmt::Display for InvalidSetting {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::BlockingClock => "a blocking server needs an independent clock",
            Self::CancelWithKeepAlive => {
                "cancel_on_disconnect requires exchange.keep_alive to be false"
            }
            Self::CancelWithoutContext => "cancel_on_disconnect requires a handler with a context",
            #[cfg(all(feature = "web", feature = "tokio"))]
            Self::RequestTimeoutWithoutTokio => "request_timeout cannot run on a blocking driver",
            Self::NoListener => "the server needs at least one listener",
            Self::ListenerNumbers => {
                "the number of the first listener leaves too few for the others"
            }
            Self::UnknownProtocol => {
                "the TLS configuration names an unsupported application protocol"
            }
            Self::Http11Missing => "a TLS listener cannot leave out http/1.1",
            #[cfg(feature = "h2")]
            Self::Http2Off => "HTTP/2 was agreed on with the client, and is off",
            #[cfg(feature = "h2")]
            Self::Http2Unsupported => {
                "HTTP/2 was agreed on with the client, and this driver does not speak it"
            }
        })
    }
}
impl Error for InvalidSetting where Self: Send + Sync + 'static {}
impl From<InvalidSetting> for io::Error {
    fn from(error: InvalidSetting) -> Self {
        Self::new(io::ErrorKind::InvalidInput, error)
    }
}
