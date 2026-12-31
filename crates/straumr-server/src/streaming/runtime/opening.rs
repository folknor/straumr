//! What a stream goes through before HTTP begins on it.
use super::super::{
    Config,
    established::{Established, OpeningError, Selected},
};
use crate::ConnectionKey;
use std::{io, sync::Arc};
use straumr_http_core::HttpProtocol;

/// Turns one stream into a connection that a server with these settings can serve. A connection has
/// one, and what comes of it goes to [`serve_connection`](crate::web::runtime::serve_connection),
/// or is what the hook of [`tcp_with`](crate::web::runtime::Server::tcp_with) returns.
///
/// It decides what a handshake may offer, and the same settings then serve what was agreed on. So
/// choose here how the stream is secured, and give it the stream of its own connection: what it makes
/// of another is served as this one. HTTP/2 without a handshake needs
/// `Http2::prior_knowledge`, and only a stream in [`cleartext`](Self::cleartext) can have it.
pub struct Opening {
    /// The connection of a listener that this is for.
    admitted: Option<ConnectionKey>,
    cfg: Arc<Config>,
}

/// A stream on which HTTP can begin, with all that is known of its security. From an [`Opening`].
#[must_use = "nobody serves the connection otherwise"]
pub struct Opened<S> {
    stream: S,
    known: Established,
    by: Opening,
}

impl Opening {
    /// For a stream of your own. All of its connection goes by `config`.
    pub fn new(config: Config) -> Self {
        Self {
            admitted: None,
            cfg: Arc::new(config),
        }
    }
    pub(super) fn admitted(key: ConnectionKey, cfg: &Arc<Config>) -> Self {
        Self {
            admitted: Some(key),
            cfg: Arc::clone(cfg),
        }
    }

    /// The protocols that a handshake may offer, best first, for one that somebody else makes. See
    /// [`HttpProtocol::alpn`] for their names.
    pub fn offer(&self) -> &'static [HttpProtocol] {
        self.cfg.best().offer()
    }

    /// Performs the handshake as the server. HTTP/2 is offered if `Config::http2` is there and the
    /// configuration of the `acceptor` does not leave it out. Put a timeout around it, unless it is
    /// for the hook of a listener, which has one.
    #[cfg(feature = "tls")]
    pub async fn accept_tls<S>(
        self,
        acceptor: &crate::tls::Acceptor,
        stream: S,
    ) -> io::Result<Opened<straumr_tls::TlsStream<S>>>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        let (stream, info) = acceptor.shake_hands(stream, self.cfg.best()).await?;
        let selected = Selected::of(&self.cfg, stream.connection().alpn_selected())
            .ok_or_else(|| io::Error::other(crate::tls::SelectionFault))?;
        Ok(self.opened(stream, Established::Tls(info, selected)))
    }

    /// A stream that nothing secures, or that has its security from a layer below which has settled no
    /// protocol, such as a tunnel. For TLS there are `accept_tls` and
    /// [`foreign_tls`](Self::foreign_tls).
    pub fn cleartext<S>(self, stream: S) -> Opened<S> {
        self.opened(stream, Established::Cleartext)
    }

    /// A stream whose TLS handshake was made elsewhere, from [`offer`](Self::offer), with what
    /// ALPN has `selected`. `None` if the client did not use ALPN, which means HTTP/1.1. Any protocol
    /// that was not on offer is [`OpeningError::Unoffered`].
    ///
    /// Of that handshake the server knows only what you say. To hand over one that chose HTTP/2
    /// is to vouch for what HTTP/2 asks of TLS (RFC 9113 section 9.2). Handlers
    /// find nothing of it in `ContextInfo::tls`.
    pub fn foreign_tls<S>(self, stream: S, selected: Option<&[u8]>) -> io::Result<Opened<S>> {
        let selected = Selected::of(&self.cfg, selected).ok_or(OpeningError::Unoffered)?;
        Ok(self.opened(stream, Established::ForeignTls(selected)))
    }

    fn opened<S>(self, stream: S, known: Established) -> Opened<S> {
        Opened {
            stream,
            known,
            by: self,
        }
    }
}

impl<S> Opened<S> {
    /// Another form of the same stream.
    #[cfg(feature = "tls")]
    pub(super) fn map<T>(self, map: impl FnOnce(S) -> T) -> Opened<T> {
        Opened {
            stream: map(self.stream),
            known: self.known,
            by: self.by,
        }
    }
    /// For the connection of a listener, or for one that a caller drives. One for another would come with the
    /// security of that one, and with its settings.
    pub(super) fn of(
        self,
        admitted: Option<ConnectionKey>,
    ) -> Result<(S, Established, Arc<Config>), OpeningError> {
        if self.by.admitted == admitted {
            Ok((self.stream, self.known, self.by.cfg))
        } else {
            Err(OpeningError::Elsewhere)
        }
    }
}
