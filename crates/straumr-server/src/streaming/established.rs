//! What is settled of a connection before HTTP begins on it, and the one place where that becomes
//! the protocol that is spoken.
use super::Config;
#[cfg(feature = "h2")]
pub(crate) use super::Http2;
use std::io;
use straumr_http_core::HttpProtocol;
#[cfg(feature = "tls")]
use {crate::tls::Info, std::sync::Arc};

/// Without the feature nobody can have the settings of HTTP/2, and so no connection goes on with it.
#[cfg(not(feature = "h2"))]
pub(crate) type Http2 = std::convert::Infallible;

/// Why a connection cannot be served as it was opened. It is the direct payload of the
/// [`io::Error`] with the kind [`InvalidInput`](io::ErrorKind::InvalidInput).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum OpeningError {
    /// The handshake has settled on a protocol that this driver does not offer: one that is not in
    /// `runtime::Opening::offer`, or any but HTTP/1.1 for `web::serve_connection`.
    Unoffered,
    /// The `runtime::Opened` is that of another connection.
    Elsewhere,
}
impl std::fmt::Display for OpeningError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Unoffered => "the handshake chose a protocol that this server does not offer",
            Self::Elsewhere => "the stream was opened for another connection",
        })
    }
}
impl std::error::Error for OpeningError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for OpeningError {}
impl From<OpeningError> for io::Error {
    fn from(error: OpeningError) -> Self {
        Self::new(io::ErrorKind::InvalidInput, error)
    }
}

impl Config {
    /// The best protocol of a server with these settings, for what a handshake offers.
    pub(crate) fn best(&self) -> HttpProtocol {
        if self.http2().is_some() {
            HttpProtocol::Http2
        } else {
            HttpProtocol::Http1
        }
    }
    #[cfg(feature = "h2")]
    fn http2(&self) -> Option<&Http2> {
        self.http2.as_ref()
    }
    #[cfg(not(feature = "h2"))]
    #[expect(
        clippy::unused_self,
        reason = "with the feature it has a setting for it"
    )]
    fn http2(&self) -> Option<&Http2> {
        None
    }
    fn prior(&self) -> Option<&Http2> {
        #[cfg(feature = "h2")]
        return self.http2().filter(|http2| http2.prior_knowledge);
        #[cfg(not(feature = "h2"))]
        self.http2()
    }
}

/// What a handshake has settled on. HTTP/2 comes with the settings that allowed it to be offered,
/// so a server that has it off can never have agreed to it.
#[cfg(any(feature = "tls", feature = "tokio"))]
pub(crate) enum Selected {
    Http1,
    /// Few connections need room for them, and all have room for this.
    Http2(Box<Http2>),
}
#[cfg(any(feature = "tls", feature = "tokio"))]
impl Selected {
    /// `None` if a server with these settings did not offer that.
    pub fn of(cfg: &Config, selection: Option<&[u8]>) -> Option<Self> {
        match HttpProtocol::negotiated(cfg.best().offer(), selection)? {
            HttpProtocol::Http1 => Some(Self::Http1),
            HttpProtocol::Http2 => cfg.http2().copied().map(Box::new).map(Self::Http2),
            _ => None,
        }
    }
    fn begin(&self) -> Begin<&Http2> {
        match self {
            Self::Http1 => Begin::Http1 { prior: None },
            Self::Http2(http2) => Begin::Http2(http2),
        }
    }
}

/// How a connection was set up. Only in cleartext can a client begin with HTTP/2 unasked: TLS
/// has settled that, and the client has to keep to it.
pub(crate) enum Established {
    Cleartext,
    #[cfg(feature = "tls")]
    Tls(Arc<Info>, Selected),
    /// By somebody whose handshake nothing more is known of.
    #[cfg(feature = "tokio")]
    ForeignTls(Selected),
}
impl Established {
    /// For the handler, and for whoever reports the handshake.
    #[cfg(feature = "tls")]
    pub fn tls(&self) -> Option<&Arc<Info>> {
        match self {
            Self::Tls(info, _) => Some(info),
            _ => None,
        }
    }
    /// For a driver that speaks HTTP/2 as well.
    pub fn begin<'a>(&'a self, cfg: &'a Config) -> Begin<&'a Http2> {
        match self {
            Self::Cleartext => Begin::Http1 { prior: cfg.prior() },
            #[cfg(feature = "tls")]
            Self::Tls(_, selected) => selected.begin(),
            #[cfg(feature = "tokio")]
            Self::ForeignTls(selected) => selected.begin(),
        }
    }
}

/// How a driver begins. `H` is what it needs for HTTP/2, and [`Infallible`] for one that does not
/// speak it. So there is nothing left to check when it does.
///
/// [`Infallible`]: std::convert::Infallible
pub(crate) enum Begin<H> {
    /// `prior` is there if the client may turn out to begin with HTTP/2.
    Http1 { prior: Option<H> },
    #[cfg_attr(
        not(any(feature = "tls", feature = "tokio")),
        expect(dead_code, reason = "only a handshake settles on it beforehand")
    )]
    Http2(H),
}

#[cfg(all(test, any(feature = "tls", feature = "tokio")))]
#[test]
fn a_selection_is_held_to_the_settings() {
    let is_http2 = |cfg: &Config, selection| {
        Selected::of(cfg, selection).map(|selected| matches!(selected, Selected::Http2(_)))
    };
    let on = Config::default();
    #[cfg(feature = "h2")]
    let off = Config {
        http2: None,
        ..Config::default()
    };
    #[cfg(not(feature = "h2"))]
    let off = Config::default();
    for cfg in [&on, &off] {
        assert_eq!(is_http2(cfg, None), Some(false));
        assert_eq!(is_http2(cfg, Some(b"http/1.1")), Some(false));
        for unknown in [&b""[..], b"h3"] {
            assert_eq!(is_http2(cfg, Some(unknown)), None);
        }
    }
    assert_eq!(is_http2(&off, Some(b"h2")), None);
    assert_eq!(
        is_http2(&on, Some(b"h2")),
        cfg!(feature = "h2").then_some(true)
    );
}

/// Whatever the settings say of cleartext, a client keeps to what its handshake has settled.
#[cfg(all(test, feature = "h2", feature = "tokio"))]
#[test]
fn prior_knowledge_is_for_cleartext_alone() {
    let cfg = Config {
        http2: Some(Http2::default().with_prior_knowledge(true)),
        ..Config::default()
    };
    let prior = |known: Established| match known.begin(&cfg) {
        Begin::Http1 { prior } => prior.is_some(),
        Begin::Http2(_) => panic!("nobody has agreed on it"),
    };
    assert!(prior(Established::Cleartext));
    assert!(!prior(Established::ForeignTls(Selected::Http1)));
}
