use crate::{
    ConnectStage, StatusCode,
    h2::{self, frame::StreamId},
};
use std::{io, sync::Arc};

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum ErrorKind {
    Invalid,
    RandomUnavailable,
    Connect,
    Spawn,
    OriginTls,
    Proxy,
    ProxyTls,
    ProxyAuthenticationRequired,
    ProxyAuthenticationRejected,
    ProxyRefused(StatusCode),
    Socks(SocksReply),
    /// A previous hop ran. The next was never dispatched or the peer
    /// refused it before processing. The source is that hop's [Error].
    RedirectAfterDispatch,
    ConnectTimeout,
    IdleTimeout,
    TotalTimeout,
    HeadTimeout,
    PingTimeout,
    /// Admission failed before request encoding.
    NotSent,
    /// Peer REFUSED_STREAM or GOAWAY before any response on this stream.
    Refused,
    Transport,
    Protocol,
    Truncated,
    Upload,
    Redirect,
    Limit,
    OriginLimit,
    Decode,
    Resume,
    Json,
    Reset(h2::ErrorCode),
}

/// A SOCKS refusal code. The proxy adapter receives the reply byte from
/// either SOCKS version, including unrecognised values.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SocksReply {
    GeneralFailure,
    NotAllowed,
    NetworkUnreachable,
    HostUnreachable,
    ConnectionRefused,
    TtlExpired,
    CommandUnsupported,
    AddressTypeUnsupported,
    RequestRejected,
    IdentUnavailable,
    IdentMismatch,
    Other(u8),
}

impl From<u8> for SocksReply {
    fn from(value: u8) -> Self {
        match value {
            1 => Self::GeneralFailure,
            2 => Self::NotAllowed,
            3 => Self::NetworkUnreachable,
            4 => Self::HostUnreachable,
            5 => Self::ConnectionRefused,
            6 => Self::TtlExpired,
            7 => Self::CommandUnsupported,
            8 => Self::AddressTypeUnsupported,
            91 => Self::RequestRejected,
            92 => Self::IdentUnavailable,
            93 => Self::IdentMismatch,
            other => Self::Other(other),
        }
    }
}

/// A client failure. Compare [Self::kind] for classification. The same
/// kind can describe failures on different hops, streams or dispatch paths.
#[derive(Debug, Clone)]
pub struct Error {
    kind: ErrorKind,
    source: Option<Arc<dyn std::error::Error + Send + Sync>>,
    origin: Option<Arc<url::Origin>>,
    stream: Option<StreamId>,
    connect_stage: Option<ConnectStage>,
    // Includes a peer refusal before processing even if bytes went out.
    // False also covers ambiguous failures once the session owns a job.
    unprocessed: bool,
}
impl Error {
    pub fn new(kind: ErrorKind) -> Self {
        Self {
            kind,
            source: None,
            origin: None,
            stream: None,
            connect_stage: None,
            unprocessed: false,
        }
    }

    pub fn with_source(
        kind: ErrorKind,
        source: impl std::error::Error + Send + Sync + 'static,
    ) -> Self {
        Self {
            source: Some(Arc::new(source)),
            ..Self::new(kind)
        }
    }

    /// Attaches a cause and the phase in which connection establishment failed.
    pub fn with_connect_source(
        kind: ErrorKind,
        stage: ConnectStage,
        source: impl std::error::Error + Send + Sync + 'static,
    ) -> Self {
        Self {
            connect_stage: Some(stage),
            ..Self::with_source(kind, source).unprocessed()
        }
    }

    pub fn kind(&self) -> ErrorKind {
        self.kind
    }

    /// The connection phase, when the producer recorded one.
    pub fn connect_stage(&self) -> Option<ConnectStage> {
        self.connect_stage
    }

    /// The failing hop's origin, excluding credentials, path and query.
    pub fn origin(&self) -> Option<&url::Origin> {
        self.origin.as_deref()
    }

    /// The HTTP/2 stream, once assigned. HTTP/1 has no stream identifier.
    pub fn stream(&self) -> Option<StreamId> {
        self.stream
    }

    pub(crate) fn at(mut self, origin: &Arc<url::Origin>, stream: Option<StreamId>) -> Self {
        self.origin = Some(Arc::clone(origin));
        self.stream = stream;
        self
    }

    pub(crate) fn unprocessed(mut self) -> Self {
        self.unprocessed = true;
        self
    }

    pub(crate) fn after_redirect(self) -> Self {
        if !self.unprocessed {
            return self;
        }
        Self {
            origin: self.origin.clone(),
            stream: self.stream,
            ..Self::with_source(ErrorKind::RedirectAfterDispatch, self)
        }
    }
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "HTTP {:?}", self.kind())
    }
}
impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source.as_deref().map(|cause| cause as _)
    }
}
impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        e.get_ref()
            .and_then(|e| e.downcast_ref::<Self>())
            .cloned()
            .unwrap_or_else(|| Self::with_source(ErrorKind::Transport, e))
    }
}
pub type Result<T> = std::result::Result<T, Error>;
