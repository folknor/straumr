use crate::StatusCode;
use std::{io, sync::Arc};
use straumr_http_core::h2::{self, frame::StreamId};

/// The phase in which a connection attempt failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectStage {
    /// Resolving the origin address.
    Resolve,
    /// Opening a TCP connection.
    Tcp,
    /// Negotiating TLS and authenticating the origin.
    Tls,
    /// Establishing a custom route.
    Connector,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum ErrorKind {
    Invalid,
    RandomUnavailable,
    Connect,
    Spawn,
    /// The client refused the origin certificate with this TLS alert.
    OriginCertificate(straumr_tls::tls::AlertDescription),
    /// Another failure negotiating TLS with the origin.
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

impl ErrorKind {
    /// Classify a failure from [crate::Target::origin] before attaching
    /// its source, including when the connection runs through a tunnel.
    pub fn origin_tls(source: &io::Error) -> Self {
        crate::tls::certificate_rejection(source).map_or(Self::OriginTls, Self::OriginCertificate)
    }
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

/// Progress at the request transport boundary, independent of peer processing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dispatch {
    /// No request bytes were written or can still be written.
    NotSent,
    /// A partial write, a possible pending write, or uncertain progress.
    MaybeSent,
    /// The transport accepted the complete request, including its framing.
    Sent,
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
    dispatch: Dispatch,
    redirected: bool,
}
impl Error {
    pub fn new(kind: ErrorKind) -> Self {
        Self {
            kind,
            source: None,
            origin: None,
            stream: None,
            connect_stage: None,
            dispatch: Dispatch::NotSent,
            redirected: false,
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
            ..Self::with_source(kind, source)
        }
    }

    pub(crate) fn timeout(stage: ConnectStage) -> Self {
        Self {
            connect_stage: Some(stage),
            ..Self::new(ErrorKind::ConnectTimeout)
        }
    }

    pub(crate) fn connector_failure(mut self) -> Self {
        if self.kind == ErrorKind::ConnectTimeout {
            self.connect_stage.get_or_insert(ConnectStage::Connector);
        }
        self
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

    /// Transport progress on the failing hop. A refused stream can be
    /// fully sent. Never infer retry safety for earlier hops from this.
    /// For RedirectAfterDispatch inspect the source for that hop's progress.
    pub fn dispatch(&self) -> Dispatch {
        self.dispatch
    }

    /// Whether an earlier hop already returned a redirect.
    pub fn redirected(&self) -> bool {
        self.redirected
    }

    pub(crate) fn progress(mut self, dispatch: Dispatch, redirected: bool) -> Self {
        self.dispatch = dispatch;
        self.redirected = redirected;
        self
    }

    pub(crate) fn after_redirect(self) -> Self {
        if !self.redirected
            || (self.dispatch != Dispatch::NotSent && self.kind != ErrorKind::Refused)
        {
            return self;
        }
        Self {
            origin: self.origin.clone(),
            stream: self.stream,
            redirected: true,
            dispatch: Dispatch::MaybeSent,
            ..Self::with_source(ErrorKind::RedirectAfterDispatch, self)
        }
    }
}

/// The setting a client was refused for, named by its path in
/// [`Config`](crate::Config), such as `limits.h2_streams`. It is the source
/// of the [`ErrorKind::Invalid`] that
/// [`Config::validate`](crate::Config::validate) and the client constructors
/// give.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidSetting(pub &'static str);
impl std::fmt::Display for InvalidSetting {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the client setting {} is out of range", self.0)
    }
}
impl std::error::Error for InvalidSetting {}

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

#[cfg(test)]
mod tests {
    use super::*;
    use straumr_tls::tls::{AlertDescription as Alert, Error as TlsError};

    #[test]
    fn only_local_certificate_refusals_classify_as_origin_certificates() {
        for (cause, expected) in [
            (
                TlsError::CertificateExpired,
                ErrorKind::OriginCertificate(Alert::CertificateExpired),
            ),
            (
                TlsError::CertificateRejected(Alert::AccessDenied),
                ErrorKind::OriginCertificate(Alert::AccessDenied),
            ),
            (
                TlsError::AlertReceived(Alert::UnknownCa),
                ErrorKind::OriginTls,
            ),
            (
                TlsError::CertificateRejected(Alert::InternalError),
                ErrorKind::OriginTls,
            ),
            (TlsError::HandshakeFailure, ErrorKind::OriginTls),
        ] {
            let source = io::Error::new(io::ErrorKind::InvalidData, cause);
            assert_eq!(ErrorKind::origin_tls(&source), expected);
        }
        assert_eq!(
            ErrorKind::origin_tls(&io::Error::from(io::ErrorKind::BrokenPipe)),
            ErrorKind::OriginTls
        );
    }
}
