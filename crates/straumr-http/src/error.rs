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

/// Which places a request found none free of. Each is a setting, except that the
/// server can lower the number of streams.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PoolLimit {
    /// [`ClientLimits::origins`](crate::ClientLimits::origins), with all of
    /// them in use.
    Origins,
    /// [`Config::max_connections_per_host`](crate::Config::max_connections_per_host).
    /// Also when more streams on a connection there would have helped.
    ConnectionsPerHost,
    /// [`ClientLimits::connections`](crate::ClientLimits::connections).
    Connections,
    /// The server lowered the number of streams it allows at once after this
    /// request had been given a place on the connection.
    Streams,
}

/// What happened. No kind says whether to retry: see [`Error::unprocessed`].
#[non_exhaustive]
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum ErrorKind {
    /// The request or the configuration cannot be used.
    Invalid,
    /// The system gave no random numbers.
    RandomUnavailable,
    /// The lookup or the dial failed. See [`Error::connect_stage`].
    Connect,
    /// No thread could be started for the connection.
    Spawn,
    /// The client refused the origin certificate with this TLS alert.
    OriginCertificate(straumr_tls::tls::AlertDescription),
    /// Another failure negotiating TLS with the origin.
    OriginTls,
    /// The proxy failed in another way than those below, or its settings did.
    Proxy,
    /// TLS with the proxy failed.
    ProxyTls,
    /// The proxy asks for a login, and there is none for it.
    ProxyAuthenticationRequired,
    /// The proxy refused the login.
    ProxyAuthenticationRejected,
    /// The proxy answered `CONNECT` with this status.
    ProxyRefused(StatusCode),
    /// The SOCKS proxy refused the connection.
    Socks(SocksReply),
    /// No connection was ready within the connect timeout.
    ConnectTimeout,
    /// Neither side moved a byte of a body for the idle timeout.
    IdleTimeout,
    /// The request with all its redirects took longer than it may.
    TotalTimeout,
    /// No final response head came within the head timeout.
    HeadTimeout,
    /// An HTTP/2 ping got no answer in time.
    PingTimeout,
    /// There was no place for the request.
    PoolFull(PoolLimit),
    /// The connection that the request was given stopped taking requests
    /// before this one began on it.
    ConnectionClosed,
    /// The connection broke.
    Transport,
    /// The peer broke the rules of HTTP, or its response head is over a limit of
    /// this client. The source says how, if it is known, also when this side
    /// reset the stream for it.
    Protocol,
    /// The response ended early.
    Truncated,
    /// The body of the request failed or had another length than declared, or a
    /// successful response was complete before the upload was.
    Upload,
    /// A limit of the client was reached.
    Limit,
    /// The body of the response cannot be decoded.
    Decode,
    /// The response does not continue the download as asked, or a resumable
    /// upload has no usable offset.
    Resume,
    /// JSON could not be written or read.
    Json,
    /// The peer reset the HTTP/2 stream with this code. A reset of this side is
    /// [`Self::Protocol`].
    Reset(h2::ErrorCode),
    /// The peer sent a `GOAWAY` with this code that left the stream out.
    GoAway(h2::ErrorCode),
    /// An [`io::Error`] from outside the client, made into this type by `?`.
    Io,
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

/// How much of a request the transport took, in the order of progress. It says
/// nothing about what the peer did with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Dispatch {
    /// No byte of the HTTP request was written or can still be written. Others
    /// may have been before it: a TLS handshake, or a `CONNECT` and a login at
    /// a proxy.
    NotSent,
    /// A partial write, a possible pending write, or uncertain progress.
    MaybeSent,
    /// The transport accepted the complete request, including its framing.
    Sent,
}

/// What is known of the request that an error is about. Only the client makes
/// one, from what it recorded of that very exchange.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Evidence {
    pub dispatch: Dispatch,
    pub unprocessed: bool,
    pub reused: Option<bool>,
    pub redirected: bool,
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
    evidence: Option<Evidence>,
}
impl Error {
    /// An error that belongs to no request, until the client reports it as the
    /// failure of one.
    pub fn new(kind: ErrorKind) -> Self {
        Self {
            kind,
            source: None,
            origin: None,
            stream: None,
            connect_stage: None,
            evidence: None,
        }
    }

    /// As [`Self::new`], with a cause.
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

    /// A forward proxy speaks once the connection is there. The stage of an
    /// error it brings from elsewhere is not one of this request.
    pub(crate) fn connected(mut self) -> Self {
        self.connect_stage = None;
        self
    }

    pub fn kind(&self) -> ErrorKind {
        self.kind
    }

    /// Whether one of the client's own time limits ended the request. An
    /// address that the system gave up on is [`ErrorKind::Connect`] and not
    /// one of these.
    pub fn is_timeout(&self) -> bool {
        matches!(
            self.kind,
            ErrorKind::ConnectTimeout
                | ErrorKind::HeadTimeout
                | ErrorKind::IdleTimeout
                | ErrorKind::TotalTimeout
                | ErrorKind::PingTimeout
        )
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

    /// What this request is known to have come to replaces whatever the error
    /// says of another one: it can be the error of any request, handed in by a
    /// connector or a forward proxy.
    pub(crate) fn of(
        mut self,
        origin: &Arc<url::Origin>,
        stream: Option<StreamId>,
        evidence: Evidence,
    ) -> Self {
        self.origin = Some(Arc::clone(origin));
        self.stream = stream;
        self.evidence = Some(evidence);
        self
    }

    /// How much was sent, or `None` for an error that is not about a request of
    /// the client, such as one that a parser gave or that was made with
    /// [`Self::new`].
    ///
    /// After a redirect this is the furthest that any request of the call came,
    /// at least [`Dispatch::MaybeSent`], since the first one was answered. A
    /// complete request can still have been refused: see [`Self::unprocessed`].
    pub fn dispatch(&self) -> Option<Dispatch> {
        self.evidence.map(|known| known.dispatch)
    }

    /// Whether it is certain that nobody acted on the HTTP request: nothing of
    /// it was sent, or an HTTP/2 server gave its word that it did nothing with
    /// it. Never after a response of any kind, an interim one included, and so
    /// never after a redirect. False also means that it is not known.
    ///
    /// This speaks of the HTTP request only. A lookup, a `CONNECT` or a login
    /// at a proxy may have gone before it, and the reader of its body may have
    /// been read from. Whether the request would do better a second time is
    /// another question.
    pub fn unprocessed(&self) -> bool {
        self.evidence.is_some_and(|known| known.unprocessed)
    }

    /// Whether an earlier request had begun on the connection when this one did. `None` if it never began on one, or if that is not known.
    pub fn connection_reused(&self) -> Option<bool> {
        self.evidence?.reused
    }

    /// Whether an earlier hop already returned a redirect that was followed.
    pub fn redirected(&self) -> bool {
        self.evidence.is_some_and(|known| known.redirected)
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
/// Gives back the client's own error if a reader of this crate wrapped one.
/// Anything else came from outside the client, such as from where a response was
/// copied to, and says nothing about a request: [`ErrorKind::Io`].
impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        e.get_ref()
            .and_then(|e| e.downcast_ref::<Self>())
            .cloned()
            .unwrap_or_else(|| Self::with_source(ErrorKind::Io, e))
    }
}
pub type Result<T> = std::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::*;
    use straumr_tls::tls::{
        AlertDescription as Alert, CertificateError, CertificateReason as Reason,
        Error as TlsError, VerifierUnavailable,
    };

    #[test]
    fn a_foreign_error_says_nothing_about_a_request() {
        let sink = Error::from(io::Error::from(io::ErrorKind::BrokenPipe));
        assert_eq!(sink.kind(), ErrorKind::Io);
        for error in [sink, Error::new(ErrorKind::Resume)] {
            assert_eq!(error.dispatch(), None);
            assert_eq!(error.connection_reused(), None);
            assert!(!error.unprocessed() && !error.redirected());
        }
        let known = Evidence {
            dispatch: Dispatch::Sent,
            unprocessed: true,
            reused: Some(true),
            redirected: false,
        };
        let origin = Arc::new(url::Origin::new_opaque());
        let ours = Error::new(ErrorKind::PingTimeout).of(&origin, None, known);
        let ours = Error::from(io::Error::other(ours));
        assert!(ours.is_timeout() && ours.unprocessed());
        assert_eq!(ours.dispatch(), Some(Dispatch::Sent));
    }

    #[test]
    fn only_local_certificate_refusals_classify_as_origin_certificates() {
        for (cause, expected) in [
            (
                TlsError::Certificate(Reason::Expired.into()),
                ErrorKind::OriginCertificate(Alert::CertificateExpired),
            ),
            (
                TlsError::Certificate(
                    CertificateError::new(Reason::Verifier { code: None })
                        .with_alert(Alert::AccessDenied),
                ),
                ErrorKind::OriginCertificate(Alert::AccessDenied),
            ),
            (
                TlsError::AlertReceived(Alert::UnknownCa),
                ErrorKind::OriginTls,
            ),
            (
                TlsError::VerifierUnavailable(VerifierUnavailable::new("no clock")),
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
