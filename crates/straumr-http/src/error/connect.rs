//! What a connector reports, in the words of the client.
use super::*;
impl From<ConnectorStage> for ConnectStage {
    fn from(stage: ConnectorStage) -> Self {
        match stage {
            ConnectorStage::Resolve => Self::Resolve,
            ConnectorStage::Dial => Self::Dial,
            ConnectorStage::Tls => Self::Tls,
            ConnectorStage::Connector => Self::Connector,
        }
    }
}

impl From<straumr_dial::ErrorKind> for ErrorKind {
    fn from(kind: straumr_dial::ErrorKind) -> Self {
        use straumr_dial::ErrorKind as D;
        match kind {
            D::Local(local) => Self::Local({
                use straumr_dial::LocalKind as D;
                match local {
                    D::Tls => LocalKind::Tls,
                    D::TlsWorker(why) => LocalKind::TlsWorker(why),
                    D::Random => LocalKind::Random,
                    D::Socket => LocalKind::Socket,
                    D::Invariant => LocalKind::Invariant,
                    D::ProxyCapacity => LocalKind::ProxyCapacity,
                    D::ProxyLookup => LocalKind::ProxyLookup,
                    D::LoginProvider => LocalKind::LoginProvider,
                }
            }),
            D::ProxyRefused(s) => Self::ProxyRefused(s),
            D::Invalid => Self::Invalid,
            D::Connect => Self::Connect,
            D::TlsSetup => Self::TlsSetup,
            D::OriginCertificate => Self::OriginCertificate,
            D::OriginTls => Self::OriginTls,
            D::ProxyCertificate => Self::ProxyCertificate,
            D::ProxyTls => Self::ProxyTls,
            D::Proxy => Self::Proxy,
            D::ProxyAuthenticationRequired => Self::ProxyAuthenticationRequired,
            D::ProxyAuthenticationRejected => Self::ProxyAuthenticationRejected,
            D::ProxyDigestRenewalExhausted => Self::ProxyDigestRenewalExhausted,
            D::Socks => Self::Socks,
            D::ConnectTimeout => Self::ConnectTimeout,
        }
    }
}
impl From<straumr_dial::model::ConnectFailure> for HttpFailure {
    fn from(f: straumr_dial::model::ConnectFailure) -> Self {
        use straumr_dial::model::ConnectFailure as D;
        match f {
            D::Invalid => Self::Request,
            D::TlsSetup => Self::TlsSetup,
            D::Timeout => Self::Timeout,
            D::Proxy => Self::Proxy,
            D::Local(v) => Self::Local(v),
            D::Socket(v) => Self::Socket(v),
            D::OriginTls(v) => Self::OriginTls(v),
            D::ProxyTls(v) => Self::ProxyTls(v),
            D::PacTls(v) => Self::PacTls(v),
            D::Unreachable(v) => Self::Unreachable(v),
            D::NoRoute(v) => Self::NoRoute(v),
            D::Silent(v) => Self::Silent(v),
            D::Transport(v) => Self::Transport(v),
        }
    }
}
impl From<ConnectError> for Error {
    fn from(e: ConnectError) -> Self {
        let stage = e.stage().into();
        Self::from_connector(e, Some(stage))
    }
}
impl Error {
    pub(super) fn from_connector(e: ConnectError, stage: Option<ConnectStage>) -> Self {
        // Only what the connector said beside the kind. An error made around this one keeps it.
        let known = match e.tls() {
            Some((peer, t)) => Some(Known::Tls(peer, t.clone())),
            None => e.told().map(|told| Known::Told(told.into())),
        };
        let known = known.map(|known| Contained::new(Arc::new(known)));
        let source = e.shared_source().map(|error| Cause { error });
        Self {
            source,
            known,
            connect_stage: stage,
            ..Error::new(Reason::Connector(e.into_reason()))
        }
    }
}
