//! Structured observations of http operations.
use crate::model::*;
use straumr_base::ids::*;
use straumr_diagnostics::{
    Level,
    Level::{Debug, Error},
    Metadata as Meta,
};
use straumr_dial::HttpProtocol;

impl HttpFailure {
    /// Local resource and setup failures warn. TLS retains its own severity.
    pub const fn level(self) -> Level {
        self.diagnostic().0
    }

    /// As [`TlsFailure::judgement`](straumr_tls::model::TlsFailure::judgement).
    pub const fn judgement(self) -> Option<JudgementId> {
        self.diagnostic().1
    }

    pub(crate) const fn diagnostic(self) -> (Level, Option<JudgementId>) {
        match self {
            Self::OriginTls(cause) | Self::ProxyTls(cause) | Self::PacTls(cause) => {
                cause.diagnostic()
            }
            Self::TaskPanicked => (Level::Error, None),
            Self::TaskCancelled => (Level::Debug, None),
            Self::Local(_) | Self::Socket(_) | Self::WorkerRefused(_) | Self::TlsSetup => {
                (Level::Warn, None)
            }
            Self::Limit(_)
            | Self::Proxy
            | Self::Unreachable(_)
            | Self::NoRoute(_)
            | Self::Silent(_)
            | Self::Timeout
            | Self::PingTimeout
            | Self::Transport(_)
            | Self::Protocol
            | Self::Truncated
            | Self::Reset
            | Self::GoAway
            | Self::Request => (Level::Debug, None),
        }
    }
}

fn failed(connection: ClientConnection, failure: HttpFailure) -> Meta {
    let (level, id) = failure.diagnostic();
    Meta::client(level, connection).judged(id)
}

straumr_diagnostics::events! {Event {
    /// An HTTP client has a connection to run HTTP on. No request need have begun on it. There
    /// is one [`HttpConnectionRetired`](Self::HttpConnectionRetired) with the same number when it
    /// is over.
    ///
    /// The two can arrive in the other order if the connection was opened in the lookup of a
    /// proxy, whose events come later. If that lookup panics, this one is lost.
    HttpConnectionOpened {
        connection: ClientConnection,
        /// What the client asked the connector for. With HTTP/2 here and HTTP/1.1 as the
        /// `protocol`, a server that was asked over TLS did not choose HTTP/2. A connector
        /// of the application's can have reasons of its own.
        preferred: HttpProtocol,
        /// What is spoken on it.
        protocol: HttpProtocol,
    } => Meta::client(Debug, connection),
    /// A connection of an HTTP client takes no more requests, and those that it had are over.
    ///
    /// Events of a client name the connection that they are about, from its dial on, with a number
    /// and with whose client it is. The `Error` of a request has the same.
    HttpConnectionRetired {
        connection: ClientConnection,
        protocol: HttpRetiredProtocol,
        /// So many requests began on it, those that were made again or came of a redirect
        /// included. Not every one need have been sent. All but the first used it again.
        requests: u64,
        end: HttpConnectionEnd,
    } => match end {
        HttpConnectionEnd::Retired(_) => Meta::client(Debug, connection),
        HttpConnectionEnd::Failed { failure, .. } => failed(connection, failure),
    },
    #[cfg(any(feature="blocking",feature="tokio"))]
    /// A decoder rejected response bytes. Framing may still be incomplete.
    HttpDecodeRejected {
        exchange: HttpExchange,
        cause: crate::DecodeError,
    } => Meta::client(Debug, exchange.connection),
    /// A dial of a client's pool gave no connection. Told once for each, however many requests
    /// waited for it, and not for one that was given up. A connector can have told of the parts,
    /// as with `ProxyRouteFailed`, so do not add those up with this.
    HttpDialFailed {
        /// The one that there would have been.
        connection: ClientConnection,
        /// `None` if the connector did not say.
        stage: Option<HttpDialStage>,
        cause: HttpFailure,
    } => failed(connection, cause),
    /// A request had waited for the dial of another one, and failed with it.
    HttpDialFailureReused {
        /// That of the dial.
        connection: ClientConnection,
    } => Meta::client(Debug, connection),
    HttpGoAway {
        connection: ClientConnection,
        /// The HTTP/2 error code that the peer gave.
        code: H2ErrorCode,
    } => Meta::client(Debug, connection),
    /// The HTTP client broke an invariant of its own, at this place in its source.
    /// Only the source file name is retained, without any build directories.
    /// This is a bug in straumr. Please report it.
    HttpInvariant {
        file: &'static str,
        line: u32,
    } => Meta::new(Error, None),
    /// The pool gave up an origin, since it may have no more of them. This is about the pool, and
    /// each connection that was still open tells of its own end.
    HttpOriginEvicted {
        purpose: ClientPurpose,
        /// So many were in the pool for it. Some can have been about to end already.
        connections: usize,
    } => Meta::new(Debug, None),
    /// The client follows a redirect. One that it does not follow is the response of its request,
    /// which has the reason, and is not told here.
    HttpRedirect {
        /// The one that the redirect came over, and not that of the next request.
        connection: ClientConnection,
        cross_origin: bool,
    } => Meta::client(Debug, connection),
    /// The client is about to make a request again, since the pooled connection that it
    /// was given was gone. Only one that is set to do so does.
    HttpReplay {
        /// The one that was gone.
        connection: ClientConnection,
        /// How the first attempt failed.
        failure: HttpFailure,
    } => failed(connection, failure),
    /// Best effort close after retirement. A farewell also sends final protocol output.
    HttpTransportClosed {
        connection: ClientConnection,
        farewell: bool,
        outcome: HttpShutdown,
    } => Meta::client(Debug, connection),
}}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn task_termination_has_three_distinct_levels() {
        assert_eq!(HttpFailure::TaskCancelled.level(), Level::Debug);
        assert_eq!(HttpFailure::WorkerRefused(None).level(), Level::Warn);
        assert_eq!(HttpFailure::TaskPanicked.level(), Level::Error);
    }
}
