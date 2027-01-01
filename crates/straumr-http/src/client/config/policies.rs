use super::*;
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum Redirect {
    #[default]
    Manual,
    SameOrigin(NonZeroUsize),
    Follow(NonZeroUsize),
}
/// Why automatic redirect handling returned the redirect response.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RedirectRefusal {
    /// The destination has a different origin and the policy is same-origin only.
    CrossOrigin,
    /// Following to a different origin would forward the request body.
    CrossOriginBody,
    /// Preserving an unsafe method would strip an HTTP condition or Idempotency-Key.
    CrossOriginPrecondition,
    /// The redirect would repeat an unsafe method at another origin, even with no body.
    CrossOriginMethod,
    /// Following requires replaying a body that can only be sent once.
    UnreplayableBody,
    /// As many redirects were followed as [`Redirect`] allows.
    TooManyRedirects,
    /// The response came over HTTPS and points to a URL without it.
    Downgrade,
    /// There is more than one `Location`, or it is no URL that a request can be
    /// sent to.
    InvalidLocation,
    /// This client sends no request like the one asked for: its URL has
    /// credentials or a scheme that [`Config::scheme_policy`] refuses, or it is
    /// over a limit.
    Inadmissible(AdmissionFailure),
}

/// Whether the client makes a request again by itself. Redirects are a matter of
/// [`Redirect`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum Replay {
    /// Every failure is the caller's to deal with.
    #[default]
    Never,
    /// Make a request once more if the pooled connection that it was given turns out
    /// to be gone. A server can close one just as a request starts on it.
    ///
    /// All of this has to hold:
    /// - The connection came from inventory or another caller's completed dial.
    /// - It closed, broke or did not answer an HTTP/2 ping, or the server's `GOAWAY`
    ///   left the request out: [`ErrorKind::ConnectionClosed`],
    ///   [`Transport`](ErrorKind::Transport), [`Truncated`](ErrorKind::Truncated),
    ///   [`PingTimeout`](ErrorKind::PingTimeout) or `GoAway`.
    /// - Nothing had come that is known to belong to an answer to this request, not even
    ///   a part of its head.
    /// - The method is idempotent (`GET`, `HEAD`, `OPTIONS`, `TRACE`, `PUT`, `DELETE`, `QUERY`),
    ///   or the client knows that the server did not process the request.
    /// - The body was made with [`Body::bytes`] or [`Body::empty`], as those of
    ///   [`RequestBuilder::json`] and [`RequestBuilder::form`] are. One that is read from somewhere,
    ///   a [`Multipart`] among them, cannot be sent twice.
    ///
    /// The second attempt goes to a connection that came into the pool after the first
    /// was lost, and to a new one if there is none. So it does not meet another that
    /// has been as idle as that. It counts towards the same total timeout, and every
    /// redirect that is followed can have one too. It is the last: if it fails, that is
    /// the error, with the first one in [`Error::lost_attempts`]. It can also find no
    /// connection, or no place for one ([`ErrorKind::PoolFull`]).
    ///
    /// The server may have acted on the first attempt. A repeated `DELETE` can return
    /// 404 because the first attempt already deleted the resource, and a `PUT` with a
    /// condition 412 because the first attempt already changed it. See
    /// [`Response::lost_attempts`] for the evidence from that attempt.
    StaleConnection,
}

/// Allowed URL schemes for requests and redirect destinations.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum SchemePolicy {
    #[default]
    Any,
    HttpsOnly,
    /// Require HTTPS except for direct loopback HTTP. These HTTP requests use
    /// TCP directly, bypassing the configured connector. Validation rejects
    /// connectors that forbid this, including the Unix socket connector.
    HttpsOrLoopback,
}

/// Which version of HTTP to ask a server for. [`Response::protocol`] says which one
/// it was.
///
/// A connector of the application's own can return a connection that speaks another
/// version than it was asked for, and that is used as it is.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProtocolPolicy {
    #[default]
    Http1,
    /// Offer HTTP/2 and HTTP/1.1 to `https` servers by ALPN, and speak what they
    /// select, or HTTP/1.1 if they select nothing. Speak HTTP/1.1 to `http` servers.
    #[cfg(feature = "h2")]
    NegotiateHttp2OverTls,
    /// Treat `https` servers as [`Self::NegotiateHttp2OverTls`] does, with the fallback to
    /// HTTP/1.1. Speak HTTP/2 to `http` servers without asking.
    ///
    /// That goes for every `http` server that the client gets to, by a redirect too.
    /// Use this only if every one of them accepts that on its `http` port. That a server
    /// selects HTTP/2 over TLS does not tell.
    #[cfg(feature = "h2")]
    Http2PriorKnowledgeOnHttp,
}

impl ProtocolPolicy {
    /// For [`Target::preferred_protocol`](crate::Target::preferred_protocol).
    pub(in crate::client) fn preferred(self, scheme: straumr_http_core::Scheme) -> HttpProtocol {
        match (self, scheme) {
            (Self::Http1, _) => HttpProtocol::Http1,
            #[cfg(feature = "h2")]
            (Self::NegotiateHttp2OverTls, straumr_http_core::Scheme::Http) => HttpProtocol::Http1,
            #[cfg(feature = "h2")]
            (Self::NegotiateHttp2OverTls | Self::Http2PriorKnowledgeOnHttp, _) => {
                HttpProtocol::Http2
            }
        }
    }
}
