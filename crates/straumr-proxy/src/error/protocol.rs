//! Protocol, login and caller errors.
use super::*;
/// What the proxy sent that breaks its protocol or exceeds a handshake limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ProxyViolation {
    /// The replies went over the handshake's total byte budget, whatever the
    /// protocol.
    ReplyTooLong,
    Http(HttpViolation),
    HttpResponse(PeerError),
    Socks(SocksViolation),
    Ntlm(NtlmViolation),
}
impl fmt::Display for ProxyViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ReplyTooLong => f.write_str("reply too long"),
            Self::HttpResponse(PeerError::OverLimit(over)) => write!(
                f,
                "the response to CONNECT exceeded {} ({})",
                over.limit().setting(),
                over.max()
            ),
            // The rule it broke is the `source()` of the error.
            Self::HttpResponse(_) => f.write_str("not an HTTP response to CONNECT"),
            Self::Http(why) => why.fmt(f),
            Self::Socks(why) => why.fmt(f),
            Self::Ntlm(why) => why.fmt(f),
        }
    }
}

reasons! {
    /// An HTTP proxy's reply to CONNECT, or its login exchange.
    HttpViolation {
        TooManyLoginRequests => "login took too many requests",
        ClosedDuringLogin => "connection closed during the login",
        LoginToken => "login token",
    }
}

reasons! {
    SocksViolation {
        NotAReply => "not a SOCKS reply",
        UnofferedLogin => "a SOCKS login that was not offered",
        AddressType => "SOCKS address type",
        Reserved => "nonzero reserved byte in SOCKS reply",
    }
}

reasons! {
    NtlmViolation {
        Challenge => "NTLM challenge",
        TargetInfo => "NTLM target info",
        Timestamp => "NTLM timestamp",
        AvPairLength => "NTLM AV pair length",
    }
}

reasons! {
    /// How a caller drove a `Handshake`, or a connection that forwards, against its contract.
    Misuse {
        BytesBeforeRequest => "bytes before a request",
        OutOfOrder => "handshake driven out of order",
        /// The login of a request was asked for before the `ForwardRequest` was ready.
        NotReady => "a forwarded request without its turn",
    }
}

reasons! {
    /// Internal states that should be impossible.
    Invariant {
        TableOrigin => "inconsistent proxy table origin",
        NamedSearch => "search result for a configured script",
        UnexpectedForward => "forwarding on a tunnel-only route",
        EmptyPlan => "no route or address to try",
        HttpEvent => "unexpected HTTP client event",
        HttpInput => "HTTP client did not accept the requested input",
        LoginPlan => "a login step without its login",
    }
}
