//! Protocol offers and settled origin sessions.
use super::*;
/// The version of HTTP that a connection speaks. What a client asks for is a
/// `ProtocolPolicy`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Protocol {
    Http1,
    Http2,
}

impl Protocol {
    #[cfg(feature = "high-level-client")]
    pub(crate) const fn diagnostic(self) -> straumr_diagnostics::HttpProtocol {
        match self {
            Self::Http1 => straumr_diagnostics::HttpProtocol::Http1,
            Self::Http2 => straumr_diagnostics::HttpProtocol::Http2,
        }
    }
    pub(super) const fn alpn(self) -> &'static [u8] {
        match self {
            Self::Http1 => straumr_tls::ALPN_HTTP_11,
            Self::Http2 => straumr_tls::ALPN_H2,
        }
    }
    pub(super) fn offers(self) -> &'static [Self] {
        match self {
            Self::Http1 => &[Self::Http1],
            Self::Http2 => &[Self::Http2, Self::Http1],
        }
    }
    fn alpn_offer(self) -> Vec<&'static [u8]> {
        self.offers().iter().copied().map(Self::alpn).collect()
    }
    pub(super) fn negotiated(self, selection: Option<&[u8]>) -> io::Result<Self> {
        let Some(selected) = selection else {
            return Ok(Self::Http1);
        };
        self.offers()
            .iter()
            .copied()
            .find(|protocol| protocol.alpn() == selected)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, TransportFailure::UnexpectedAlpn)
            })
    }
}

pub enum OriginPlan {
    Plain(Protocol),
    Tls(TlsOffer),
}
pub struct TlsOffer {
    pub(super) origin: OriginHost,
    pub(super) preferred: Protocol,
}
impl TlsOffer {
    /// Validate settings and construct the client before dialling.
    pub async fn prepare(
        self,
        policy: &TlsPolicy,
    ) -> std::result::Result<Negotiation, TlsSetupError> {
        let offer = self.preferred.alpn_offer();
        let session = policy.client(self.origin.tls_name(), &offer).await?;
        Ok(Negotiation {
            session: Box::new(session),
            preferred: self.preferred,
        })
    }
}
pub enum OriginSession {
    Plain(Protocol),
    Tls(Negotiation),
}
pub struct Negotiation {
    session: Box<TlsSession>,
    preferred: Protocol,
}
impl Negotiation {
    /// Run the origin handshake. The result owns the negotiated protocol and identity.
    pub async fn open(self, io: impl Duplex + 'static) -> io::Result<Transport> {
        let tls = self.session.open(io).await?;
        let protocol = self.preferred.negotiated(tls.protocol())?;
        let info = tls.connection().handshake_info();
        Ok(Transport::origin_tls(tls, protocol, info))
    }
}
