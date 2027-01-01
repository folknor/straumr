//! Protocol offers and settled origin sessions.
use super::*;

/// What the origin has settled on. TLS holds the answer to the exact offer, and this to that of HTTP.
pub(super) fn settled(
    preferred: HttpProtocol,
    selection: Option<&[u8]>,
) -> io::Result<HttpProtocol> {
    HttpProtocol::negotiated(preferred.offer(), selection)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, TransportFailure::UnexpectedAlpn))
}

pub enum OriginPlan {
    Plain(HttpProtocol),
    Tls(TlsOffer),
}
pub struct TlsOffer {
    pub(super) origin: OriginHost,
    pub(super) preferred: HttpProtocol,
}
impl TlsOffer {
    /// Validate settings and construct the client before dialling.
    pub async fn prepare(
        self,
        policy: &TlsPolicy,
    ) -> std::result::Result<Negotiation, TlsSetupError> {
        let offer: Vec<_> = self.preferred.offer().iter().map(|p| p.alpn()).collect();
        let session = policy.client(self.origin.tls_name(), &offer).await?;
        Ok(Negotiation {
            session: Box::new(session),
            preferred: self.preferred,
        })
    }
}
pub enum OriginSession {
    Plain(HttpProtocol),
    Tls(Negotiation),
}
pub struct Negotiation {
    session: Box<TlsSession>,
    preferred: HttpProtocol,
}
impl Negotiation {
    /// Run the origin handshake. The result owns the negotiated protocol and identity.
    pub async fn open(self, io: impl Duplex + 'static) -> io::Result<Transport> {
        let tls = self.session.open(io).await?;
        let protocol = settled(self.preferred, tls.protocol())?;
        let info = tls.connection().handshake_info();
        Ok(Transport::origin_tls(tls, protocol, info))
    }
}
