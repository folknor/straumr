//! Protocol offers and settled origin sessions.
use super::*;

/// What the origin has settled on. TLS holds the answer to the exact offer, and this to that of HTTP.
pub(super) fn settled(
    preferred: HttpProtocol,
    selection: Option<&[u8]>,
) -> io::Result<HttpProtocol> {
    // The policy rejects an expanded offer and TLS checks the selection.
    // Keep this last conversion fallible so an unknown name can never select a driver.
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
        let target = policy.target(self.origin.tls_name(), self.preferred.offer())?;
        let session = policy.client(target).await?;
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

#[cfg(test)]
mod tests {
    use super::*;
    /// Also in a build where nobody speaks HTTP/2. Here it is a name to offer and to hand on.
    #[test]
    fn alpn_selection_follows_the_protocol_offer() {
        for protocol in [HttpProtocol::Http1, HttpProtocol::Http2] {
            assert_eq!(settled(protocol, None).unwrap(), HttpProtocol::Http1);
            for &offered in protocol.offer() {
                assert_eq!(settled(protocol, Some(offered.alpn())).unwrap(), offered);
            }
            let e = settled(protocol, Some(b"h3")).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::InvalidData);
            assert_eq!(
                e.get_ref().unwrap().downcast_ref::<TransportFailure>(),
                Some(&TransportFailure::UnexpectedAlpn)
            );
            assert!(format!("{:?}", straumr_base::Shown::new(&e)).contains("UnexpectedAlpn"));
        }
        assert!(settled(HttpProtocol::Http1, Some(b"h2")).is_err());
    }

    /// The core cannot use the crate of TLS, which needs these names itself.
    #[test]
    fn the_names_of_tls_are_those_of_http() {
        assert_eq!(HttpProtocol::Http1.alpn(), straumr_tls::ALPN_HTTP_11);
        assert_eq!(HttpProtocol::Http2.alpn(), straumr_tls::ALPN_H2);
    }
}
