//! Wire certificates and their associated staples, before trust or proof.
use super::*;
use crate::tls::codec::{ExtensionType, extension as ext};
use crate::tls::{
    FormRule, HandshakeField as Field, HandshakeMessage as Message, InternalFault,
    ProtocolFault as Fault,
};

/// The certificates that the peer sent, at the side that is `role`. The list alone can be
/// refused, for its length, and that is a judgement like any other. A list that breaks the
/// rules of TLS is none.
///
/// Whatever refuses the list, it is told here and nowhere else.
pub(super) fn certificate_list(
    body: &[u8],
    format: CertificateFormat,
    role: TlsRole,
) -> Result<CertificateList<'_>, Error> {
    refused_unread(role, CertificateList::decode(body, format))
}

/// The chain of a TLS 1.2 server, which has to have one. That version lets the list be empty,
/// so to have sent none is a refusal of the certificate and no fault of the message.
fn server_chain12(body: &[u8]) -> Result<crate::tls::CertChain, Error> {
    let list = certificate_list(body, CertificateFormat::Tls12, TlsRole::Client)?;
    let chain = crate::tls::CertChain::new(list.into_chain());
    let missing = || super::Fault::from(CertificateReason::Missing).into();
    refused_unread(TlsRole::Client, chain.ok_or_else(missing))
}

/// A judgement that ends before anything is looked at. One that goes on is begun by
/// [`judge_server`] or [`judge_client`], so nothing is numbered here if there is no refusal.
fn refused_unread<T>(role: TlsRole, result: Result<T, Error>) -> Result<T, Error> {
    match result {
        Err(refused @ Error::Certificate(_)) => Judgement::handshake().1.settle(role, Err(refused)),
        other => other,
    }
}

/// What a server identified itself with in a handshake, unjudged, and as it sent it.
pub(crate) struct ServerCertificates {
    chain: CertChain,
    /// By position in the chain. A certificate past the end has none.
    ocsp: Vec<Option<Vec<u8>>>,
    crl: Option<Vec<u8>>,
}

impl ServerCertificates {
    pub(in crate::tls::conn) fn bare(chain: CertChain) -> Self {
        Self {
            chain,
            ocsp: Vec::new(),
            crl: None,
        }
    }
    pub(crate) fn tls12(body: &[u8]) -> Result<Self, Error> {
        server_chain12(body).map(Self::bare)
    }
    pub(in crate::tls::conn) fn with_leaf_status(mut self, response: Vec<u8>) -> Self {
        self.ocsp = alloc::vec![Some(response)];
        self
    }
    pub(in crate::tls::conn) fn tls13(
        body: &[u8],
        offered: &[ExtensionType],
    ) -> Result<Self, Error> {
        let role = straumr_diagnostics::TlsRole::Client;
        let format = CertificateFormat::Tls13Server;
        let entries = certificate_list(body, format, role)?;
        // Staples are kept as they came, with the certificate they came with:
        // only the judgement knows whether and against what they are judged.
        let mut crl: Option<Vec<u8>> = None;
        let mut ocsp: Vec<Option<Vec<u8>>> = Vec::with_capacity(entries.len());
        for (index, extensions) in entries.extensions().enumerate() {
            for (ty, _) in extensions {
                ext::check_response(*ty, offered, Message::Certificate)?;
            }
            let mut response = None;
            for (ty, data) in extensions {
                match *ty {
                    // RFC 8446 §4.4.2.1 allows an OCSP response on every
                    // certificate.
                    ExtensionType::STATUS_REQUEST => {
                        let whole = Message::Certificate.extension(*ty);
                        response = Some(ext::parse_certificate_status(data, whole)?);
                    }
                    ExtensionType::STAPLED_CRL if index == 0 => crl = Some(data.clone()),
                    ExtensionType::STAPLED_CRL => return Err(Fault::CrlAboveLeaf.into()),
                    // `check_responses` lets no other through.
                    _ => return Err(Error::Internal(InternalFault::UnreadExtension)),
                }
            }
            ocsp.push(response);
        }
        // RFC 8446 §4.4.2.4: an empty list from a server is `decode_error`.
        let Some(chain) = CertChain::new(entries.into_chain()) else {
            let list = Message::Certificate.field(Field::Certificates);
            return Err(list.breaks(FormRule::Empty));
        };

        Ok(Self { chain, ocsp, crl })
    }
    pub(in crate::tls::conn) fn chain(&self) -> &CertChain {
        &self.chain
    }
    pub(in crate::tls::conn) fn responses(&self) -> &[Option<Vec<u8>>] {
        &self.ocsp
    }
    pub(in crate::tls::conn) fn stapled(&self) -> Stapled<'_> {
        Stapled {
            ocsp: &self.ocsp,
            crl: self.crl.as_deref(),
        }
    }
    pub(super) fn for_reporting(self) -> Self {
        #[cfg(not(test))]
        return Self { crl: None, ..self };
        #[cfg(test)]
        self
    }
}
