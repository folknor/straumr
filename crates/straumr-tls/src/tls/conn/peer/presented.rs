//! Wire certificates and their associated staples, before trust or proof.
use super::*;
use crate::tls::codec::{RawExtension, extension as ext};
use crate::tls::{
    FormRule, HandshakeField as Field, HandshakeMessage as Message, ProtocolFault as Fault,
};

/// The certificates that the peer sent, at the receiving side. The list alone can be
/// refused, for its length, and that is a judgement like any other. A list that breaks the
/// rules of TLS is none.
///
/// Whatever refuses the list, it is told here and nowhere else.
pub(super) fn certificate_list(
    body: &[u8],
    format: CertificateFormat,
) -> Result<CertificateList<'_>, Error> {
    refused_unread(format.receiver(), CertificateList::decode(body, format))
}

/// The chain of a TLS 1.2 server, which has to have one. That version lets the list be empty,
/// so to have sent none is a refusal of the certificate and no fault of the message.
fn server_chain12(body: &[u8]) -> Result<crate::tls::CertChain, Error> {
    let list = certificate_list(body, CertificateFormat::Tls12(Role::Server))?;
    let chain = crate::tls::CertChain::new(list.into_chain());
    let missing = || super::Fault::from(CertificateReason::Missing).into();
    refused_unread(Role::Client, chain.ok_or_else(missing))
}

/// A judgement that ends before anything is looked at. One that goes on is begun by
/// [`judge_server`] or [`judge_client`], so nothing is numbered here if there is no refusal.
fn refused_unread<T>(role: Role, result: Result<T, Error>) -> Result<T, Error> {
    match result {
        Err(refused @ Error::Certificate(_)) => Judgement::handshake().1.settle(role, Err(refused)),
        other => other,
    }
}

/// What a server identified itself with in a handshake, unjudged, and as it sent it.
pub(crate) struct ServerCertificates {
    chain: CertChain,
    crl: Option<Vec<u8>>,
}

impl ServerCertificates {
    pub(in crate::tls::conn) fn bare(chain: CertChain) -> Self {
        Self { chain, crl: None }
    }
    pub(crate) fn tls12(body: &[u8]) -> Result<Self, Error> {
        server_chain12(body).map(Self::bare)
    }
    pub(in crate::tls::conn) fn with_leaf_status(mut self, response: Vec<u8>) -> Self {
        self.chain = self.chain.with_leaf_response(response);
        self
    }
    pub(in crate::tls::conn) fn tls13(
        body: &[u8],
        offered: &[RawExtension],
    ) -> Result<Self, Error> {
        let format = CertificateFormat::Tls13(Role::Server);
        let entries = certificate_list(body, format)?;
        // Staples are kept as they came, with the certificate they came with:
        // only the judgement knows whether and against what they are judged.
        let mut crl: Option<Vec<u8>> = None;
        let mut presented = Vec::with_capacity(entries.len());
        for (index, (der, extensions)) in entries.entries().enumerate() {
            for (ty, _) in extensions {
                ext::check_response(*ty, offered, Message::Certificate)?;
            }
            let mut response = None;
            for (ty, data) in extensions {
                match ext::Staple::of(*ty)? {
                    // RFC 8446 §4.4.2.1 allows an OCSP response on every
                    // certificate.
                    ext::Staple::Ocsp => {
                        let whole = Message::Certificate.extension(*ty);
                        response = Some(ext::parse_certificate_status(data, whole)?);
                    }
                    ext::Staple::Crl if index == 0 => crl = Some(data.clone()),
                    ext::Staple::Crl => return Err(Fault::CrlAboveLeaf.into()),
                }
            }
            presented.push(crate::tls::pki::PresentedEntry { der, response });
        }
        // RFC 8446 §4.4.2.4: an empty list from a server is `decode_error`.
        let Some(chain) = CertChain::presented(presented) else {
            let list = Message::Certificate.field(Field::Certificates);
            return Err(list.breaks(FormRule::Empty));
        };

        Ok(Self { chain, crl })
    }
    pub(in crate::tls::conn) fn chain(&self) -> &CertChain {
        &self.chain
    }
    pub(in crate::tls::conn) fn crl(&self) -> Option<&[u8]> {
        self.crl.as_deref()
    }
    pub(super) fn for_reporting(self) -> Self {
        #[cfg(not(test))]
        return Self { crl: None, ..self };
        #[cfg(test)]
        self
    }
}
