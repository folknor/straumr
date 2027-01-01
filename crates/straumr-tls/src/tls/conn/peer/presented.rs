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
    let missing = || crate::tls::CertificateError::from(CertificateReason::Missing).into();
    refused_unread(Role::Client, chain.ok_or_else(missing))
}

/// A judgement that ends before anything is looked at. One that goes on is begun by
/// [`judge_server`] or [`judge_client`], so nothing is numbered here if there is no refusal.
fn refused_unread<T>(role: Role, result: Result<T, Error>) -> Result<T, Error> {
    match result {
        Err(refused @ Error::Certificate(_)) => crate::tls::judgement::Finalizer::handshake()
            .1
            .settle(role, Err(refused)),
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
            let mut response = None;
            for entry in ext::Staple::read(extensions, offered)? {
                let (kind, ty, data) = entry?;
                match kind {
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
            presented.push(straumr_pki::PresentedEntry { der, response });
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
        Self { crl: None, ..self }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::ExtensionRule::{self, Misplaced, Unasked};
    use crate::tls::codec::{ExtensionType, with_len_u16, with_len_u24};

    type Extensions<'a> = &'a [(ExtensionType, &'a [u8])];

    /// A server's `Certificate` body, one entry for each list of extensions.
    fn body(entries: &[Extensions<'_>]) -> Vec<u8> {
        let mut body = alloc::vec![0u8];
        with_len_u24(&mut body, |list| {
            for extensions in entries {
                with_len_u24(list, |der| der.extend_from_slice(&[0x30, 0x00]));
                with_len_u16(list, |block| {
                    for (ty, body) in *extensions {
                        block.extend_from_slice(&ty.codepoint().to_be_bytes());
                        with_len_u16(block, |b| b.extend_from_slice(body));
                    }
                });
            }
        });
        body
    }

    fn fault(ty: ExtensionType, rule: ExtensionRule) -> Error {
        Fault::Extension(Message::Certificate, ty, rule).into()
    }

    /// What a client that wants OCSP responses says in its hello, and perhaps a CRL.
    fn offered(crl: bool) -> Vec<RawExtension> {
        let mut all = alloc::vec![
            ext::status_request_ocsp(),
            ext::client_supported_versions(),
            ext::signature_algorithms(),
        ];
        if crl {
            all.push(ext::stapled_crl_request());
        }
        all
    }

    /// A stapled CRL counts on an X.509 leaf whose client asked for one.
    /// Unasked it is `unsupported_extension` wherever it is (RFC 8446 §4.2),
    /// and asked for but on another entry it is refused rather than
    /// overlooked. Verification does not come into it.
    #[test]
    fn a_stapled_crl_is_taken_from_an_x509_leaf_that_was_asked() {
        const CRL: Extensions<'_> = &[(ExtensionType::STAPLED_CRL, &[0xaa])];
        let unasked = || fault(ExtensionType::STAPLED_CRL, Unasked);
        for (asked, entries, expected) in [
            (true, [&[][..], &[]], Ok(None)),
            (true, [CRL, &[]], Ok(Some(&[0xaa][..]))),
            (true, [&[], CRL], Err(Fault::CrlAboveLeaf.into())),
            (false, [&[], &[]], Ok(None)),
            (false, [CRL, &[]], Err(unasked())),
            (false, [&[], CRL], Err(unasked())),
        ] {
            let shown = ServerCertificates::tls13(&body(&entries), &offered(asked));
            let crl = shown.as_ref().map(ServerCertificates::crl);
            assert_eq!(crl, expected.as_ref().copied(), "{asked} {entries:?}");
        }
    }

    const SIGNED_CERTIFICATE_TIMESTAMP: ExtensionType = ExtensionType::numbered(0x0012);
    const GREASE: ExtensionType = ExtensionType::numbered(0x1a1a);

    /// Every extension of every entry in a server's `Certificate` is judged:
    /// one we did not send is `unsupported_extension`, one that has no place
    /// there `illegal_parameter` (RFC 8446 §4.2). An OCSP response may be on
    /// any certificate, and its framing is read wherever it is.
    #[test]
    fn every_extension_of_a_server_certificate_is_judged() {
        type Entry<'a> = Extensions<'a>;
        type Case<'a> = (&'a [Entry<'a>], Result<&'a [Option<u8>], Error>);
        const STATUS: ExtensionType = ExtensionType::STATUS_REQUEST;
        const PLAIN: Entry<'_> = &[];
        const OCSP: Entry<'_> = &[(STATUS, &[1, 0, 0, 1, 0xaa])];
        const OTHER_OCSP: Entry<'_> = &[(STATUS, &[1, 0, 0, 1, 0xbb])];
        const EMPTY_OCSP: Entry<'_> = &[(STATUS, &[1, 0, 0, 0])];
        const CUT_OCSP: Entry<'_> = &[(STATUS, &[1, 0, 0, 2, 0xaa])];
        const CUT_OCSP_UNKNOWN: Entry<'_> = &[(STATUS, &[1, 0, 0, 2, 0xaa]), (GREASE, &[])];
        const NO_OCSP: Entry<'_> = &[(STATUS, &[2, 0, 0, 1, 0xaa])];
        const SCT: Entry<'_> = &[(SIGNED_CERTIFICATE_TIMESTAMP, &[0, 0])];
        const UNKNOWN: Entry<'_> = &[(GREASE, &[])];
        const ALPN: Entry<'_> = &[(ExtensionType::ALPN, &[0, 3, 2, b'h', b'2'])];
        const COOKIE: Entry<'_> = &[(ExtensionType::COOKIE, &[0, 1, 1])];
        const KEY_SHARE: Entry<'_> = &[(ExtensionType::KEY_SHARE, &[0, 29])];
        const VERSIONS: Entry<'_> = &[(ExtensionType::SUPPORTED_VERSIONS, &[3, 4])];
        let unasked = |ty| Err(fault(ty, Unasked));
        let misplaced = |ty| Err(fault(ty, Misplaced));
        let form = |field, rule| Err(Message::Certificate.field(field).breaks(rule));
        let foreign = || Err(Fault::StatusType(Message::Certificate).into());
        let cases: &[Case<'_>] = &[
            (&[], form(Field::Certificates, FormRule::Empty)),
            (&[PLAIN, PLAIN], Ok(&[None, None])),
            (&[OCSP, OTHER_OCSP], Ok(&[Some(0xaa), Some(0xbb)])),
            (&[PLAIN, OTHER_OCSP], Ok(&[None, Some(0xbb)])),
            (&[CUT_OCSP], form(Field::StatusResponse, FormRule::Short)),
            (
                &[PLAIN, CUT_OCSP],
                form(Field::StatusResponse, FormRule::Short),
            ),
            (
                &[PLAIN, EMPTY_OCSP],
                form(Field::StatusResponse, FormRule::Empty),
            ),
            (&[NO_OCSP], foreign()),
            (&[PLAIN, NO_OCSP], foreign()),
            (&[SCT], unasked(SIGNED_CERTIFICATE_TIMESTAMP)),
            (&[OCSP, SCT], unasked(SIGNED_CERTIFICATE_TIMESTAMP)),
            (&[UNKNOWN], unasked(GREASE)),
            (&[PLAIN, UNKNOWN], unasked(GREASE)),
            // Whether all of an entry may be there comes before what is in any.
            (&[CUT_OCSP_UNKNOWN], unasked(GREASE)),
            (&[ALPN], unasked(ExtensionType::ALPN)),
            // It has no place there either.
            (&[COOKIE], unasked(ExtensionType::COOKIE)),
            (&[KEY_SHARE], misplaced(ExtensionType::KEY_SHARE)),
            (
                &[PLAIN, VERSIONS],
                misplaced(ExtensionType::SUPPORTED_VERSIONS),
            ),
        ];
        let mut offered = offered(false);
        offered.push((ExtensionType::KEY_SHARE, Vec::new()));
        for (index, (entries, expected)) in cases.iter().enumerate() {
            let shown = ServerCertificates::tls13(&body(entries), &offered);
            let staples = shown.map(|shown| {
                let of = |i| shown.chain().ocsp_response(crate::tls::OcspIndex(i));
                let all = (0..entries.len()).map(|i| of(i).map(<[u8]>::to_vec));
                all.collect::<Vec<_>>()
            });
            let expected = expected
                .clone()
                .map(|staples| staples.iter().map(|s| s.map(|b| alloc::vec![b])).collect());
            assert_eq!(staples, expected, "case {index}");
        }
    }
}
