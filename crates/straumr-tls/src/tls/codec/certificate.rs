//! Certificate message framing (RFC 5246 §7.4.2 and RFC 8446 §4.4.2).

use super::handshake::{encode_extensions, encode_handshake, hs_type};
use super::{Cursor, Error, RawExtension, parse_extensions, with_len_u24};
use crate::tls::pki::{
    CertificateReason, MAX_CERTIFICATE_ENTRIES, PathLimit, check_certificate_size,
};
use crate::tls::{FormRule, HandshakeField, HandshakeMessage, ProtocolFault};
use alloc::vec::Vec;

/// The sender determines which per-entry extensions we requested. TLS 1.2
/// chains have no such field.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum CertificateFormat {
    Tls12,
    Tls13Server,
    Tls13Client,
}

struct CertificateEntry<'a> {
    der: &'a [u8],
    extensions: Vec<RawExtension>,
}

pub(crate) struct CertificateList<'a>(Vec<CertificateEntry<'a>>);

impl<'a> CertificateList<'a> {
    /// Send DER directly from the configured chain. Only a TLS 1.3
    /// server has per-entry extensions to supply.
    pub(crate) fn encode(
        chain: &[Vec<u8>],
        format: CertificateFormat,
        extensions: impl Fn(usize) -> Vec<RawExtension>,
    ) -> Vec<u8> {
        // Reserve the list and its length prefixes. Staple sizes are
        // known only when the server supplies the entry extensions.
        let tls13 = usize::from(format != CertificateFormat::Tls12);
        let entries = chain
            .iter()
            .map(|der| 3 + der.len() + 2 * tls13)
            .sum::<usize>();
        encode_handshake(hs_type::CERTIFICATE, tls13 + 3 + entries, |body| {
            if format != CertificateFormat::Tls12 {
                body.push(0); // empty certificate_request_context
            }
            with_len_u24(body, |list| {
                for (i, cert) in chain.iter().enumerate() {
                    with_len_u24(list, |entry| entry.extend_from_slice(cert));
                    match format {
                        CertificateFormat::Tls12 => {}
                        CertificateFormat::Tls13Client => encode_extensions(list, &[]),
                        CertificateFormat::Tls13Server => encode_extensions(list, &extensions(i)),
                    }
                }
            });
        })
    }

    pub(crate) fn decode(body: &'a [u8], format: CertificateFormat) -> Result<Self, Error> {
        const THIS: HandshakeMessage = HandshakeMessage::Certificate;
        let certificates = THIS.field(HandshakeField::Certificates);
        let mut message = Cursor::new(body);
        // The server uses an empty context and our in-handshake request
        // asks the client to echo an empty context too.
        if format != CertificateFormat::Tls12
            && !message
                .vec_u8(THIS.field(HandshakeField::RequestContext))?
                .is_empty()
        {
            return Err(ProtocolFault::RequestContext(THIS).into());
        }
        let mut list = Cursor::entries(message.vec_u24(certificates)?);
        message.end(THIS.field(HandshakeField::Body))?;

        let mut entries = Vec::new();
        while !list.is_empty() {
            // Bound entry work before parsing extensions or copying DER.
            if entries.len() >= MAX_CERTIFICATE_ENTRIES {
                let limit = CertificateReason::Limit(PathLimit::CertificateCount);
                return Err(Error::Certificate(limit.into()));
            }
            let der = list.vec_u24(certificates)?;
            // Both versions allow an empty list but require at least one
            // byte in each entry. The handshake decides if it needs a leaf.
            if der.is_empty() {
                return Err(certificates.breaks(FormRule::EmptyEntry));
            }
            // Not every kind of trust comes to the limits of a path, and all read the leaf.
            check_certificate_size(entries.len(), der)?;
            let extensions = match format {
                CertificateFormat::Tls12 => Vec::new(),
                CertificateFormat::Tls13Server => {
                    parse_extensions(list.vec_u16(certificates)?, THIS)?
                }
                CertificateFormat::Tls13Client => {
                    let extensions = parse_extensions(list.vec_u16(certificates)?, THIS)?;
                    if let Some((ty, _)) = extensions.first() {
                        return Err(ProtocolFault::ClientCertificateExtension(*ty).into());
                    }
                    extensions
                }
            };
            entries.push(CertificateEntry { der, extensions });
        }
        Ok(Self(entries))
    }

    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }

    /// Each entry's extensions, leaf first.
    pub(crate) fn extensions(&self) -> impl Iterator<Item = &[RawExtension]> {
        self.0.iter().map(|entry| entry.extensions.as_slice())
    }

    pub(crate) fn into_chain(self) -> Vec<Vec<u8>> {
        self.0.into_iter().map(|entry| entry.der.to_vec()).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::{CertificateFormat::*, CertificateList};
    use crate::tls::codec::ExtensionType;
    use crate::tls::{
        FormRule as R, HandshakeField as F, HandshakeMessage as M, ProtocolFault as P,
    };
    use alloc::vec::Vec;

    #[test]
    fn only_tls13_frames_context_and_entry_extensions() {
        let chain = [alloc::vec![1], alloc::vec![2]];
        assert_eq!(
            CertificateList::encode(&chain, Tls12, |_| unreachable!()),
            [11, 0, 0, 11, 0, 0, 8, 0, 0, 1, 1, 0, 0, 1, 2]
        );
        assert_eq!(
            CertificateList::encode(&[], Tls13Client, |_| unreachable!()),
            [11, 0, 0, 4, 0, 0, 0, 0]
        );
        let encoded = CertificateList::encode(&chain, Tls13Server, |i| {
            if i == 0 {
                alloc::vec![(ExtensionType::STATUS_REQUEST, alloc::vec![7])]
            } else {
                alloc::vec![]
            }
        });
        assert_eq!(
            encoded,
            [
                11, 0, 0, 21, 0, 0, 0, 17, 0, 0, 1, 1, 0, 5, 0, 5, 0, 1, 7, 0, 0, 1, 2, 0, 0
            ]
        );
    }

    #[test]
    fn empty_list_and_malformed_entry_are_distinct() {
        for format in [Tls12, Tls13Server, Tls13Client] {
            let decode = |body| CertificateList::decode(body, format).map(|list| list.len());
            let form = |field, rule| Err(M::Certificate.field(field).breaks(rule));
            if format == Tls12 {
                assert_eq!(decode(&[0, 0, 0]), Ok(0));
                assert_eq!(decode(&[0, 0]), form(F::Certificates, R::Short));
                assert_eq!(
                    decode(&[0, 0, 3, 0, 0, 0]),
                    form(F::Certificates, R::EmptyEntry)
                );
                assert_eq!(
                    decode(&[0, 0, 3, 0, 0, 1]),
                    form(F::Certificates, R::CutEntry)
                );
                assert_eq!(decode(&[0, 0, 0, 0]), form(F::Body, R::Trailing));
            } else {
                assert_eq!(decode(&[0, 0, 0, 0]), Ok(0));
                assert_eq!(decode(&[]), form(F::RequestContext, R::Short));
                assert_eq!(
                    decode(&[0, 0, 0, 5, 0, 0, 0, 0, 0]),
                    form(F::Certificates, R::EmptyEntry)
                );
                assert_eq!(decode(&[0, 0, 0, 0, 0]), form(F::Body, R::Trailing));
                assert_eq!(
                    decode(&[1, 1, 0, 0, 0]),
                    Err(P::RequestContext(M::Certificate).into())
                );
            }
        }
    }

    /// Before anything reads it, whoever is trusted. The entries around it are fine.
    #[test]
    fn a_certificate_has_its_limit_in_the_list() {
        use crate::tls::Error;
        use crate::tls::pki::{CertificateReason, Fault, PathLimit};
        let most = crate::x509::limits::VERIFY_LIMITS.certificate_bytes;
        for format in [Tls12, Tls13Server, Tls13Client] {
            for (len, fits) in [(most, true), (most + 1, false)] {
                let chain = [alloc::vec![1], alloc::vec![2; len], alloc::vec![3]];
                let message = CertificateList::encode(&chain, format, |_| Vec::new());
                let list = CertificateList::decode(&message[4..], format).map(|list| list.len());
                let reason = CertificateReason::Limit(PathLimit::CertificateBytes);
                let over = Error::from(Fault::at(reason, 1));
                assert_eq!(list, if fits { Ok(3) } else { Err(over) });
            }
        }
    }

    #[test]
    fn extensions_are_checked_on_every_entry() {
        let body = [
            0, 0, 0, 16, 0, 0, 1, 42, 0, 0, 0, 0, 1, 43, 0, 4, 0, 5, 0, 0,
        ];
        let list = CertificateList::decode(&body, Tls13Server).unwrap();
        assert!(list.extensions().map(<[_]>::len).eq([0, 1]));
        assert_eq!(list.into_chain(), [[42], [43]]);
        assert_eq!(
            CertificateList::decode(&body, Tls13Client).err(),
            Some(P::ClientCertificateExtension(ExtensionType::STATUS_REQUEST).into())
        );
    }
}
