//! Certificate message framing (RFC 5246 §7.4.2 and RFC 8446 §4.4.2).

use super::handshake::{encode_extensions, encode_handshake, hs_type};
use super::{Cursor, Error, RawExtension, parse_extensions, with_len_u24};
use crate::model::TlsRole as Role;
use crate::tls::fault::{FormRule, HandshakeField, HandshakeMessage, ProtocolFault};
use alloc::vec::Vec;
use straumr_pki::ChainBudget;

/// The sender determines which per-entry extensions we requested. TLS 1.2
/// chains have no such field.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum CertificateFormat {
    Tls12(Role),
    Tls13(Role),
}

impl CertificateFormat {
    /// Entry with no staples. The TLS 1.3 extensions length is present even then.
    pub(crate) const fn entry_len(self, der: usize) -> usize {
        der.saturating_add(match self {
            Self::Tls12(_) => 3,
            Self::Tls13(_) => 5,
        })
    }
    pub(crate) const fn list_prefix(self) -> usize {
        match self {
            Self::Tls12(_) => 3,
            Self::Tls13(_) => 4,
        }
    }

    pub(crate) fn receiver(self) -> Role {
        match self {
            Self::Tls12(Role::Client) | Self::Tls13(Role::Client) => Role::Server,
            Self::Tls12(Role::Server) | Self::Tls13(Role::Server) => Role::Client,
        }
    }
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
        chain: Option<&straumr_pki::CertChain>,
        format: CertificateFormat,
        extensions: impl Fn(usize) -> Vec<RawExtension>,
    ) -> Vec<u8> {
        let chain = chain.map_or(&[][..], straumr_pki::CertChain::as_slice);
        // Reserve the list and its length prefixes. Staple sizes are
        // known only when the server supplies the entry extensions.
        let entries = chain
            .iter()
            .map(|der| format.entry_len(der.len()))
            .sum::<usize>();
        encode_handshake(
            hs_type::CERTIFICATE,
            format.list_prefix() + entries,
            |body| {
                if !matches!(format, CertificateFormat::Tls12(_)) {
                    body.push(0); // empty certificate_request_context
                }
                with_len_u24(body, |list| {
                    for (i, cert) in chain.iter().enumerate() {
                        with_len_u24(list, |entry| entry.extend_from_slice(cert));
                        match format {
                            CertificateFormat::Tls12(_) => {}
                            CertificateFormat::Tls13(Role::Client) => encode_extensions(list, &[]),
                            CertificateFormat::Tls13(Role::Server) => {
                                encode_extensions(list, &extensions(i));
                            }
                        }
                    }
                });
            },
        )
    }

    pub(crate) fn decode(body: &'a [u8], format: CertificateFormat) -> Result<Self, Error> {
        const THIS: HandshakeMessage = HandshakeMessage::Certificate;
        let certificates = THIS.field(HandshakeField::Certificates);
        let mut message = Cursor::new(body);
        // The server uses an empty context and our in-handshake request
        // asks the client to echo an empty context too.
        if !matches!(format, CertificateFormat::Tls12(_))
            && !message
                .vec_u8(THIS.field(HandshakeField::RequestContext))?
                .is_empty()
        {
            return Err(ProtocolFault::RequestContext(THIS).into());
        }
        let mut list = Cursor::entries(message.vec_u24(certificates)?);
        message.end(THIS.field(HandshakeField::Body))?;

        let mut entries = Vec::new();
        let mut meter = ChainBudget::default();
        while !list.is_empty() {
            // Bound entry work before parsing extensions or copying DER.
            meter.room()?;
            let der = list.vec_u24(certificates)?;
            // Both versions allow an empty list but require at least one
            // byte in each entry. The handshake decides if it needs a leaf.
            if der.is_empty() {
                return Err(certificates.breaks(FormRule::EmptyEntry));
            }
            // Not every kind of trust comes to the limits of a path, and all read the leaf.
            meter.charge(der.len())?;
            let extensions = match format {
                CertificateFormat::Tls12(_) => Vec::new(),
                CertificateFormat::Tls13(Role::Server) => {
                    parse_extensions(list.vec_u16(certificates)?, THIS)?
                }
                CertificateFormat::Tls13(Role::Client) => {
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

    pub(crate) fn entries(&self) -> impl Iterator<Item = (&'a [u8], &[RawExtension])> {
        self.0
            .iter()
            .map(|entry| (entry.der, entry.extensions.as_slice()))
    }

    pub(crate) fn into_chain(self) -> Vec<Vec<u8>> {
        self.0.into_iter().map(|entry| entry.der.to_vec()).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::{CertificateFormat::*, CertificateList, Role};
    use crate::tls::codec::ExtensionType;
    use crate::tls::fault::{
        FormRule as R, HandshakeField as F, HandshakeMessage as M, ProtocolFault as P,
    };
    use alloc::vec::Vec;

    #[test]
    fn lengths_follow_the_encoder() {
        for format in [
            Tls12(Role::Client),
            Tls12(Role::Server),
            Tls13(Role::Client),
            Tls13(Role::Server),
        ] {
            for count in 0..=3 {
                let entries: Vec<_> = (1..=count).map(|n| alloc::vec![1; n * 129]).collect();
                let len = entries
                    .iter()
                    .map(|der| format.entry_len(der.len()))
                    .sum::<usize>();
                let chain = straumr_pki::CertChain::new(entries);
                let encoded = CertificateList::encode(chain.as_ref(), format, |_| Vec::new());
                assert_eq!(encoded.len(), 4 + format.list_prefix() + len);
            }
            assert_eq!(format.entry_len(usize::MAX), usize::MAX);
        }
    }

    #[test]
    fn only_tls13_frames_context_and_entry_extensions() {
        let chain =
            straumr_pki::CertChain::new(alloc::vec![alloc::vec![1], alloc::vec![2]]).unwrap();
        assert_eq!(
            CertificateList::encode(Some(&chain), Tls12(Role::Server), |_| panic!(
                "no entry has extensions"
            )),
            [11, 0, 0, 11, 0, 0, 8, 0, 0, 1, 1, 0, 0, 1, 2]
        );
        assert_eq!(
            CertificateList::encode(None, Tls13(Role::Client), |_| panic!("there is no entry")),
            [11, 0, 0, 4, 0, 0, 0, 0]
        );
        let encoded = CertificateList::encode(Some(&chain), Tls13(Role::Server), |i| {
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
        for format in [
            Tls12(Role::Server),
            Tls13(Role::Server),
            Tls13(Role::Client),
        ] {
            let decode = |body| CertificateList::decode(body, format).map(|list| list.len());
            let form = |field, rule| Err(M::Certificate.field(field).breaks(rule));
            if matches!(format, Tls12(_)) {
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
        use crate::tls::error::Error;
        use straumr_pki::{CertificateError as Fault, CertificateReason, PathLimit};
        let most = straumr_pki::MAX_CERTIFICATE_BYTES;
        for format in [
            Tls12(Role::Server),
            Tls13(Role::Server),
            Tls13(Role::Client),
        ] {
            for (len, fits) in [(most, true), (most + 1, false)] {
                let chain = straumr_pki::CertChain::new(alloc::vec![
                    alloc::vec![1],
                    alloc::vec![2; len],
                    alloc::vec![3]
                ])
                .unwrap();
                let message = CertificateList::encode(Some(&chain), format, |_| Vec::new());
                let list = CertificateList::decode(&message[4..], format).map(|list| list.len());
                let reason = CertificateReason::Limit(PathLimit::CertificateBytes);
                let over = Error::from(Fault::positioned(reason, crate::model::ChainIndex(1)));
                assert_eq!(list, if fits { Ok(3) } else { Err(over) });
            }
        }
    }

    #[test]
    fn extensions_are_checked_on_every_entry() {
        let body = [
            0, 0, 0, 16, 0, 0, 1, 42, 0, 0, 0, 0, 1, 43, 0, 4, 0, 5, 0, 0,
        ];
        let list = CertificateList::decode(&body, Tls13(Role::Server)).unwrap();
        assert!(
            list.entries()
                .map(|(_, extensions)| extensions.len())
                .eq([0, 1])
        );
        assert_eq!(list.into_chain(), [[42], [43]]);
        assert_eq!(
            CertificateList::decode(&body, Tls13(Role::Client)).err(),
            Some(P::ClientCertificateExtension(ExtensionType::STATUS_REQUEST).into())
        );
    }

    /// A list can have as many certificates as a path is looked for in, and no more.
    #[test]
    fn chain_limit_matches_path_builder() {
        let limit = straumr_pki::MAX_CERTIFICATE_ENTRIES;
        assert_eq!(limit, 64);
        let over = straumr_pki::PathLimit::CertificateCount;
        let over = crate::tls::error::Error::Certificate(
            straumr_pki::CertificateReason::Limit(over).into(),
        );
        for count in [17, limit - 1, limit, limit + 1] {
            for (format, front, entry) in [
                (Tls12(Role::Server), &[][..], &[0, 0, 1, 42][..]),
                (Tls13(Role::Server), &[0], &[0, 0, 1, 42, 0, 0]),
                (Tls13(Role::Client), &[0], &[0, 0, 1, 42, 0, 0]),
            ] {
                let mut body = front.to_vec();
                crate::tls::codec::with_len_u24(&mut body, |list| {
                    list.extend_from_slice(&entry.repeat(count));
                });
                let read = CertificateList::decode(&body, format).map(|list| list.len());
                let expected = if count <= limit {
                    Ok(count)
                } else {
                    Err(over.clone())
                };
                assert_eq!(read, expected);
            }
        }
    }
}
