//! Certificate message framing (RFC 5246 §7.4.2 and RFC 8446 §4.4.2).

use super::{Error, RawExtension, ReadCursor, parse_extensions};
use crate::tls::pki::MAX_CERTIFICATE_ENTRIES;
use alloc::vec::Vec;

/// The sender determines which per-entry extensions we requested. TLS 1.2
/// X.509 chains have no such field. Its raw public key uses separate framing.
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
    pub(crate) fn decode(body: &'a [u8], format: CertificateFormat) -> Result<Self, Error> {
        let mut message = ReadCursor::new(body);
        // The server uses an empty context and our in-handshake request
        // asks the client to echo an empty context too.
        if format != CertificateFormat::Tls12 && !message.vec_u8()?.is_empty() {
            return Err(Error::IllegalParameter);
        }
        let mut list = ReadCursor::new(message.vec_u24()?);
        message.expect_empty()?;

        let mut entries = Vec::new();
        while !list.is_empty() {
            // Bound entry work before parsing extensions or copying DER.
            if entries.len() >= MAX_CERTIFICATE_ENTRIES {
                return Err(Error::PathLimit);
            }
            let der = list.vec_u24()?;
            // Both versions allow an empty list but require at least one
            // byte in each entry. The handshake decides if it needs a leaf.
            if der.is_empty() {
                return Err(Error::Decode);
            }
            let extensions = match format {
                CertificateFormat::Tls12 => Vec::new(),
                CertificateFormat::Tls13Server => parse_extensions(list.vec_u16()?)?,
                CertificateFormat::Tls13Client => {
                    let extensions = parse_extensions(list.vec_u16()?)?;
                    if !extensions.is_empty() {
                        return Err(Error::UnsupportedExtension);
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

    pub(crate) fn leaf_extensions(&self) -> Option<&[RawExtension]> {
        self.0.first().map(|leaf| leaf.extensions.as_slice())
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
    use super::{CertificateFormat::*, CertificateList, Error};

    #[test]
    fn empty_list_and_malformed_entry_are_distinct() {
        for format in [Tls12, Tls13Server, Tls13Client] {
            let decode = |body| CertificateList::decode(body, format).map(|list| list.len());
            if format == Tls12 {
                assert_eq!(decode(&[0, 0, 0]), Ok(0));
                assert_eq!(decode(&[0, 0, 3, 0, 0, 0]), Err(Error::Decode));
                assert_eq!(decode(&[0, 0, 0, 0]), Err(Error::Decode));
            } else {
                assert_eq!(decode(&[0, 0, 0, 0]), Ok(0));
                assert_eq!(decode(&[0, 0, 0, 5, 0, 0, 0, 0, 0]), Err(Error::Decode));
                assert_eq!(decode(&[0, 0, 0, 0, 0]), Err(Error::Decode));
                assert_eq!(decode(&[1, 1, 0, 0, 0]), Err(Error::IllegalParameter));
            }
        }
    }

    #[test]
    fn extensions_are_checked_on_every_entry() {
        let body = [
            0, 0, 0, 16, 0, 0, 1, 42, 0, 0, 0, 0, 1, 43, 0, 4, 0, 5, 0, 0,
        ];
        let list = CertificateList::decode(&body, Tls13Server).unwrap();
        assert!(list.leaf_extensions().unwrap().is_empty());
        assert_eq!(list.0[1].extensions.len(), 1);
        assert_eq!(list.into_chain(), [[42], [43]]);
        assert_eq!(
            CertificateList::decode(&body, Tls13Client).err(),
            Some(Error::UnsupportedExtension)
        );
    }
}
