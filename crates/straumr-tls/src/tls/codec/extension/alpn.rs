//! ALPN (RFC 7301).

use super::ExtensionType;
use crate::tls::codec::{Cursor, RawExtension, with_len_u8, with_len_u16};
use crate::tls::error::Error;
use crate::tls::fault::{FormRule, HandshakeMessage as Message};
use alloc::vec::Vec;

/// The name of a protocol, which has from 1 to 255 bytes (section 3.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AlpnName(Vec<u8>);

impl core::ops::Deref for AlpnName {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        self.bytes()
    }
}

impl AlpnName {
    /// Whether `name` has a length that a name can have.
    pub(crate) fn fits(name: &[u8]) -> bool {
        (1..=usize::from(u8::MAX)).contains(&name.len())
    }
    pub(crate) fn checked(name: &[u8]) -> Option<Self> {
        Self::fits(name).then(|| Self(name.to_vec()))
    }
    pub(crate) fn bytes(&self) -> &[u8] {
        &self.0
    }
    pub(crate) fn into_bytes(self) -> Vec<u8> {
        self.0
    }
}

/// `application_layer_protocol_negotiation`: a list of `ProtocolName` byte strings (e.g. `b"h2"`,
/// `b"http/1.1"`). Each of `names` has to [fit](AlpnName::fits), and all of them into
/// [`alpn_list_len`] bytes of a 16-bit length.
pub(crate) fn alpn_list<'a>(names: impl IntoIterator<Item = &'a [u8]>) -> RawExtension {
    let mut body = Vec::new();
    with_len_u16(&mut body, |list| {
        for name in names {
            with_len_u8(list, |b| b.extend_from_slice(name));
        }
    });
    (ExtensionType::ALPN, body)
}

/// How long the list of `names` is, without the two bytes that say so.
pub(crate) fn alpn_list_len<'a>(names: impl IntoIterator<Item = &'a [u8]>) -> usize {
    names
        .into_iter()
        .map(|name| 1 + name.len())
        .fold(0, usize::saturating_add)
}

pub(crate) fn alpn_answer(name: &AlpnName) -> RawExtension {
    alpn_list([name.bytes()])
}
#[cfg(test)]
pub(crate) fn alpn_protocols(names: &[&[u8]]) -> RawExtension {
    alpn_list(names.iter().copied())
}

/// Parses an ALPN extension body. Returns the list of protocol names.
pub(crate) fn parse_alpn(body: &[u8], message: Message) -> Result<Vec<AlpnName>, Error> {
    let place = message.extension(ExtensionType::ALPN);
    let mut outer = Cursor::new(body);
    let list = outer.vec_u16(place)?;
    if list.is_empty() {
        return Err(place.breaks(FormRule::Empty));
    }
    outer.end(place)?;
    let mut c = Cursor::entries(list);
    let mut out = Vec::new();
    while !c.is_empty() {
        let p = c.vec_u8(place)?;
        out.push(AlpnName::checked(p).ok_or_else(|| place.breaks(FormRule::EmptyEntry))?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::super::tests::form;
    use super::*;
    use FormRule as R;

    #[test]
    fn the_length_of_a_list_is_told_without_encoding_it() {
        // The longest list that there can be, and short ones.
        let mut longest = alloc::vec![alloc::vec![7; 255]; 255];
        longest.push(alloc::vec![7; 250]);
        longest.push(alloc::vec![7]);
        for (names, length) in [
            (longest, 65533),
            (alloc::vec![b"h2".to_vec(), b"http/1.1".to_vec()], 12),
            (Vec::new(), 0),
        ] {
            let names = || names.iter().map(Vec::as_slice);
            assert_eq!(alpn_list_len(names()), length);
            assert_eq!(alpn_list(names()).1.len(), 2 + length);
        }
    }

    #[test]
    fn a_name_has_as_many_bytes_as_its_length_can_say() {
        for (length, fits) in [(0, false), (1, true), (255, true), (256, false)] {
            let name = alloc::vec![7; length];
            assert_eq!(AlpnName::fits(&name), fits);
            assert_eq!(AlpnName::checked(&name).is_some(), fits);
        }
    }

    #[test]
    fn empty_protocol_name_is_a_length_error() {
        assert_eq!(
            parse_alpn(&[0, 1, 0], Message::ClientHello),
            Err(form(ExtensionType::ALPN, R::EmptyEntry))
        );
    }
}
