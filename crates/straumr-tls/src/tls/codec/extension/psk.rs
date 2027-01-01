//! `pre_shared_key` and `psk_key_exchange_modes`, which a server here reads and never selects from.

use super::ExtensionType;
use crate::tls::codec::Cursor;
#[cfg(test)]
use crate::tls::codec::{RawExtension, with_len_u8, with_len_u16};
use crate::tls::error::Error;
use crate::tls::fault::{
    FormRule, HandshakeField as Field, HandshakeMessage as Message, ProtocolFault,
};
use crate::tls::limits::MIN_PSK_BINDER;
use alloc::vec::Vec;

/// `psk_key_exchange_modes` (RFC 8446 §4.2.9), which no client here sends: a
/// `u8`-length list of mode bytes (`0 = psk_ke`, `1 = psk_dhe_ke`).
#[cfg(test)]
pub(crate) fn psk_key_exchange_modes(modes: &[u8]) -> RawExtension {
    let mut body = Vec::new();
    with_len_u8(&mut body, |b| b.extend_from_slice(modes));
    (ExtensionType::PSK_KEY_EXCHANGE_MODES, body)
}

/// Parses a `psk_key_exchange_modes` body into the list of advertised modes,
/// known or not.
pub(crate) fn parse_psk_key_exchange_modes(body: &[u8]) -> Result<Vec<u8>, Error> {
    let place = Message::ClientHello.extension(ExtensionType::PSK_KEY_EXCHANGE_MODES);
    let mut c = Cursor::new(body);
    let list = c.vec_u8(place)?;
    c.end(place)?;
    if list.is_empty() {
        return Err(place.breaks(FormRule::Empty));
    }
    Ok(list.to_vec())
}

/// Only length compatibility is known. No binder or PSK is authenticated.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct PskIdentity {
    identity: Vec<u8>,
    binder_length: u8,
}

impl PskIdentity {
    pub(crate) fn compatible(&self, hash_length: usize) -> bool {
        usize::from(self.binder_length) == hash_length
    }
}

/// Checks the `pre_shared_key` of a ClientHello, which this server never
/// selects from, and gives back what a second ClientHello has to repeat: each
/// identity, with the length of its binder. Ages and binders change between the two hellos and are not
/// kept.
pub(crate) fn check_client_pre_shared_key(body: &[u8]) -> Result<Vec<PskIdentity>, Error> {
    const THIS: Message = Message::ClientHello;
    let identity_list = THIS.field(Field::PskIdentities);
    let binder_list = THIS.field(Field::PskBinders);
    let mut c = Cursor::new(body);
    let mut identities = Cursor::entries(c.vec_u16(identity_list)?);
    let mut binders = Cursor::entries(c.vec_u16(binder_list)?);
    c.end(THIS.extension(ExtensionType::PRE_SHARED_KEY))?;
    if identities.is_empty() {
        return Err(identity_list.breaks(FormRule::Empty));
    }
    if binders.is_empty() {
        return Err(binder_list.breaks(FormRule::Empty));
    }
    let mut offered = Vec::new();
    while !identities.is_empty() {
        let identity = identities.vec_u16(identity_list)?;
        let _obfuscated_ticket_age = identities.u32(identity_list)?;
        if identity.is_empty() {
            return Err(identity_list.breaks(FormRule::EmptyEntry));
        }
        offered.push(identity);
    }
    let mut count = 0;
    let mut checked = Vec::with_capacity(offered.len());
    while !binders.is_empty() {
        let len = binders.vec_u8(binder_list)?.len();
        if len < MIN_PSK_BINDER {
            return Err(THIS.field(Field::PskBinder).breaks(FormRule::TooShort));
        }
        if let Some(identity) = offered.get(count) {
            let binder_length =
                u8::try_from(len).map_err(|_| binder_list.breaks(FormRule::TooLong))?;
            checked.push(PskIdentity {
                identity: identity.to_vec(),
                binder_length,
            });
        }
        count += 1;
    }
    // Both lists are well-formed here, but they contradict each other.
    if count != offered.len() {
        return Err(ProtocolFault::PskBinderCount.into());
    }
    Ok(checked)
}

/// A `pre_shared_key` for a ClientHello, which no client here sends: each
/// identity with the length of its binder, whose bytes are zero.
#[cfg(test)]
pub(crate) fn client_pre_shared_key(offered: &[(&[u8], usize)]) -> RawExtension {
    let mut body = Vec::new();
    with_len_u16(&mut body, |list| {
        for (identity, _) in offered {
            with_len_u16(list, |b| b.extend_from_slice(identity));
            list.extend_from_slice(&[0; 4]);
        }
    });
    with_len_u16(&mut body, |list| {
        for (_, len) in offered {
            with_len_u8(list, |b| b.resize(b.len() + len, 0));
        }
    });
    (ExtensionType::PRE_SHARED_KEY, body)
}

/// The identities of one offer with the binders of another (RFC 8446 §4.2.11).
#[cfg(test)]
pub(crate) fn mixed_psk_lists(ids: &[u8], binders: &[u8]) -> Vec<u8> {
    let split = |body: &[u8]| 2 + usize::from(u16::from_be_bytes([body[0], body[1]]));
    [&ids[..split(ids)], &binders[split(binders)..]].concat()
}

#[cfg(test)]
mod tests {
    use super::super::tests::{form, part};
    use super::*;
    use FormRule as R;

    /// An offer that is never looked up is still held to its form (RFC 8446
    /// §4.2.11). Binders fit hashes this crate has no suite for as well.
    #[test]
    fn offered_psks_are_checked_and_not_judged() {
        let good = client_pre_shared_key(&[(b"a", 32), (b"bc", 48), (b"d", 64), (b"e", 255)]).1;
        assert_eq!(
            check_client_pre_shared_key(&good)
                .unwrap()
                .into_iter()
                .map(|p| (p.identity, p.binder_length))
                .collect::<Vec<_>>(),
            [
                (b"a".to_vec(), 32),
                (b"bc".to_vec(), 48),
                (b"d".to_vec(), 64),
                (b"e".to_vec(), 255)
            ]
        );
        let one = client_pre_shared_key(&[(b"a", 32)]).1;
        let two = client_pre_shared_key(&[(b"a", 32), (b"b", 32)]).1;
        let trailing = [&one[..], &[0]].concat();
        let count = || Error::from(ProtocolFault::PskBinderCount);
        for (body, expected) in [
            (mixed_psk_lists(&one, &two), count()),
            (mixed_psk_lists(&two, &one), count()),
            (
                client_pre_shared_key(&[(b"a", 31)]).1,
                part(Field::PskBinder, R::TooShort),
            ),
            (
                client_pre_shared_key(&[(b"", 32)]).1,
                part(Field::PskIdentities, R::EmptyEntry),
            ),
            // An empty identity, and no age behind it.
            (
                mixed_psk_lists(&[0, 2, 0, 0], &one),
                part(Field::PskIdentities, R::CutEntry),
            ),
            (
                client_pre_shared_key(&[]).1,
                part(Field::PskIdentities, R::Empty),
            ),
            (
                mixed_psk_lists(&one, &[0, 0, 0, 0]),
                part(Field::PskBinders, R::Empty),
            ),
            (
                one[..one.len() - 1].to_vec(),
                part(Field::PskBinders, R::Short),
            ),
            (trailing, form(ExtensionType::PRE_SHARED_KEY, R::Trailing)),
            // Both lists are empty as well.
            (
                alloc::vec![0; 5],
                form(ExtensionType::PRE_SHARED_KEY, R::Trailing),
            ),
            (Vec::new(), part(Field::PskIdentities, R::Short)),
        ] {
            assert_eq!(
                check_client_pre_shared_key(&body),
                Err(expected),
                "{body:?}"
            );
        }
        assert_eq!(
            parse_psk_key_exchange_modes(&[2, 1, 99]),
            Ok(alloc::vec![1, 99])
        );
        for (body, rule) in [
            (&[0][..], R::Empty),
            (&[2, 1], R::Short),
            (&[1, 1, 1], R::Trailing),
            (&[], R::Short),
        ] {
            let expected = form(ExtensionType::PSK_KEY_EXCHANGE_MODES, rule);
            assert_eq!(parse_psk_key_exchange_modes(body), Err(expected));
        }
    }
}
