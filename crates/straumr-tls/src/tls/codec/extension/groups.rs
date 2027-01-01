//! `supported_groups` and `key_share`.

use super::{ExtensionType, parse_u16, parse_u16_list};
use crate::tls::codec::{Cursor, GroupCode, RawExtension, put_u16, with_len_u16};
use crate::tls::error::Error;
use crate::tls::fault::{
    FormRule, HandshakeField as Field, HandshakeMessage as Message, ProtocolFault,
};
use crate::tls::groups::NamedGroup;
use alloc::vec::Vec;

/// `supported_groups` listing the given groups.
pub(crate) fn local_groups(groups: &[NamedGroup]) -> RawExtension {
    encode_groups(groups.iter().map(|g| g.codepoint()))
}
#[cfg(test)]
pub(crate) fn supported_groups_list(groups: &[GroupCode]) -> RawExtension {
    encode_groups(groups.iter().map(|g| g.codepoint()))
}
fn encode_groups(groups: impl Iterator<Item = u16>) -> RawExtension {
    let mut body = Vec::new();
    with_len_u16(&mut body, |b| {
        for g in groups {
            put_u16(b, g);
        }
    });
    (ExtensionType::SUPPORTED_GROUPS, body)
}

/// Parses a `supported_groups` body into the advertised group list.
/// Unknown codepoints are preserved (the caller filters by membership).
pub(crate) fn parse_supported_groups(
    body: &[u8],
    message: Message,
) -> Result<Vec<GroupCode>, Error> {
    let groups = parse_u16_list(body, message.extension(ExtensionType::SUPPORTED_GROUPS))?;
    Ok(groups.into_iter().map(GroupCode::from_wire).collect())
}

/// `key_share` for a ClientHello: a list of offered group/public-key entries.
pub(crate) fn client_key_shares<G: Copy + Into<GroupCode>>(
    shares: &[(G, Vec<u8>)],
) -> RawExtension {
    let mut body = Vec::new();
    with_len_u16(&mut body, |list| {
        for (group, key) in shares {
            encode_key_share_entry(list, (*group).into(), key);
        }
    });
    (ExtensionType::KEY_SHARE, body)
}

/// `key_share` for a ServerHello: a single selected group/public-key entry.
pub(crate) fn server_key_share(group: NamedGroup, public_key: &[u8]) -> RawExtension {
    let mut body = Vec::new();
    encode_key_share_entry(&mut body, group.to_wire(), public_key);
    (ExtensionType::KEY_SHARE, body)
}

/// `key_share` for a HelloRetryRequest: just the `selected_group` u16
/// (RFC 8446 §4.2.8), no public key. The client is being asked to redo
/// CH with a share for this group.
pub(crate) fn hrr_key_share(group: NamedGroup) -> RawExtension {
    let mut body = Vec::new();
    put_u16(&mut body, group.codepoint());
    (ExtensionType::KEY_SHARE, body)
}

fn encode_key_share_entry(out: &mut Vec<u8>, group: GroupCode, public_key: &[u8]) {
    put_u16(out, group.codepoint());
    with_len_u16(out, |b| b.extend_from_slice(public_key));
}

/// Parses a ServerHello `key_share` (a single `KeyShareEntry`).
#[derive(Clone, Copy)]
pub(crate) struct ServerShare<'a> {
    pub(crate) group: NamedGroup,
    pub(crate) bytes: &'a [u8],
}
pub(crate) fn parse_server_key_share(body: &[u8]) -> Result<ServerShare<'_>, Error> {
    let place = Message::ServerHello.extension(ExtensionType::KEY_SHARE);
    let mut c = Cursor::new(body);
    let group = GroupCode::from_wire(c.u16(place)?);
    let key = c.vec_u16(place)?;
    if key.is_empty() {
        let share = Message::ServerHello.field(Field::KeyShare);
        return Err(share.breaks(FormRule::Empty));
    }
    c.end(place)?;
    let group = NamedGroup::from_wire(group).ok_or(ProtocolFault::UnsharedGroup)?;
    Ok(ServerShare { group, bytes: key })
}

/// Parses a HelloRetryRequest `key_share` (just a `selected_group` u16).
pub(crate) fn parse_hrr_key_share(body: &[u8]) -> Result<NamedGroup, Error> {
    let place = Message::HelloRetryRequest.extension(ExtensionType::KEY_SHARE);
    NamedGroup::from_codepoint(parse_u16(body, place)?).ok_or(ProtocolFault::RetryUnoffered.into())
}

/// Parses a ClientHello `key_share` (a list of `KeyShareEntry`).
pub(crate) fn parse_client_key_shares(body: &[u8]) -> Result<Vec<(GroupCode, Vec<u8>)>, Error> {
    let place = Message::ClientHello.extension(ExtensionType::KEY_SHARE);
    let mut outer = Cursor::new(body);
    let list = outer.vec_u16(place)?;
    outer.end(place)?;
    let mut c = Cursor::entries(list);
    let mut shares = Vec::new();
    while !c.is_empty() {
        let group = GroupCode::from_wire(c.u16(place)?);
        let key = c.vec_u16(place)?.to_vec();
        if key.is_empty() {
            return Err(place.breaks(FormRule::EmptyEntry));
        }
        shares.push((group, key));
    }
    Ok(shares)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unknown_group_cannot_be_selected_or_retried() {
        for group in [0x0019_u16, 0xaaaa, 0xffff] {
            let bytes = group.to_be_bytes();
            assert_eq!(
                parse_hrr_key_share(&bytes),
                Err(ProtocolFault::RetryUnoffered.into())
            );
            let share = [bytes[0], bytes[1], 0, 1, 42];
            assert_eq!(
                parse_server_key_share(&share).err(),
                Some(ProtocolFault::UnsharedGroup.into())
            );
            // The complete structure is checked before judging the group.
            assert_eq!(
                parse_server_key_share(&share[..4]).err(),
                Some(
                    Message::ServerHello
                        .extension(ExtensionType::KEY_SHARE)
                        .breaks(FormRule::Short)
                )
            );
        }
    }
}
