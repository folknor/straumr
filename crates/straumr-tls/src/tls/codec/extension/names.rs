//! `server_name` (SNI, RFC 6066 section 3).

use super::ExtensionType;
use crate::tls::codec::{Cursor, RawExtension, put_u8, with_len_u16};
use crate::tls::error::{Error, InternalFault};
use crate::tls::fault::{
    FormRule, HandshakeField as Field, HandshakeMessage as Message, ProtocolFault,
};
use alloc::string::String;
use alloc::vec::Vec;
use straumr_pki::{DnsName, ReferenceName, ReferenceNameError};

/// The raw host_name offered by the client. This is untrusted peer input.
/// The wire spelling is retained even if it cannot be a DNS reference name.
#[derive(Clone, PartialEq, Eq)]
pub struct OfferedName(String);
impl OfferedName {
    pub fn as_str(&self) -> &str {
        &self.0
    }
    /// Normalize a DNS name for comparison. IP literals cannot be DNS names.
    pub fn as_dns_name(&self) -> Result<DnsName, ReferenceNameError> {
        match ReferenceName::parse(self.as_str())? {
            ReferenceName::Dns(name) => Ok(name),
            ReferenceName::Ip(_) => Err(ReferenceNameError::InvalidDns),
        }
    }
}
impl core::ops::Deref for OfferedName {
    type Target = str;
    fn deref(&self) -> &str {
        self.as_str()
    }
}
impl core::fmt::Debug for OfferedName {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("OfferedName(..)")
    }
}

/// `server_name` (SNI) carrying a single host name.
pub(crate) fn server_name(host: &str) -> RawExtension {
    let mut body = Vec::new();
    with_len_u16(&mut body, |list| {
        put_u8(list, 0); // name_type = host_name
        with_len_u16(list, |b| b.extend_from_slice(host.as_bytes()));
    });
    (ExtensionType::SERVER_NAME, body)
}

/// Encodes an SNI name that fits both the name list and extension body.
pub(crate) fn try_server_name(host: &str) -> Result<RawExtension, Error> {
    if host.len() > usize::from(u16::MAX) - 5 {
        return Err(Error::Internal(InternalFault::ServerNameLength));
    }
    Ok(server_name(host))
}

/// Parses an incoming `server_name` (SNI) extension and returns its `host_name`
/// as a UTF-8 string. RFC 6066 §3 defines the list as
/// `ServerName ServerNameList<1..2^16-1>` with name_type 0 = host_name (no
/// other types are currently defined). Non-UTF-8 host names are rejected
/// per the implicit ASCII restriction. Whether it is a valid DNS name is not
/// judged.
///
/// The whole list is read. An empty list, an empty host name or an entry that
/// is cut off is a decode error. "The ServerNameList MUST NOT contain more than
/// one name of the same name_type", so a type that comes again is
/// `illegal_parameter`, known or not. Unknown types are otherwise skipped, which
/// the 16-bit length that all types begin with allows.
/// Returns `Ok(None)` when the list contains only unknown types.
pub(crate) fn parse_server_name(body: &[u8]) -> Result<Option<OfferedName>, Error> {
    let place = Message::ClientHello.extension(ExtensionType::SERVER_NAME);
    let host_name = Message::ClientHello.field(Field::HostName);
    let mut outer = Cursor::new(body);
    let list = outer.vec_u16(place)?;
    outer.end(place)?;
    if list.is_empty() {
        // RFC 6066 forbids the empty list; reject explicitly rather than
        // silently returning None.
        return Err(place.breaks(FormRule::Empty));
    }
    let mut c = Cursor::entries(list);
    let mut seen = [false; 256];
    let mut host = None;
    while !c.is_empty() {
        let name_type = c.u8(place)?;
        let name = c.vec_u16(place)?;
        // The form of an entry comes before what it says beside the others.
        if name_type == 0 && name.is_empty() {
            return Err(host_name.breaks(FormRule::Empty));
        }
        if core::mem::replace(&mut seen[usize::from(name_type)], true) {
            return Err(ProtocolFault::DuplicateNameType.into());
        }
        if name_type == 0 {
            // host_name. RFC 6066 §3 says trailing-dot and IP literals are
            // invalid here - leave that policy to higher layers; we only
            // confirm the bytes form a valid UTF-8 string.
            let s = core::str::from_utf8(name).map_err(|_| host_name.breaks(FormRule::NotUtf8))?;
            host = Some(OfferedName(s.into()));
        }
        // Unknown name_type - skip per RFC 6066 §3.
    }
    Ok(host)
}

#[cfg(test)]
mod tests {
    use super::super::tests::{form, part};
    use super::*;
    use FormRule as R;

    #[test]
    fn own_name_fits_its_wire_lengths() {
        let mut host = "a".repeat(65530);
        assert!(try_server_name(&host).is_ok());
        host.push('a');
        assert_eq!(
            try_server_name(&host),
            Err(Error::Internal(InternalFault::ServerNameLength))
        );
    }

    #[test]
    fn offered_name_keeps_the_wire_spelling_and_checks_dns_separately() {
        let raw = OfferedName("Server.Example".into());
        assert_eq!(raw.as_str(), "Server.Example");
        assert_eq!(raw.as_dns_name().unwrap().as_str(), "server.example");
        assert!(!alloc::format!("{raw:?}").contains(raw.as_str()));
        for bad in ["127.0.0.1", "::1", "a..test"] {
            assert!(OfferedName(bad.into()).as_dns_name().is_err());
        }
    }

    /// Round-trip a single host_name through `server_name` ↔ `parse_server_name`.
    #[test]
    fn server_name_roundtrip() {
        let (_, body) = server_name("example.test");
        assert_eq!(
            parse_server_name(&body).unwrap().as_deref(),
            Some("example.test")
        );
    }

    /// Empty ServerNameList is forbidden by RFC 6066 §3.
    #[test]
    fn parse_server_name_rejects_empty_list() {
        // Outer list-length u16 = 0.
        let body = [0u8, 0];
        assert_eq!(
            parse_server_name(&body),
            Err(form(ExtensionType::SERVER_NAME, R::Empty))
        );
    }

    /// Unknown name_type entries are silently skipped per RFC 6066 §3; if
    /// no host_name follows, we surface `None` without erroring.
    #[test]
    fn parse_server_name_skips_unknown_name_type() {
        // ServerNameList { name_type=99 (unknown), data=2 bytes "hi" }
        // length: u16=5 (=1 + 2 + 2)
        let mut body = Vec::new();
        body.extend_from_slice(&5u16.to_be_bytes());
        body.push(99); // unknown name_type
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(b"hi");
        assert_eq!(parse_server_name(&body).unwrap(), None);
    }

    /// Non-UTF-8 host_name bytes are a malformed SNI extension.
    #[test]
    fn parse_server_name_rejects_non_utf8() {
        // host_name with a lone 0xFF byte (invalid UTF-8).
        let mut body = Vec::new();
        body.extend_from_slice(&4u16.to_be_bytes()); // list length
        body.push(0); // host_name
        body.extend_from_slice(&1u16.to_be_bytes());
        body.push(0xFF);
        assert_eq!(
            parse_server_name(&body),
            Err(part(Field::HostName, R::NotUtf8))
        );
    }
}
