//! `record_size_limit` (RFC 8449). A client refuses what is over the maximum, and a server clamps it.

use super::{ExtensionType, parse_u16};
use crate::tls::codec::{RawExtension, put_u16};
use crate::tls::error::Error;
use crate::tls::fault::{HandshakeMessage as Message, ProtocolFault};
use crate::tls::limits::{MAX_RECORD_SIZE_LIMIT, PeerLimit, RecordSizeLimit};
use crate::version::ProtocolVersion;
use alloc::vec::Vec;

/// `record_size_limit` (RFC 8449): a single u16 in `64..=2^14+1` advertising
/// the maximum plaintext fragment the peer may send us.
pub(crate) fn record_size_limit(limit: RecordSizeLimit, version: ProtocolVersion) -> RawExtension {
    encode_record_limit(limit.announced(version))
}

#[cfg(test)]
pub(crate) fn test_record_limit(limit: u16) -> RawExtension {
    encode_record_limit(limit)
}

fn encode_record_limit(limit: u16) -> RawExtension {
    let mut body = Vec::new();
    put_u16(&mut body, limit);
    (ExtensionType::RECORD_SIZE_LIMIT, body)
}

/// Parses a `record_size_limit` extension body as received by a **client**.
///
/// RFC 8449 §4: a value below 64 is `illegal_parameter`. A value above the
/// protocol maximum is one the server is forbidden from sending, and a
/// client MAY abort on it - this parser does.
pub(crate) fn parse_record_size_limit(body: &[u8], message: Message) -> Result<PeerLimit, Error> {
    let limit = parse_u16(body, message.extension(ExtensionType::RECORD_SIZE_LIMIT))?;
    PeerLimit::decode(limit).ok_or(ProtocolFault::RecordSizeLimit(message).into())
}

/// Parses a `record_size_limit` extension body as received by a **server**.
///
/// RFC 8449 §4: "A server MUST NOT enforce this restriction; a client might
/// advertise a higher limit that is enabled by an extension or version the
/// server does not understand." So a value above the protocol maximum is
/// clamped to it rather than rejected; a value below 64 is still
/// `illegal_parameter`.
pub(crate) fn parse_record_size_limit_server(body: &[u8]) -> Result<PeerLimit, Error> {
    const THIS: Message = Message::ClientHello;
    let limit = parse_u16(body, THIS.extension(ExtensionType::RECORD_SIZE_LIMIT))?;
    PeerLimit::decode(limit.min(MAX_RECORD_SIZE_LIMIT))
        .ok_or(ProtocolFault::RecordSizeLimit(THIS).into())
}

#[cfg(test)]
mod tests {
    use super::super::tests::form;
    use super::*;
    use crate::tls::fault::FormRule as R;

    /// RFC 8449 §4: both parsers refuse a limit below 64; above the protocol
    /// maximum the client-side parser aborts (a MAY the client takes) while
    /// the server-side one clamps (a MUST NOT enforce for servers).
    #[test]
    fn record_size_limit_bounds_per_role() {
        const FROM: Message = Message::ServerHello;
        let body = |v: u16| v.to_be_bytes().to_vec();
        let by_client = |v: u16| parse_record_size_limit(&body(v), FROM);
        let refused = |by| Err(ProtocolFault::RecordSizeLimit(by).into());
        assert_eq!(by_client(63), refused(FROM));
        assert_eq!(
            parse_record_size_limit_server(&body(63)),
            refused(Message::ClientHello)
        );
        assert_eq!(by_client(64).unwrap().bytes(), 64);
        assert_eq!(
            by_client(MAX_RECORD_SIZE_LIMIT).unwrap().bytes(),
            MAX_RECORD_SIZE_LIMIT
        );
        assert_eq!(by_client(MAX_RECORD_SIZE_LIMIT + 1), refused(FROM));
        assert_eq!(
            parse_record_size_limit_server(&body(MAX_RECORD_SIZE_LIMIT + 1))
                .unwrap()
                .bytes(),
            MAX_RECORD_SIZE_LIMIT
        );
        assert_eq!(
            parse_record_size_limit_server(&body(0xFFFF))
                .unwrap()
                .bytes(),
            MAX_RECORD_SIZE_LIMIT
        );
        // Trailing bytes are a malformed extension either way.
        assert_eq!(
            parse_record_size_limit_server(&[0x40, 0x00, 0x00]),
            Err(form(ExtensionType::RECORD_SIZE_LIMIT, R::Trailing))
        );
    }
}
