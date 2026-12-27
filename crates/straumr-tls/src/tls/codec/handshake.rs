//! Handshake message structures and their wire encoding.
//!
//! Extensions are carried as raw `(type, body)` pairs at this layer; typed
//! construction/parsing of individual extensions lives in the handshake logic.

use super::{
    CipherSuite, ExtensionType, Random, ReadCursor, SignatureScheme, extension as ext, put_u8,
    put_u16, with_len_u8, with_len_u16, with_len_u24,
};
use crate::tls::Error;
use crate::tls::limits::MAX_EXTENSIONS;
use alloc::vec::Vec;

/// Handshake message type codes.
pub(crate) mod hs_type {
    /// `hello_request` (RFC 5246 §7.4.1.1). TLS 1.2 only; body is empty. The
    /// server uses this to prompt a renegotiation, which the TLS 1.2 client
    /// declines.
    pub(crate) const HELLO_REQUEST: u8 = 0;
    pub(crate) const CLIENT_HELLO: u8 = 1;
    pub(crate) const SERVER_HELLO: u8 = 2;
    pub(crate) const NEW_SESSION_TICKET: u8 = 4;
    pub(crate) const ENCRYPTED_EXTENSIONS: u8 = 8;
    pub(crate) const CERTIFICATE: u8 = 11;
    /// `server_key_exchange` (RFC 5246 §7.4.3). TLS 1.2 only.
    pub(crate) const SERVER_KEY_EXCHANGE: u8 = 12;
    /// `certificate_status` (RFC 6066 §8). TLS 1.2 only - emitted
    /// by the server immediately after `Certificate` when the client offered
    /// `status_request` and the server has an OCSP staple. Body:
    /// `CertificateStatus = { status_type u8 ‖ response<u24> }`
    /// where `status_type = 1` (ocsp) and `response` is the DER-encoded
    /// `OCSPResponse`. In TLS 1.3 the staple rides as a per-cert extension
    /// rather than as its own handshake message.
    pub(crate) const CERTIFICATE_STATUS: u8 = 22;
    /// `certificate_request` (RFC 8446 §4.3.2 / RFC 5246 §7.4.4). Server-emitted
    /// to demand a client certificate; client replies with `Certificate`
    /// (possibly empty) and `CertificateVerify`.
    pub(crate) const CERTIFICATE_REQUEST: u8 = 13;
    /// `server_hello_done` (RFC 5246 §7.4.5). TLS 1.2 only; body is empty.
    pub(crate) const SERVER_HELLO_DONE: u8 = 14;
    pub(crate) const CERTIFICATE_VERIFY: u8 = 15;
    /// `client_key_exchange` (RFC 5246 §7.4.7). TLS 1.2 only.
    pub(crate) const CLIENT_KEY_EXCHANGE: u8 = 16;
    pub(crate) const FINISHED: u8 = 20;
    pub(crate) const KEY_UPDATE: u8 = 24;
}

/// RFC 8446 §4.1.3 downgrade markers in the last eight bytes of ServerHello.random.
pub(crate) const DOWNGRADE_SENTINEL_TLS12: [u8; 8] = *b"DOWNGRD\x01";
pub(crate) const DOWNGRADE_SENTINEL_TLS11_OR_BELOW: [u8; 8] = *b"DOWNGRD\x00";

/// The HelloRetryRequest sentinel `ServerHello.random` (RFC 8446 §4.1.3):
/// `SHA-256("HelloRetryRequest")`. Both the client (detection) and the
/// server (emission) compare/build against this exact constant.
pub(crate) const HRR_RANDOM: Random = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

/// A raw extension: its type and opaque body.
pub(crate) type RawExtension = (ExtensionType, Vec<u8>);

pub(crate) const HANDSHAKE_HEADER_LEN: usize = 4;

fn read_header(cursor: &mut ReadCursor<'_>) -> Result<(u8, usize), Error> {
    Ok((cursor.u8()?, cursor.u24()?))
}

/// Total handshake length as soon as the four-byte header is available.
/// The selector and both record layers must agree before buffering the body.
pub(crate) fn handshake_len(bytes: &[u8]) -> Result<Option<usize>, Error> {
    if bytes.len() < HANDSHAKE_HEADER_LEN {
        return Ok(None);
    }
    let (kind, body_len) = read_header(&mut ReadCursor::new(bytes))?;
    let len = HANDSHAKE_HEADER_LEN + body_len;
    if kind == hs_type::CLIENT_HELLO {
        crate::tls::limits::MAX_CLIENT_HELLO.check(len)?;
    }
    Ok(Some(len))
}

/// Reads one handshake message header, returning `(msg_type, body)`.
pub(crate) fn read_handshake<'a>(cursor: &mut ReadCursor<'a>) -> Result<(u8, &'a [u8]), Error> {
    let (msg_type, len) = read_header(cursor)?;
    let body = cursor.take(len)?;
    Ok((msg_type, body))
}

pub(super) fn encode_handshake(
    kind: u8,
    body_capacity: usize,
    body: impl FnOnce(&mut Vec<u8>),
) -> Vec<u8> {
    let mut out = Vec::with_capacity(HANDSHAKE_HEADER_LEN + body_capacity);
    out.push(kind);
    with_len_u24(&mut out, body);
    out
}

/// The body is the verify_data itself. TLS 1.3 checks its length against
/// the negotiated hash during verification. TLS 1.2 has a fixed width.
pub(crate) struct Finished<'a>(pub(crate) &'a [u8]);

impl Finished<'_> {
    pub(crate) fn encode(&self) -> Vec<u8> {
        encode_handshake(hs_type::FINISHED, self.0.len(), |b| {
            b.extend_from_slice(self.0);
        })
    }

    pub(crate) fn decode_tls12(body: &[u8]) -> Result<&crate::tls::crypto::prf::VerifyData, Error> {
        body.try_into().map_err(|_| Error::Decode)
    }
}

pub(crate) struct CertificateVerify<'a> {
    pub(crate) scheme: SignatureScheme,
    pub(crate) signature: &'a [u8],
}

impl<'a> CertificateVerify<'a> {
    pub(crate) fn encode(&self) -> Vec<u8> {
        encode_handshake(hs_type::CERTIFICATE_VERIFY, 4 + self.signature.len(), |b| {
            put_u16(b, self.scheme.0);
            with_len_u16(b, |s| s.extend_from_slice(self.signature));
        })
    }

    pub(crate) fn decode(body: &'a [u8]) -> Result<Self, Error> {
        let mut c = ReadCursor::new(body);
        let scheme = SignatureScheme(c.u16()?);
        let signature = c.vec_u16()?;
        c.expect_empty()?;
        Ok(Self { scheme, signature })
    }
}

pub(crate) struct EncryptedExtensions(pub(crate) Vec<RawExtension>);

impl EncryptedExtensions {
    pub(crate) fn encode(&self) -> Vec<u8> {
        encode_handshake(hs_type::ENCRYPTED_EXTENSIONS, 0, |b| {
            encode_extensions(b, &self.0);
        })
    }

    pub(crate) fn decode(body: &[u8]) -> Result<Self, Error> {
        let mut c = ReadCursor::new(body);
        let block = c.vec_u16()?;
        c.expect_empty()?;
        Ok(Self(parse_extensions(block)?))
    }
}

/// In-handshake authentication always uses an empty request context.
pub(crate) fn encode_certificate_request(extensions: &[RawExtension]) -> Vec<u8> {
    encode_handshake(hs_type::CERTIFICATE_REQUEST, 0, |b| {
        b.push(0);
        encode_extensions(b, extensions);
    })
}

pub(super) fn encode_extensions(out: &mut Vec<u8>, extensions: &[RawExtension]) {
    with_len_u16(out, |b| {
        for (ty, data) in extensions {
            put_u16(b, ty.0);
            with_len_u16(b, |b| b.extend_from_slice(data));
        }
    });
}

/// Checks that `extensions` fit the `Extension extensions<0..2^16-1>` wire
/// vector: every body must fit its own `u16` length and the whole block
/// (4 bytes of type + length per entry, plus bodies) must fit the outer
/// `u16`. An encoder that carries peer-influenced bytes (an HRR cookie)
/// checks this first so an oversized input surfaces as an error instead of
/// tripping the [`with_len_u16`] assertion.
fn check_extension_lengths(extensions: &[RawExtension]) -> Result<(), Error> {
    let mut total: usize = 0;
    for (_, data) in extensions {
        if data.len() > 0xFFFF {
            return Err(Error::Internal(crate::tls::InternalFault::ExtensionLength));
        }
        total = total.saturating_add(4 + data.len());
    }
    if total > 0xFFFF {
        return Err(Error::Internal(crate::tls::InternalFault::ExtensionsLength));
    }
    Ok(())
}

pub(crate) fn parse_extensions(bytes: &[u8]) -> Result<Vec<RawExtension>, Error> {
    let mut c = ReadCursor::new(bytes);
    let mut out: Vec<RawExtension> = Vec::new();
    while !c.is_empty() {
        let ty = ExtensionType(c.u16()?);
        let data = c.vec_u16()?;
        MAX_EXTENSIONS.check_next(out.len())?;
        // RFC 8446 §4.2: every extension type may appear at most once in a
        // single handshake message. With the count capped above, this scan
        // is at most MAX_EXTENSIONS^2 comparisons - negligible.
        if out.iter().any(|(t, _)| *t == ty) {
            return Err(Error::IllegalParameter);
        }
        out.push((ty, data.to_vec()));
    }
    Ok(out)
}

/// Reads a `legacy_session_id<0..32>` (RFC 8446 §4.1.2/§4.1.3, RFC 5246
/// §7.4.1.2/§7.4.1.3). The wire vector allows 255 bytes, the field 32; a
/// longer one is out of the specified range - `decode_error` (RFC 8446 §6.2)
/// - and must never be echoed back.
fn read_session_id(c: &mut ReadCursor<'_>) -> Result<Vec<u8>, Error> {
    let sid = c.vec_u8()?;
    if sid.len() > 32 {
        return Err(Error::Decode);
    }
    Ok(sid.to_vec())
}

fn read_random(c: &mut ReadCursor<'_>) -> Result<Random, Error> {
    let mut r = [0u8; 32];
    r.copy_from_slice(c.take(32)?);
    Ok(r)
}

/// A `ClientHello` handshake message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ClientHello {
    /// `legacy_version` from the wire (typically `0x0303`). A TLS 1.3 client's
    /// CH still carries `0x0303` here, with the *real* offered versions in
    /// `supported_versions`. We expose it so the TLS 1.2 server can reject any
    /// codepoint below 0x0303 outright (RFC 5246 §E.1: downgrade probes).
    pub(crate) legacy_version: u16,
    pub(crate) random: Random,
    pub(crate) session_id: Vec<u8>,
    pub(crate) cipher_suites: Vec<CipherSuite>,
    pub(crate) extensions: Vec<RawExtension>,
}

impl ClientHello {
    /// Encodes the full handshake message (type + length + body).
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        put_u8(&mut out, hs_type::CLIENT_HELLO);
        with_len_u24(&mut out, |b| {
            put_u16(b, self.legacy_version);
            b.extend_from_slice(&self.random);
            with_len_u8(b, |b| b.extend_from_slice(&self.session_id));
            with_len_u16(b, |b| {
                for cs in &self.cipher_suites {
                    put_u16(b, cs.0);
                }
            });
            with_len_u8(b, |b| b.push(0)); // compression: null only
            encode_extensions(b, &self.extensions);
        });
        out
    }

    /// Replace the null method in an encoded ClientHello, keeping the
    /// enclosing handshake length exact even for an empty vector.
    #[cfg(test)]
    pub(crate) fn replace_compression(message: &[u8], methods: &[u8]) -> Vec<u8> {
        let body = &message[HANDSHAKE_HEADER_LEN..];
        let suites = 2 + 32 + 1 + usize::from(body[34]);
        let len = u16::from_be_bytes([body[suites], body[suites + 1]]);
        let at = suites + 2 + usize::from(len);
        assert_eq!(&body[at..at + 2], &[1, 0]);
        let mut out = alloc::vec![hs_type::CLIENT_HELLO];
        with_len_u24(&mut out, |b| {
            b.extend_from_slice(&body[..at]);
            with_len_u8(b, |v| v.extend_from_slice(methods));
            b.extend_from_slice(&body[at + 2..]);
        });
        out
    }

    /// Fallible [`Self::encode`]: returns `Err(Error::Internal(_))` instead of
    /// panicking when a field would overflow its wire length prefix. Use
    /// whenever the hello carries bytes a peer can influence (an HRR `cookie`).
    pub(crate) fn try_encode(&self) -> Result<Vec<u8>, Error> {
        if self.session_id.len() > 0xFF {
            return Err(Error::Internal(crate::tls::InternalFault::SessionIdLength));
        }
        if self.cipher_suites.len() > 0xFFFF / 2 {
            return Err(Error::Internal(
                crate::tls::InternalFault::CipherSuitesLength,
            ));
        }
        check_extension_lengths(&self.extensions)?;
        Ok(self.encode())
    }

    #[cfg(test)]
    pub(crate) fn decode(body: &[u8]) -> Result<Self, Error> {
        Self::decode_with_compression(body).map(|(hello, _)| hello)
    }

    pub(super) fn decode_with_compression(body: &[u8]) -> Result<(Self, &[u8]), Error> {
        let mut c = ReadCursor::new(body);
        let legacy_version = c.u16()?;
        let random = read_random(&mut c)?;
        let session_id = read_session_id(&mut c)?;
        let cs_bytes = c.vec_u16()?;
        if cs_bytes.is_empty() {
            return Err(Error::Decode);
        }
        let mut cs = ReadCursor::new(cs_bytes);
        let mut cipher_suites = Vec::new();
        while !cs.is_empty() {
            cipher_suites.push(CipherSuite(cs.u16()?));
        }
        let compression = c.vec_u8()?;
        // SSL 3.0 (and the earliest TLS 1.0 clients) predate the extensions
        // block: when nothing follows the compression list, there are simply no
        // extensions. TLS 1.x ClientHellos always carry it.
        let extensions = if c.is_empty() {
            Vec::new()
        } else {
            parse_extensions(c.vec_u16()?)?
        };
        c.expect_empty()?;
        Ok((
            ClientHello {
                legacy_version,
                random,
                session_id,
                cipher_suites,
                extensions,
            },
            compression,
        ))
    }
}

/// A `ServerHello` handshake message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ServerHello {
    pub(crate) random: Random,
    pub(crate) session_id: Vec<u8>,
    pub(crate) cipher_suite: CipherSuite,
    pub(crate) extensions: Vec<RawExtension>,
}

impl ServerHello {
    /// Encodes the full handshake message (type + length + body) with the TLS
    /// `legacy_version` `0x0303`.
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        put_u8(&mut out, hs_type::SERVER_HELLO);
        with_len_u24(&mut out, |b| {
            put_u16(b, crate::tls::ProtocolVersion::TLSv1_2.as_u16());
            b.extend_from_slice(&self.random);
            with_len_u8(b, |b| b.extend_from_slice(&self.session_id));
            put_u16(b, self.cipher_suite.0);
            put_u8(b, 0); // legacy_compression_method
            encode_extensions(b, &self.extensions);
        });
        out
    }

    /// Decodes a `ServerHello` from a handshake message body. RFC 8446
    /// §4.1.3 / RFC 5246 §7.4.1.3: `legacy_version` MUST be `0x0303` (TLS
    /// 1.2 wire) and `legacy_compression_method` MUST be `0`. Any other
    /// version is one that no client here offers, which RFC 5246 appendix E.1
    /// has it answer with `protocol_version`.
    pub(crate) fn decode(body: &[u8]) -> Result<Self, Error> {
        let mut c = ReadCursor::new(body);
        if c.u16()? != crate::tls::ProtocolVersion::TLSv1_2.as_u16() {
            return Err(Error::UnsupportedVersion);
        }
        let random = read_random(&mut c)?;
        let session_id = read_session_id(&mut c)?;
        let cipher_suite = CipherSuite(c.u16()?);
        let compression = c.u8()?;
        if compression != 0 {
            return Err(Error::IllegalParameter);
        }
        // RFC 5246 §7.4.1.3: a server without extensions can leave out their
        // length as well.
        let extensions = if c.is_empty() {
            Vec::new()
        } else {
            parse_extensions(c.vec_u16()?)?
        };
        c.expect_empty()?;
        Ok(ServerHello {
            random,
            session_id,
            cipher_suite,
            extensions,
        })
    }
}

/// A `KeyUpdate` handshake message (RFC 8446 §4.6.3). The single body byte is
/// `0` (update_not_requested) or `1` (update_requested); any other value MUST
/// be rejected with `illegal_parameter`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct KeyUpdate {
    /// If `true`, the peer wants us to send our own `KeyUpdate` in reply.
    pub(crate) request_update: bool,
}

impl KeyUpdate {
    pub(crate) const ENCODED_LEN: usize = 5;

    pub(crate) fn encode(&self) -> [u8; Self::ENCODED_LEN] {
        [hs_type::KEY_UPDATE, 0, 0, 1, u8::from(self.request_update)]
    }

    pub(crate) fn decode(body: &[u8]) -> Result<Self, Error> {
        let mut c = ReadCursor::new(body);
        let request_update = match c.u8()? {
            0 => false,
            1 => true,
            _ => return Err(Error::IllegalParameter),
        };
        c.expect_empty()?;
        Ok(KeyUpdate { request_update })
    }
}

/// Checks the body of a `NewSessionTicket` (RFC 8446 §4.6.1), of which nothing
/// is kept: no session is ever resumed. The lifetime is not judged, since it
/// limits only a client that stores the ticket.
pub(crate) fn validate_new_session_ticket(body: &[u8]) -> Result<(), Error> {
    let mut c = ReadCursor::new(body);
    let _ticket_lifetime = c.u32()?;
    let _ticket_age_add = c.u32()?;
    let _ticket_nonce = c.vec_u8()?;
    if c.vec_u16()?.is_empty() {
        return Err(Error::Decode);
    }
    let extensions = parse_extensions(c.vec_u16()?)?;
    c.expect_empty()?;
    for (ty, body) in &extensions {
        ext::check_request(*ty, ext::ServerMessage::NewSessionTicket)?;
        // `uint32 max_early_data_size` (§4.2.10).
        if *ty == ExtensionType::EARLY_DATA && body.len() != 4 {
            return Err(Error::Decode);
        }
    }
    Ok(())
}

/// A `NewSessionTicket`, for tests that play a server that sends one.
#[cfg(test)]
pub(crate) struct NewSessionTicket {
    pub(crate) ticket_lifetime: u32,
    pub(crate) ticket_age_add: u32,
    pub(crate) ticket_nonce: Vec<u8>,
    pub(crate) ticket: Vec<u8>,
    pub(crate) extensions: Vec<RawExtension>,
}

#[cfg(test)]
impl NewSessionTicket {
    /// Encodes the full handshake message (type + length + body).
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        put_u8(&mut out, hs_type::NEW_SESSION_TICKET);
        with_len_u24(&mut out, |b| {
            b.extend_from_slice(&self.ticket_lifetime.to_be_bytes());
            b.extend_from_slice(&self.ticket_age_add.to_be_bytes());
            with_len_u8(b, |b| b.extend_from_slice(&self.ticket_nonce));
            with_len_u16(b, |b| b.extend_from_slice(&self.ticket));
            encode_extensions(b, &self.extensions);
        });
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_length_includes_all_three_octets() {
        let header = [hs_type::CERTIFICATE, 1, 2, 3];
        for n in 0..header.len() {
            assert_eq!(handshake_len(&header[..n]), Ok(None));
        }
        assert_eq!(handshake_len(&header), Ok(Some(4 + 0x010203)));
        assert_eq!(
            read_handshake(&mut ReadCursor::new(&header)),
            Err(Error::Decode)
        );
    }

    #[test]
    fn certificate_verify_consumes_exactly_one_signature() {
        let cv = CertificateVerify {
            scheme: SignatureScheme(0x0804),
            signature: &[1, 2],
        };
        let encoded = cv.encode();
        assert_eq!(encoded, [15, 0, 0, 6, 8, 4, 0, 2, 1, 2]);
        let (_, body) = read_handshake(&mut ReadCursor::new(&encoded)).unwrap();
        let decoded = CertificateVerify::decode(body).unwrap();
        assert_eq!(decoded.scheme, cv.scheme);
        assert_eq!(decoded.signature, cv.signature);
        for n in 0..body.len() {
            assert_eq!(
                CertificateVerify::decode(&body[..n]).err(),
                Some(Error::Decode)
            );
        }
        assert_eq!(
            CertificateVerify::decode(&[body, &[0]].concat()).err(),
            Some(Error::Decode)
        );
    }

    /// RFC 5246 §7.4.1.2 and RFC 8446 §4.1.2. Check Random itself:
    /// a short read must fail before the session ID is even attempted.
    #[test]
    fn client_hello_short_random() {
        assert_eq!(
            read_random(&mut ReadCursor::new(&[7; 31])),
            Err(Error::Decode)
        );
    }

    #[test]
    fn encoding_checks_individual_extensions_before_the_list() {
        use crate::tls::InternalFault as I;
        let mut ch = ClientHello {
            legacy_version: 0x0303,
            random: [0; 32],
            session_id: alloc::vec![0;256],
            cipher_suites: alloc::vec![CipherSuite::AES_128_GCM_SHA256;32768],
            extensions: alloc::vec![
                (ExtensionType::ALPN, alloc::vec![0;65532]),
                (ExtensionType::KEY_SHARE, alloc::vec![0;65536]),
            ],
        };
        assert_eq!(ch.try_encode(), Err(Error::Internal(I::SessionIdLength)));
        ch.session_id.pop();
        assert_eq!(ch.try_encode(), Err(Error::Internal(I::CipherSuitesLength)));
        ch.cipher_suites.pop();
        assert_eq!(ch.try_encode(), Err(Error::Internal(I::ExtensionLength)));
        ch.extensions.pop();
        assert_eq!(ch.try_encode(), Err(Error::Internal(I::ExtensionsLength)));
        ch.extensions[0].1.pop();
        assert!(ch.try_encode().is_ok());
    }

    #[test]
    fn client_hello_roundtrip() {
        let ch = ClientHello {
            legacy_version: 0x0303,
            random: [0x11; 32],
            session_id: alloc::vec![0xab; 32],
            cipher_suites: alloc::vec![
                CipherSuite::AES_128_GCM_SHA256,
                CipherSuite::AES_256_GCM_SHA384,
            ],
            extensions: alloc::vec![
                (
                    ExtensionType::SUPPORTED_VERSIONS,
                    alloc::vec![0x02, 0x03, 0x04]
                ),
                (ExtensionType::KEY_SHARE, alloc::vec![1, 2, 3, 4]),
            ],
        };
        let bytes = ch.encode();
        assert_eq!(bytes[0], hs_type::CLIENT_HELLO);

        let mut c = ReadCursor::new(&bytes);
        let (ty, body) = read_handshake(&mut c).unwrap();
        assert_eq!(ty, hs_type::CLIENT_HELLO);
        assert_eq!(ClientHello::decode(body).unwrap(), ch);
    }

    #[test]
    fn server_hello_roundtrip() {
        let sh = ServerHello {
            random: [0x22; 32],
            session_id: alloc::vec![0xcd; 32],
            cipher_suite: CipherSuite::AES_256_GCM_SHA384,
            extensions: alloc::vec![(ExtensionType::SUPPORTED_VERSIONS, alloc::vec![0x03, 0x04])],
        };
        let bytes = sh.encode();
        let mut c = ReadCursor::new(&bytes);
        let (ty, body) = read_handshake(&mut c).unwrap();
        assert_eq!(ty, hs_type::SERVER_HELLO);
        assert_eq!(ServerHello::decode(body).unwrap(), sh);
    }

    /// RFC 8446 §4.1.2 / §4.1.3 (and RFC 5246 §7.4.1.2 / §7.4.1.3):
    /// `legacy_session_id` is `<0..32>`. The `u8` wire vector can carry up
    /// to 255 bytes; anything past 32 is out of range - `decode_error` - and
    /// must be rejected on both hellos rather than echoed.
    #[test]
    fn rejects_session_id_longer_than_32_bytes() {
        let ch = |n: usize| {
            ClientHello {
                legacy_version: 0x0303,
                random: [0x11; 32],
                session_id: alloc::vec![0xab; n],
                cipher_suites: alloc::vec![CipherSuite::AES_128_GCM_SHA256],
                extensions: alloc::vec![(
                    ExtensionType::SUPPORTED_VERSIONS,
                    alloc::vec![0x02, 0x03, 0x04]
                )],
            }
            .encode()
        };
        assert!(ClientHello::decode(&ch(32)[4..]).is_ok());
        assert!(matches!(
            ClientHello::decode(&ch(33)[4..]),
            Err(Error::Decode)
        ));

        let sh = |n: usize| {
            ServerHello {
                random: [0x22; 32],
                session_id: alloc::vec![0xcd; n],
                cipher_suite: CipherSuite::AES_128_GCM_SHA256,
                extensions: alloc::vec![(
                    ExtensionType::SUPPORTED_VERSIONS,
                    alloc::vec![0x03, 0x04]
                )],
            }
            .encode()
        };
        assert!(ServerHello::decode(&sh(32)[4..]).is_ok());
        assert!(matches!(
            ServerHello::decode(&sh(33)[4..]),
            Err(Error::Decode)
        ));
    }

    #[test]
    fn rejects_truncated() {
        let mut c = ReadCursor::new(&[1, 0, 0, 5, 0x03]); // claims 5 body bytes, has 1
        assert!(read_handshake(&mut c).is_err());
    }

    #[test]
    fn rejects_duplicate_extension() {
        // RFC 8446 §4.2: the same extension type twice is illegal_parameter.
        let mut bytes = Vec::new();
        for _ in 0..2 {
            bytes.extend_from_slice(&ExtensionType::KEY_SHARE.0.to_be_bytes());
            bytes.extend_from_slice(&[0, 0]); // empty body
        }
        assert!(matches!(
            parse_extensions(&bytes),
            Err(Error::IllegalParameter)
        ));
    }

    #[test]
    fn extension_count_capped() {
        // Exactly MAX_EXTENSIONS distinct types decode fine. One more is over our
        // bound on the duplicate scan, which is no rule of TLS.
        let most = MAX_EXTENSIONS.max();
        let over = Err(Error::Limit(crate::tls::TlsLimit::Extensions));
        let encode_n = |n: usize| {
            let mut bytes = Vec::new();
            for i in 0..n {
                bytes.extend_from_slice(&u16::try_from(i).unwrap().to_be_bytes());
                bytes.extend_from_slice(&[0, 0]); // empty body
            }
            bytes
        };
        let ok = parse_extensions(&encode_n(most)).unwrap();
        assert_eq!(ok.len(), most);
        assert_eq!(parse_extensions(&encode_n(most + 1)), over);
        // The type and the body are read first, the count comes next, and a duplicate last.
        let mut cut = encode_n(most + 1);
        *cut.last_mut().unwrap() = 1; // a body of one byte, which is missing
        assert_eq!(parse_extensions(&cut), Err(Error::Decode));
        let twice = [encode_n(most), encode_n(1)].concat();
        assert_eq!(parse_extensions(&twice), over);
    }

    #[test]
    fn a_session_ticket_is_held_to_its_form() {
        let ticket = |ticket: &[u8], extensions: Vec<RawExtension>| {
            NewSessionTicket {
                ticket_lifetime: 7200,
                ticket_age_add: 0x12345678,
                ticket_nonce: alloc::vec![0xa1, 0xa2],
                ticket: ticket.to_vec(),
                extensions,
            }
            .encode()
        };
        let early = |body: &[u8]| alloc::vec![(ExtensionType::EARLY_DATA, body.to_vec())];
        let plain = ticket(&[0xb0; 48], Vec::new());
        assert_eq!(plain[0], hs_type::NEW_SESSION_TICKET);
        let trailing = [&plain[..], &[0]].concat();
        let twice = [early(&[0; 4]), early(&[0; 4])].concat();
        for (message, expected) in [
            (plain.clone(), Ok(())),
            (ticket(&[1], early(&[0, 0, 0x40, 0])), Ok(())),
            (ticket(&[], Vec::new()), Err(Error::Decode)),
            (ticket(&[1], early(&[])), Err(Error::Decode)),
            (ticket(&[1], early(&[0; 5])), Err(Error::Decode)),
            (ticket(&[1], twice), Err(Error::IllegalParameter)),
            (plain[..plain.len() - 1].to_vec(), Err(Error::Decode)),
            (trailing, Err(Error::Decode)),
        ] {
            assert_eq!(validate_new_session_ticket(&message[4..]), expected);
        }
    }
}
