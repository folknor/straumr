//! Handshake message structures and their wire encoding.
//!
//! Extensions are carried as raw `(type, body)` pairs at this layer; typed
//! construction/parsing of individual extensions lives in the handshake logic.

use super::{
    CipherSuite, Cursor, ExtensionType, extension as ext, put_u8, put_u16, with_len_u8,
    with_len_u16, with_len_u24,
};
use crate::signature_registry::SignatureScheme;
use crate::tls::error::Error;
use crate::tls::fault::{
    ExtensionRule, FormRule, HandshakeField as Field, HandshakeMessage as Message, ProtocolFault,
    VersionFault,
};
use crate::tls::limits::MAX_EXTENSIONS;
use alloc::vec::Vec;

/// Handshake message type codes.
pub(crate) mod hs_type {
    use super::Message;
    macro_rules! messages {
        ($( $(#[$doc:meta])* $constant:ident = $byte:literal => $name:ident, )+) => {
            $( $(#[$doc])* pub(crate) const $constant: u8 = $byte; )+
            impl Message {
                /// A retry uses the ServerHello type byte.
                #[deny(unreachable_patterns)]
                pub(crate) fn of(kind: u8) -> Self {
                    match kind {
                        $( $constant => Self::$name, )+
                        other => Self::Unknown(other),
                    }
                }
            }
        };
    }
    messages! {
        /// `hello_request` (RFC 5246 §7.4.1.1). TLS 1.2 only; body is empty. The
        /// server uses this to prompt a renegotiation, which the TLS 1.2 client
        /// declines.
        HELLO_REQUEST = 0 => HelloRequest,
        CLIENT_HELLO = 1 => ClientHello,
        SERVER_HELLO = 2 => ServerHello,
        NEW_SESSION_TICKET = 4 => NewSessionTicket,
        /// Never sent or accepted: early data is always declined. Known by name for the error.
        END_OF_EARLY_DATA = 5 => EndOfEarlyData,
        ENCRYPTED_EXTENSIONS = 8 => EncryptedExtensions,
        CERTIFICATE = 11 => Certificate,
        /// `server_key_exchange` (RFC 5246 §7.4.3). TLS 1.2 only.
        SERVER_KEY_EXCHANGE = 12 => ServerKeyExchange,
        /// `certificate_status` (RFC 6066 §8). TLS 1.2 only - emitted
        /// by the server immediately after `Certificate` when the client offered
        /// `status_request` and the server has an OCSP staple. Body:
        /// `CertificateStatus = { status_type u8 ‖ response<u24> }`
        /// where `status_type = 1` (ocsp) and `response` is the DER-encoded
        /// `OCSPResponse`. In TLS 1.3 the staple rides as a per-cert extension
        /// rather than as its own handshake message.
        CERTIFICATE_STATUS = 22 => CertificateStatus,
        /// `certificate_request` (RFC 8446 §4.3.2 / RFC 5246 §7.4.4). Server-emitted
        /// to demand a client certificate; client replies with `Certificate`
        /// (possibly empty) and `CertificateVerify`.
        CERTIFICATE_REQUEST = 13 => CertificateRequest,
        /// `server_hello_done` (RFC 5246 §7.4.5). TLS 1.2 only; body is empty.
        SERVER_HELLO_DONE = 14 => ServerHelloDone,
        CERTIFICATE_VERIFY = 15 => CertificateVerify,
        /// `client_key_exchange` (RFC 5246 §7.4.7). TLS 1.2 only.
        CLIENT_KEY_EXCHANGE = 16 => ClientKeyExchange,
        FINISHED = 20 => Finished,
        KEY_UPDATE = 24 => KeyUpdate,
        /// RFC 8879. Neither offered nor accepted, and known by name for the error.
        COMPRESSED_CERTIFICATE = 25 => CompressedCertificate,
    }
}

/// RFC 8446 §4.1.3 downgrade markers in the last eight bytes of ServerHello.random.
pub(crate) const DOWNGRADE_SENTINEL_TLS12: [u8; 8] = *b"DOWNGRD\x01";
pub(crate) const DOWNGRADE_SENTINEL_TLS11_OR_BELOW: [u8; 8] = *b"DOWNGRD\x00";

/// The HelloRetryRequest sentinel `ServerHello.random` (RFC 8446 §4.1.3):
/// `SHA-256("HelloRetryRequest")`. Both the client (detection) and the
/// server (emission) compare/build against this exact constant.
pub(crate) const HRR_RANDOM: ServerRandom = ServerRandom([
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
]);

/// A raw extension: its type and opaque body.
pub(crate) type RawExtension = (ExtensionType, Vec<u8>);

pub(crate) const HANDSHAKE_HEADER_LEN: usize = 4;

/// The type of a message, the length of its body, and what follows the header.
fn read_header(bytes: &[u8]) -> Option<(Message, usize, &[u8])> {
    let ([kind, length @ ..], rest) = bytes.split_first_chunk::<HANDSHAKE_HEADER_LEN>()?;
    Some((Message::of(*kind), super::u24(*length), rest))
}

/// The type of the message at the front of `bytes` and its length with the header, as soon as
/// that is there. Whether so much is accepted is for the reassembly to say.
pub(crate) fn handshake_header(bytes: &[u8]) -> Option<(Message, usize)> {
    read_header(bytes).map(|(kind, body_len, _)| (kind, HANDSHAKE_HEADER_LEN + body_len))
}

/// The type and the body of the message at the front of `bytes`. The engines have it whole from
/// the reassembly.
pub(crate) fn read_handshake(bytes: &[u8]) -> Result<(Message, &[u8]), Error> {
    read_header(bytes)
        .and_then(|(kind, len, rest)| Some((kind, rest.get(..len)?)))
        .ok_or(ProtocolFault::CutMessage.into())
}

/// RFC 8446 §4.4.1. This synthetic type never occurs on the wire.
pub(crate) fn message_hash(digest: &[u8]) -> Vec<u8> {
    encode_handshake(254, digest.len(), |body| body.extend_from_slice(digest))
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

/// What is in a Finished of TLS 1.2.
pub(crate) type VerifyData = [u8; 12];

/// The body is the verify_data itself. TLS 1.3 checks its length against
/// the negotiated hash during verification. TLS 1.2 has a fixed width.
pub(crate) struct Finished<'a>(pub(crate) &'a [u8]);

impl Finished<'_> {
    pub(crate) fn encode(&self) -> Vec<u8> {
        encode_handshake(hs_type::FINISHED, self.0.len(), |b| {
            b.extend_from_slice(self.0);
        })
    }

    pub(crate) fn decode_tls12(body: &[u8]) -> Result<&VerifyData, Error> {
        body.try_into().map_err(|_| {
            Message::Finished
                .field(Field::Body)
                .breaks(FormRule::Length)
        })
    }
}

pub(crate) struct CertificateVerify<'a> {
    pub(crate) scheme: SignatureScheme,
    pub(crate) signature: &'a [u8],
}

impl<'a> CertificateVerify<'a> {
    pub(crate) fn encode(&self) -> Vec<u8> {
        encode_handshake(hs_type::CERTIFICATE_VERIFY, 4 + self.signature.len(), |b| {
            put_u16(b, self.scheme.codepoint());
            with_len_u16(b, |s| s.extend_from_slice(self.signature));
        })
    }

    pub(crate) fn decode(body: &'a [u8]) -> Result<Self, Error> {
        const THIS: Message = Message::CertificateVerify;
        let mut c = Cursor::new(body);
        let code = c.u16(THIS.field(Field::SignatureScheme))?;
        let signature = c.vec_u16(THIS.field(Field::Signature))?;
        c.end(THIS.field(Field::Body))?;
        let scheme =
            SignatureScheme::from_codepoint(code).ok_or(ProtocolFault::UnofferedScheme(THIS))?;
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
        const THIS: Message = Message::EncryptedExtensions;
        let mut c = Cursor::new(body);
        let block = c.vec_u16(THIS.field(Field::Extensions))?;
        c.end(THIS.field(Field::Body))?;
        Ok(Self(parse_extensions(block, THIS)?))
    }
}

/// In-handshake authentication always uses an empty request context.
pub(crate) fn encode_certificate_request(extensions: &[RawExtension]) -> Vec<u8> {
    encode_handshake(hs_type::CERTIFICATE_REQUEST, 0, |b| {
        b.push(0);
        encode_extensions(b, extensions);
    })
}

/// What a TLS 1.3 client takes from a `CertificateRequest` (RFC 8446
/// §4.3.2), as parsed by [`parse_certificate_request_13`].
pub(crate) struct CertificateRequest13 {
    /// The `signature_algorithms` the client's `CertificateVerify` scheme is
    /// chosen from (§4.4.3).
    pub(crate) signature_algorithms: Vec<SignatureScheme>,
}

/// Parses a TLS 1.3 `CertificateRequest` body received during the
/// handshake (RFC 8446 §4.3.2).
///
/// `certificate_request_context` MUST be empty in handshake authentication
/// (a non-empty one belongs to post-handshake authentication, which no
/// client of this crate opts into via `post_handshake_auth`), and "the
/// signature_algorithms extension MUST be specified"; a missing list is
/// [`ExtensionRule::Missing`]. "There MUST NOT be more than one extension
/// of the same type" (§4.2): a duplicated `signature_algorithms` or
/// `compress_certificate` is [`ExtensionRule::Twice`], and an
/// extension we know that does not belong here is [`ExtensionRule::Misplaced`]. Others that ask for something
/// we do not do (`status_request`, `compress_certificate`, `oid_filters`, ...)
/// are skipped, whatever their body.
pub(crate) fn parse_certificate_request_13(body: &[u8]) -> Result<CertificateRequest13, Error> {
    const THIS: Message = Message::CertificateRequest;
    let mut c = Cursor::new(body);
    if !c.vec_u8(THIS.field(Field::RequestContext))?.is_empty() {
        return Err(ProtocolFault::RequestContext(THIS).into());
    }
    let exts = c.vec_u16(THIS.field(Field::Extensions))?;
    c.end(THIS.field(Field::Body))?;
    let mut sig_algs = None;
    for (ty, body) in crate::tls::codec::parse_extensions(exts, THIS)? {
        match ext::check_request(ty, THIS)? {
            ext::Request::Signatures => {
                sig_algs = Some(ext::parse_signature_algorithms(&body, THIS.extension(ty))?);
            }
            ext::Request::CertificateSignatures => {
                // RFC 9846 §4.5.1.2 clarifies RFC 8446 §4.4.2.3. A client
                // without a matching chain may send a fallback. We have one
                // identity, so the choice is the same whether this list (or
                // signature_algorithms in its absence) matches or not.
                // Identity construction rejects SHA-1 except on self-signed
                // certificates, which are exempt. CertificateVerify still
                // has to match signature_algorithms. Validate both lists.
                ext::parse_signature_algorithms(&body, THIS.extension(ty))?;
            }
            ext::Request::Ignore | ext::Request::EarlyData => {}
        }
    }
    let missing = ProtocolFault::Extension(
        THIS,
        ExtensionType::SIGNATURE_ALGORITHMS,
        ExtensionRule::Missing,
    );
    Ok(CertificateRequest13 {
        signature_algorithms: sig_algs.ok_or(missing)?,
    })
}

pub(super) fn encode_extensions(out: &mut Vec<u8>, extensions: &[RawExtension]) {
    assert!(
        try_extensions(out, extensions).is_ok(),
        "local extension block exceeds its wire bound"
    );
}

fn try_extensions(out: &mut Vec<u8>, extensions: &[RawExtension]) -> Result<(), Error> {
    use crate::tls::error::InternalFault as I;
    super::framed::<2, _>(
        out,
        || Error::Internal(I::ExtensionsLength),
        |b| {
            for (ty, data) in extensions {
                put_u16(b, ty.codepoint());
                super::framed::<2, _>(
                    b,
                    || Error::Internal(I::ExtensionLength),
                    |field| {
                        field.extend_from_slice(data);
                        Ok(())
                    },
                )?;
            }
            Ok(())
        },
    )
}

/// The list of extensions `bytes` of a `message`.
pub(crate) fn parse_extensions(bytes: &[u8], message: Message) -> Result<Vec<RawExtension>, Error> {
    let mut c = Cursor::entries(bytes);
    let mut out: Vec<RawExtension> = Vec::new();
    while !c.is_empty() {
        let ty = ExtensionType::from_wire(c.u16(message.field(Field::Extensions))?);
        let place = message.extension(ty);
        let data = c
            .vec_u16(place)
            .map_err(|_| place.breaks(FormRule::Short))?;
        MAX_EXTENSIONS.check_next(out.len())?;
        // RFC 8446 §4.2: every extension type may appear at most once in a
        // single handshake message. With the count capped above, this scan
        // is at most MAX_EXTENSIONS^2 comparisons - negligible.
        if out.iter().any(|(t, _)| *t == ty) {
            return Err(ProtocolFault::Extension(message, ty, ExtensionRule::Twice).into());
        }
        out.push((ty, data.to_vec()));
    }
    Ok(out)
}

/// Empty for local hellos. A server may echo only a checked peer ID.
#[derive(Clone, Default, PartialEq, Eq)]
pub(crate) struct SessionId(Vec<u8>);

impl core::ops::Deref for SessionId {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}

/// Reads a `legacy_session_id<0..32>` (RFC 8446 §4.1.2/§4.1.3, RFC 5246
/// §7.4.1.2/§7.4.1.3). The wire vector allows 255 bytes, the field 32; a
/// longer one is out of the specified range - `decode_error` (RFC 8446 §6.2)
/// - and must never be echoed back.
fn read_session_id(c: &mut Cursor<'_>, message: Message) -> Result<SessionId, Error> {
    let place = message.field(Field::SessionId);
    let sid = c.vec_u8(place)?;
    if sid.len() > crate::tls::limits::SESSION_ID_BYTES {
        return Err(place.breaks(FormRule::TooLong));
    }
    Ok(SessionId(sid.to_vec()))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ClientRandom(pub(crate) [u8; 32]);
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ServerRandom(pub(crate) [u8; 32]);

/// The randoms of both hellos, by whose they are.
#[derive(Clone, Copy)]
pub(crate) struct Randoms<'a> {
    pub(crate) client: &'a ClientRandom,
    pub(crate) server: &'a ServerRandom,
}

impl Randoms<'_> {
    /// As the hellos come, which is what a `ServerKeyExchange` is signed over (RFC 5246 section
    /// 7.4.3) and the seed of the master secret and of exporters.
    pub(crate) fn hello_order(self) -> [u8; 64] {
        let mut seed = [0; 64];
        seed[..32].copy_from_slice(&self.client.0);
        seed[32..].copy_from_slice(&self.server.0);
        seed
    }
}

fn read_random(c: &mut Cursor<'_>, message: Message) -> Result<[u8; 32], Error> {
    c.array(message.field(Field::Random))
}

/// The extensions at the end of a hello. When nothing follows the compression, there are none:
/// SSL 3.0 (and the earliest TLS 1.0 clients) predate them, and a server that has none can leave
/// out their length as well (RFC 5246 §7.4.1.3).
fn read_hello_extensions(c: &mut Cursor<'_>, message: Message) -> Result<Vec<RawExtension>, Error> {
    let extensions = if c.is_empty() {
        Vec::new()
    } else {
        parse_extensions(c.vec_u16(message.field(Field::Extensions))?, message)?
    };
    c.end(message.field(Field::Body))?;
    Ok(extensions)
}

/// A `ClientHello` handshake message.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct ClientHello {
    /// `legacy_version` from the wire (typically `0x0303`). A TLS 1.3 client's
    /// CH still carries `0x0303` here, with the *real* offered versions in
    /// `supported_versions`. We expose it so the TLS 1.2 server can reject any
    /// codepoint below 0x0303 outright (RFC 5246 §E.1: downgrade probes).
    pub(crate) legacy_version: super::VersionCode,
    pub(crate) random: ClientRandom,
    pub(crate) session_id: SessionId,
    pub(crate) cipher_suites: Vec<CipherSuite>,
    pub(crate) extensions: Vec<RawExtension>,
}

impl core::fmt::Debug for ClientHello {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ClientHello")
            .field("session_id_bytes", &self.session_id.len())
            .field("extensions", &self.extensions.len())
            .field("suites", &self.cipher_suites.len())
            .finish()
    }
}

impl ClientHello {
    fn encode_fields(&self) -> Result<Vec<u8>, Error> {
        use crate::tls::error::InternalFault as I;
        // Two u16 vectors and fixed fields together always fit u24.
        let mut result = Ok(());
        let bytes = encode_handshake(hs_type::CLIENT_HELLO, 0, |b| {
            put_u16(b, self.legacy_version.as_u16());
            b.extend_from_slice(&self.random.0);
            with_len_u8(b, |b| b.extend_from_slice(&self.session_id));
            result = super::framed::<2, _>(
                b,
                || Error::Internal(I::CipherSuitesLength),
                |b| {
                    for cs in &self.cipher_suites {
                        put_u16(b, cs.codepoint());
                    }
                    Ok(())
                },
            )
            .and_then(|()| {
                with_len_u8(b, |b| b.push(0));
                try_extensions(b, &self.extensions)
            });
        });
        result.map(|()| bytes)
    }

    /// A retry cookie comes from the peer and can overflow the extension block.
    pub(crate) fn try_encode(&self) -> Result<Vec<u8>, Error> {
        if self.session_id.len() > crate::tls::limits::SESSION_ID_BYTES {
            return Err(Error::Internal(
                crate::tls::error::InternalFault::SessionIdLength,
            ));
        }
        self.encode_fields()
    }

    pub(super) fn decode_with_compression(body: &[u8]) -> Result<(Self, &[u8]), Error> {
        const THIS: Message = Message::ClientHello;
        let suites = THIS.field(Field::CipherSuites);
        let mut c = Cursor::new(body);
        let legacy_version = super::VersionCode::from_u16(c.u16(THIS.field(Field::LegacyVersion))?);
        let random = ClientRandom(read_random(&mut c, THIS)?);
        let session_id = read_session_id(&mut c, THIS)?;
        let cs_bytes = c.vec_u16(suites)?;
        if cs_bytes.is_empty() {
            return Err(suites.breaks(FormRule::Empty));
        }
        let mut cs = Cursor::entries(cs_bytes);
        let mut cipher_suites = Vec::new();
        while !cs.is_empty() {
            cipher_suites.push(CipherSuite::from_wire(cs.u16(suites)?));
        }
        let compression = c.vec_u8(THIS.field(Field::CompressionMethods))?;
        let extensions = read_hello_extensions(&mut c, THIS)?;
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

// Malformed wire fixtures also exercise IDs beyond the protocol bound.
#[cfg(test)]
impl SessionId {
    pub(crate) fn of(bytes: impl Into<Vec<u8>>) -> Self {
        Self(bytes.into())
    }
}

/// What a server never does with a hello.
#[cfg(test)]
impl ClientHello {
    /// Fixtures may deliberately violate the session ID protocol limit.
    pub(crate) fn encode(&self) -> Vec<u8> {
        self.encode_fields().unwrap()
    }

    /// Replace the null method in an encoded ClientHello, keeping the
    /// enclosing handshake length exact even for an empty vector.
    pub(crate) fn replace_compression(message: &[u8], methods: &[u8]) -> Vec<u8> {
        let body = &message[HANDSHAKE_HEADER_LEN..];
        let suites = 2 + 32 + 1 + usize::from(body[34]);
        let len = u16::from_be_bytes([body[suites], body[suites + 1]]);
        let at = suites + 2 + usize::from(len);
        assert_eq!(&body[at..at + 2], &[1, 0]);
        encode_handshake(hs_type::CLIENT_HELLO, body.len(), |b| {
            b.extend_from_slice(&body[..at]);
            with_len_u8(b, |v| v.extend_from_slice(methods));
            b.extend_from_slice(&body[at + 2..]);
        })
    }

    pub(crate) fn decode(body: &[u8]) -> Result<Self, Error> {
        Self::decode_with_compression(body).map(|(hello, _)| hello)
    }
}

/// A `ServerHello` handshake message.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct ServerHello {
    pub(crate) random: ServerRandom,
    pub(crate) session_id: SessionId,
    pub(crate) cipher_suite: CipherSuite,
    pub(crate) extensions: Vec<RawExtension>,
}

impl core::fmt::Debug for ServerHello {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ServerHello")
            .field("session_id_bytes", &self.session_id.len())
            .field("extensions", &self.extensions.len())
            .field("suites", &self.cipher_suite)
            .finish()
    }
}

impl ServerHello {
    /// Encodes the full handshake message (type + length + body) with the TLS
    /// `legacy_version` `0x0303`.
    pub(crate) fn encode(&self) -> Vec<u8> {
        encode_handshake(hs_type::SERVER_HELLO, 0, |b| {
            put_u16(b, crate::version::ProtocolVersion::TLSv1_2.as_u16());
            b.extend_from_slice(&self.random.0);
            with_len_u8(b, |b| b.extend_from_slice(&self.session_id));
            put_u16(b, self.cipher_suite.codepoint());
            put_u8(b, 0); // legacy_compression_method
            encode_extensions(b, &self.extensions);
        })
    }

    /// Decodes a `ServerHello` from a handshake message body. RFC 8446
    /// §4.1.3 / RFC 5246 §7.4.1.3: `legacy_version` MUST be `0x0303` (TLS
    /// 1.2 wire) and `legacy_compression_method` MUST be `0`. Any other
    /// version is one that no client here offers, which RFC 5246 appendix E.1
    /// has it answer with `protocol_version`.
    pub(crate) fn decode(body: &[u8]) -> Result<Self, Error> {
        // A HelloRetryRequest has the same type and form, and only TLS 1.3 knows it by its
        // random. So what is wrong with the form is told of a ServerHello in either case.
        const THIS: Message = Message::ServerHello;
        let mut c = Cursor::new(body);
        let version = c.u16(THIS.field(Field::LegacyVersion))?;
        if version != crate::version::ProtocolVersion::TLSv1_2.as_u16() {
            return Err(VersionFault::ServerHello.into());
        }
        let random = ServerRandom(read_random(&mut c, THIS)?);
        let session_id = read_session_id(&mut c, THIS)?;
        let cipher_suite = CipherSuite::from_wire(c.u16(THIS.field(Field::CipherSuite))?);
        let compression = c.u8(THIS.field(Field::CompressionMethod))?;
        if compression != 0 {
            return Err(ProtocolFault::ServerCompression.into());
        }
        let extensions = read_hello_extensions(&mut c, THIS)?;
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
pub(crate) enum KeyUpdate {
    NotRequested,
    Requested,
}

impl KeyUpdate {
    pub(crate) const ENCODED_LEN: usize = HANDSHAKE_HEADER_LEN + 1;

    pub(crate) fn encode(&self) -> [u8; Self::ENCODED_LEN] {
        [
            hs_type::KEY_UPDATE,
            0,
            0,
            1,
            match self {
                Self::NotRequested => 0,
                Self::Requested => 1,
            },
        ]
    }

    pub(crate) fn decode(body: &[u8]) -> Result<Self, Error> {
        let place = Message::KeyUpdate.field(Field::Body);
        let mut c = Cursor::new(body);
        let request_update = match c.u8(place)? {
            0 => Self::NotRequested,
            1 => Self::Requested,
            _ => return Err(ProtocolFault::UpdateRequest.into()),
        };
        c.end(place)?;
        Ok(request_update)
    }
}

/// Checks the body of a `NewSessionTicket` (RFC 8446 §4.6.1), of which nothing
/// is kept: no session is ever resumed. The lifetime is not judged, since it
/// limits only a client that stores the ticket.
pub(crate) fn validate_new_session_ticket(body: &[u8]) -> Result<(), Error> {
    const THIS: Message = Message::NewSessionTicket;
    let mut c = Cursor::new(body);
    let _ticket_lifetime = c.u32(THIS.field(Field::TicketLifetime))?;
    let _ticket_age_add = c.u32(THIS.field(Field::TicketAgeAdd))?;
    let _ticket_nonce = c.vec_u8(THIS.field(Field::TicketNonce))?;
    let ticket = THIS.field(Field::Ticket);
    if c.vec_u16(ticket)?.is_empty() {
        return Err(ticket.breaks(FormRule::Empty));
    }
    let extensions = parse_extensions(c.vec_u16(THIS.field(Field::Extensions))?, THIS)?;
    c.end(THIS.field(Field::Body))?;
    for (ty, body) in &extensions {
        let request = ext::check_request(*ty, THIS)?;
        // `uint32 max_early_data_size` (§4.2.10).
        if matches!(request, ext::Request::EarlyData) && body.len() != 4 {
            return Err(THIS.extension(*ty).breaks(FormRule::Length));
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
        encode_handshake(hs_type::NEW_SESSION_TICKET, 0, |b| {
            b.extend_from_slice(&self.ticket_lifetime.to_be_bytes());
            b.extend_from_slice(&self.ticket_age_add.to_be_bytes());
            with_len_u8(b, |b| b.extend_from_slice(&self.ticket_nonce));
            with_len_u16(b, |b| b.extend_from_slice(&self.ticket));
            encode_extensions(b, &self.extensions);
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const THIS: Message = Message::EncryptedExtensions;

    #[test]
    fn header_length_includes_all_three_octets() {
        let header = [hs_type::CERTIFICATE, 1, 2, 3];
        for n in 0..header.len() {
            assert_eq!(handshake_header(&header[..n]), None);
        }
        let whole = (Message::Certificate, 4 + 0x010203);
        assert_eq!(handshake_header(&header), Some(whole));
        assert_eq!(
            read_handshake(&header),
            Err(ProtocolFault::CutMessage.into())
        );
    }

    #[test]
    fn unknown_signature_schemes_are_neither_offers_nor_selections() {
        let place = Message::ClientHello.extension(ExtensionType::SIGNATURE_ALGORITHMS);
        let offers = ext::parse_signature_algorithms(&[0, 4, 255, 255, 8, 4], place).unwrap();
        assert_eq!(offers, [SignatureScheme::RSA_PSS_RSAE_SHA256]);
        assert_eq!(
            CertificateVerify::decode(&[255, 255, 0, 1, 42]).err(),
            Some(ProtocolFault::UnofferedScheme(Message::CertificateVerify).into())
        );
    }

    #[test]
    fn certificate_verify_consumes_exactly_one_signature() {
        let cv = CertificateVerify {
            scheme: SignatureScheme::numbered(0x0804),
            signature: &[1, 2],
        };
        let encoded = cv.encode();
        assert_eq!(encoded, [15, 0, 0, 6, 8, 4, 0, 2, 1, 2]);
        let (_, body) = read_handshake(&encoded).unwrap();
        let decoded = CertificateVerify::decode(body).unwrap();
        assert_eq!(decoded.scheme, cv.scheme);
        assert_eq!(decoded.signature, cv.signature);
        let refusal =
            |field: Field, rule| Some(Message::CertificateVerify.field(field).breaks(rule));
        for n in 0..body.len() {
            let field = if n < 2 {
                Field::SignatureScheme
            } else {
                Field::Signature
            };
            assert_eq!(
                CertificateVerify::decode(&body[..n]).err(),
                refusal(field, FormRule::Short)
            );
        }
        assert_eq!(
            CertificateVerify::decode(&[body, &[0]].concat()).err(),
            refusal(Field::Body, FormRule::Trailing)
        );
    }

    /// RFC 5246 §7.4.1.2 and RFC 8446 §4.1.2. Check Random itself:
    /// a short read must fail before the session ID is even attempted.
    #[test]
    fn client_hello_short_random() {
        let random = Message::ClientHello.field(Field::Random);
        assert_eq!(
            read_random(&mut Cursor::new(&[7; 31]), Message::ClientHello),
            Err(random.breaks(FormRule::Short))
        );
    }

    #[test]
    fn encoding_checks_individual_extensions_before_the_list() {
        use crate::tls::error::InternalFault as I;
        let mut ch = ClientHello {
            legacy_version: crate::version::ProtocolVersion::TLSv1_2.into(),
            random: crate::tls::codec::ClientRandom([0; 32]),
            session_id: SessionId::of(alloc::vec![0;33]),
            cipher_suites: alloc::vec![CipherSuite::AES_128_GCM_SHA256;32768],
            extensions: alloc::vec![
                (ExtensionType::ALPN, alloc::vec![0;65532]),
                (ExtensionType::KEY_SHARE, alloc::vec![0;65536]),
            ],
        };
        assert_eq!(ch.try_encode(), Err(Error::Internal(I::SessionIdLength)));
        ch.session_id.0.pop();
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
            legacy_version: crate::version::ProtocolVersion::TLSv1_2.into(),
            random: crate::tls::codec::ClientRandom([0x11; 32]),
            session_id: SessionId::of(alloc::vec![0xab; 32]),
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

        let (ty, body) = read_handshake(&bytes).unwrap();
        assert_eq!(ty, Message::ClientHello);
        assert_eq!(bytes[0], hs_type::CLIENT_HELLO);
        assert_eq!(ClientHello::decode(body).unwrap(), ch);
    }

    #[test]
    fn server_hello_roundtrip() {
        let sh = ServerHello {
            random: crate::tls::codec::ServerRandom([0x22; 32]),
            session_id: SessionId::of(alloc::vec![0xcd; 32]),
            cipher_suite: CipherSuite::AES_256_GCM_SHA384,
            extensions: alloc::vec![(ExtensionType::SUPPORTED_VERSIONS, alloc::vec![0x03, 0x04])],
        };
        let bytes = sh.encode();
        let (ty, body) = read_handshake(&bytes).unwrap();
        assert_eq!(ty, Message::ServerHello);
        assert_eq!(bytes[0], hs_type::SERVER_HELLO);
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
                legacy_version: crate::version::ProtocolVersion::TLSv1_2.into(),
                random: crate::tls::codec::ClientRandom([0x11; 32]),
                session_id: SessionId::of(alloc::vec![0xab; n]),
                cipher_suites: alloc::vec![CipherSuite::AES_128_GCM_SHA256],
                extensions: alloc::vec![(
                    ExtensionType::SUPPORTED_VERSIONS,
                    alloc::vec![0x02, 0x03, 0x04]
                )],
            }
            .encode()
        };
        assert!(ClientHello::decode(&ch(32)[4..]).is_ok());
        let long = |message: Message| message.field(Field::SessionId).breaks(FormRule::TooLong);
        assert_eq!(
            ClientHello::decode(&ch(33)[4..]),
            Err(long(Message::ClientHello))
        );

        let sh = |n: usize| {
            ServerHello {
                random: crate::tls::codec::ServerRandom([0x22; 32]),
                session_id: SessionId::of(alloc::vec![0xcd; n]),
                cipher_suite: CipherSuite::AES_128_GCM_SHA256,
                extensions: alloc::vec![(
                    ExtensionType::SUPPORTED_VERSIONS,
                    alloc::vec![0x03, 0x04]
                )],
            }
            .encode()
        };
        assert!(ServerHello::decode(&sh(32)[4..]).is_ok());
        assert_eq!(
            ServerHello::decode(&sh(33)[4..]),
            Err(long(Message::ServerHello))
        );
    }

    #[test]
    fn rejects_truncated() {
        // claims 5 body bytes, has 1
        assert_eq!(
            read_handshake(&[1, 0, 0, 5, 0x03]),
            Err(ProtocolFault::CutMessage.into())
        );
    }

    /// The byte of a `KeyUpdate` is judged before what is behind it.
    #[test]
    fn a_key_update_is_one_byte_with_a_known_request() {
        for (request_update, code) in [(KeyUpdate::Requested, 1), (KeyUpdate::NotRequested, 0)] {
            let expected = encode_handshake(hs_type::KEY_UPDATE, 1, |b| b.push(code));
            assert_eq!(request_update.encode().as_slice(), expected);
        }
        let form = |rule| Err(Message::KeyUpdate.field(Field::Body).breaks(rule));
        for (body, expected) in [
            (&[1][..], Ok(KeyUpdate::Requested)),
            (&[], form(FormRule::Short)),
            (&[0, 0], form(FormRule::Trailing)),
            (&[2], Err(ProtocolFault::UpdateRequest.into())),
            (&[2, 0], Err(ProtocolFault::UpdateRequest.into())),
        ] {
            assert_eq!(KeyUpdate::decode(body), expected, "{body:?}");
        }
    }

    #[test]
    fn rejects_duplicate_extension() {
        // RFC 8446 §4.2: the same extension type twice is illegal_parameter.
        let mut bytes = Vec::new();
        for _ in 0..2 {
            bytes.extend_from_slice(&ExtensionType::KEY_SHARE.codepoint().to_be_bytes());
            bytes.extend_from_slice(&[0, 0]); // empty body
        }
        let twice = ProtocolFault::Extension(THIS, ExtensionType::KEY_SHARE, ExtensionRule::Twice);
        assert_eq!(parse_extensions(&bytes, THIS), Err(twice.into()));
    }

    #[test]
    fn extension_count_capped() {
        // Exactly MAX_EXTENSIONS distinct types decode fine. One more is over our
        // bound on the duplicate scan, which is no rule of TLS.
        let most = MAX_EXTENSIONS.max();
        let over = Err(Error::Limit(crate::tls::error::TlsLimit::Extensions));
        let encode_n = |n: usize| {
            let mut bytes = Vec::new();
            for i in 0..n {
                bytes.extend_from_slice(&u16::try_from(i).unwrap().to_be_bytes());
                bytes.extend_from_slice(&[0, 0]); // empty body
            }
            bytes
        };
        let ok = parse_extensions(&encode_n(most), THIS).unwrap();
        assert_eq!(ok.len(), most);
        assert_eq!(parse_extensions(&encode_n(most + 1), THIS), over);
        // The type and the body are read first, the count comes next, and a duplicate last.
        let mut cut = encode_n(most + 1);
        *cut.last_mut().unwrap() = 1; // a body of one byte, which is missing
        let last = ExtensionType::numbered(u16::try_from(most).unwrap());
        assert_eq!(
            parse_extensions(&cut, THIS),
            Err(THIS.extension(last).breaks(FormRule::Short))
        );
        // Not even its type is whole.
        cut.truncate(cut.len() - 3);
        let list = THIS.field(Field::Extensions);
        assert_eq!(
            parse_extensions(&cut, THIS),
            Err(list.breaks(FormRule::CutEntry))
        );
        let twice = [encode_n(most), encode_n(1)].concat();
        assert_eq!(parse_extensions(&twice, THIS), over);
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
        const TICKET: Message = Message::NewSessionTicket;
        const EARLY: ExtensionType = ExtensionType::EARLY_DATA;
        let form = |field, rule| Err(TICKET.field(field).breaks(rule));
        let length = || Err(TICKET.extension(EARLY).breaks(FormRule::Length));
        let repeated = ProtocolFault::Extension(TICKET, EARLY, ExtensionRule::Twice);
        for (message, expected) in [
            (plain.clone(), Ok(())),
            (ticket(&[1], early(&[0, 0, 0x40, 0])), Ok(())),
            (
                ticket(&[], Vec::new()),
                form(Field::Ticket, FormRule::Empty),
            ),
            (ticket(&[1], early(&[])), length()),
            (ticket(&[1], early(&[0; 5])), length()),
            (ticket(&[1], twice), Err(repeated.into())),
            (
                plain[..plain.len() - 1].to_vec(),
                form(Field::Extensions, FormRule::Short),
            ),
            (trailing, form(Field::Body, FormRule::Trailing)),
        ] {
            assert_eq!(validate_new_session_ticket(&message[4..]), expected);
        }
    }

    /// A server may put into a `CertificateRequest` and a `NewSessionTicket`
    /// what we never sent. Unknown extensions are ignored there, among them
    /// the private code point of the stapled CRL, and known ones that have no
    /// place are refused (RFC 8446 §4.2).
    #[test]
    fn requests_and_tickets_refuse_only_misplaced_extensions() {
        use ExtensionType as Ty;
        const SIGNED_CERTIFICATE_TIMESTAMP: Ty = Ty::numbered(0x0012);
        const GREASE: Ty = Ty::numbered(0x1a1a);
        let block = |extensions: &[(Ty, &[u8])]| {
            let all: Vec<_> = extensions.iter().map(|(ty, b)| (*ty, b.to_vec())).collect();
            let mut out = Vec::new();
            encode_extensions(&mut out, &all);
            out
        };
        let requested = |extra: &[(Ty, &[u8])]| {
            let mut extensions = alloc::vec![(Ty::SIGNATURE_ALGORITHMS, &[0, 2, 8, 7][..])];
            extensions.extend_from_slice(extra);
            let body = [&[0][..], &block(&extensions)].concat();
            parse_certificate_request_13(&body).map(drop)
        };
        let ticket = |extensions: &[(Ty, &[u8])]| {
            let mut body = alloc::vec![0, 0, 0, 60, 0, 0, 0, 0, 1, 7, 0, 1, 9];
            body.extend_from_slice(&block(extensions));
            validate_new_session_ticket(&body)
        };
        // Go's server asks for a staple and for timestamps like this.
        for (ty, body) in [
            (Ty::STATUS_REQUEST, &[][..]),
            (SIGNED_CERTIFICATE_TIMESTAMP, &[]),
            (Ty::COMPRESS_CERTIFICATE, &[2, 0, 1]),
            (GREASE, &[]),
            (Ty::STAPLED_CRL, &[]),
        ] {
            assert_eq!(requested(&[(ty, body)]), Ok(()), "{ty:?}");
        }
        let cert = Ty::SIGNATURE_ALGORITHMS_CERT;
        let empty = Message::CertificateRequest.extension(cert);
        assert_eq!(
            requested(&[(cert, &[0, 0])]),
            Err(empty.breaks(FormRule::Empty))
        );
        let early = (Ty::EARLY_DATA, &[0, 0, 1, 0][..]);
        assert_eq!(ticket(&[early]), Ok(()));
        let short = Message::NewSessionTicket.extension(Ty::EARLY_DATA);
        assert_eq!(
            ticket(&[(Ty::EARLY_DATA, &[0, 1, 0])]),
            Err(short.breaks(FormRule::Length))
        );
        let misplaced = |message, ty| {
            let rule = ExtensionRule::Misplaced;
            Err(ProtocolFault::Extension(message, ty, rule).into())
        };
        let in_request = |ty| misplaced(Message::CertificateRequest, ty);
        let in_ticket = |ty| misplaced(Message::NewSessionTicket, ty);
        for ty in [GREASE, Ty::STAPLED_CRL] {
            assert_eq!(ticket(&[(ty, &[])]), Ok(()), "{ty:?}");
        }
        for ty in [Ty::KEY_SHARE, Ty::SERVER_NAME, Ty::ALPN] {
            assert_eq!(requested(&[(ty, &[])]), in_request(ty));
            assert_eq!(ticket(&[(ty, &[])]), in_ticket(ty));
        }
        assert_eq!(requested(&[early]), in_request(Ty::EARLY_DATA));
        let status = ticket(&[(Ty::STATUS_REQUEST, &[])]);
        assert_eq!(status, in_ticket(Ty::STATUS_REQUEST));
        // Nor does one come twice, known or not.
        let other = Ty::numbered(0xff05);
        let twice = ExtensionRule::Twice;
        assert_eq!(
            requested(&[(other, &[]), (other, &[])]),
            Err(ProtocolFault::Extension(Message::CertificateRequest, other, twice).into())
        );
    }

    #[test]
    fn debug_omits_payloads() {
        let hello = ClientHello {
            legacy_version: crate::version::ProtocolVersion::TLSv1_2.into(),
            random: crate::tls::codec::ClientRandom([219; 32]),
            session_id: SessionId::of(alloc::vec![219;32]),
            cipher_suites: Vec::new(),
            extensions: Vec::new(),
        };
        assert!(!alloc::format!("{hello:?} {hello:#?}").contains("219"));
    }
}
