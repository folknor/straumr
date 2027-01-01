//! TLS 1.2-only handshake message structures (RFC 5246 + RFC 4492).
//!
//! These messages do not exist in TLS 1.3 (which collapsed the ECDHE
//! parameters and signature into `CertificateVerify` and dropped the
//! separate `ClientKeyExchange`/`ServerHelloDone` steps). They are kept in
//! a separate module from the TLS 1.3 codec so the two protocol paths
//! cannot accidentally cross-pollinate.

use super::{
    Cursor, Randoms,
    handshake::{encode_handshake, hs_type},
    put_u8, put_u16, with_len_u8, with_len_u16,
};
use crate::signature_registry::{SigKind, SignatureScheme};
use crate::tls::error::Error;
use crate::tls::fault::{
    FormRule, HandshakeField as Field, HandshakeMessage as Message, ProtocolFault,
};
use crate::tls::groups::Group12;
use alloc::vec::Vec;

/// `ECCurveType` for a curve given by its name (RFC 8422 §5.4).
const NAMED_CURVE: u8 = 3;

impl SigKind {
    fn certificate_type(self) -> u8 {
        match self {
            Self::Rsa => 1,
            Self::Ecdsa => 64,
        }
    }
    fn from_certificate_type(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Rsa),
            64 => Some(Self::Ecdsa),
            _ => None,
        }
    }
}

pub(crate) fn encode_certificate_status(ocsp: &[u8]) -> Vec<u8> {
    let body = super::extension::certificate_status_ocsp(ocsp);
    super::handshake::encode_handshake(hs_type::CERTIFICATE_STATUS, body.len(), |b| {
        b.extend_from_slice(&body);
    })
}

/// `ServerKeyExchange` for ECDHE cipher suites (RFC 5246 §7.4.3, RFC 4492 §5.4).
///
/// Wire form:
/// ```text
/// struct {
///     ECCurveType    curve_type;       // 0x03 = named_curve
///     NamedCurve     namedcurve;       // u16
///     opaque         point<1..2^8-1>;  // u8-length-prefixed
///     SignatureAndHashAlgorithm algorithm;     // 2 bytes (hash | sig)
///     opaque         signature<0..2^16-1>;
/// }
/// ```
///
/// The TLS 1.2 `SignatureAndHashAlgorithm` is two separate bytes (hash | sig),
/// but its on-wire layout is exactly the u16 carried by the IANA-assigned
/// `SignatureScheme` codes used in TLS 1.3 (RFC 5246 §7.4.1.4.1 - the modern
/// codepoint registry was retro-fitted onto the same two-byte slot). Encoding
/// the value as a [`SignatureScheme`] u16 round-trips losslessly.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ServerKeyExchange {
    pub(crate) group: Group12,
    pub(crate) point: Vec<u8>,
    pub(crate) scheme: SignatureScheme,
    pub(crate) signature: Vec<u8>,
}

impl ServerKeyExchange {
    /// Encodes the full handshake message (type + u24 length + body).
    pub(crate) fn encode(&self) -> Vec<u8> {
        encode_handshake(hs_type::SERVER_KEY_EXCHANGE, 0, |b| {
            write_parameters(b, self.group, &self.point);
            put_u16(b, self.scheme.codepoint());
            with_len_u16(b, |s| s.extend_from_slice(&self.signature));
        })
    }

    /// Decodes a `ServerKeyExchange` from a handshake-message body (the bytes
    /// after the 4-byte handshake header).
    pub(crate) fn decode(body: &[u8]) -> Result<Self, Error> {
        const THIS: Message = Message::ServerKeyExchange;
        let mut c = Cursor::new(body);
        let curve_type = c.u8(THIS.field(Field::CurveType))?;
        if curve_type != NAMED_CURVE {
            // Only `named_curve` is supported; `explicit_prime`/`explicit_char2`
            // were deprecated and have no modern use.
            return Err(ProtocolFault::CurveType.into());
        }
        let code = c.u16(THIS.field(Field::Group))?;
        let point = read_point(&mut c, THIS)?;
        let signature_code = c.u16(THIS.field(Field::SignatureScheme))?;
        let signature = c.vec_u16(THIS.field(Field::Signature))?.to_vec();
        c.end(THIS.field(Field::Body))?;
        Ok(ServerKeyExchange {
            group: crate::tls::groups::NamedGroup::from_codepoint(code)
                .and_then(crate::tls::groups::NamedGroup::tls12)
                .ok_or(ProtocolFault::UnofferedGroup12)?,
            point,
            scheme: SignatureScheme::from_codepoint(signature_code)
                .ok_or(ProtocolFault::UnofferedScheme(THIS))?,
            signature,
        })
    }
}

/// Builds the byte string the server signs in a TLS 1.2 ECDHE
/// `ServerKeyExchange` (RFC 5246 §7.4.3 / RFC 4492 §5.4):
///
/// ```text
///     client_random (32) ‖ server_random (32) ‖
///     curve_type (0x03) ‖ namedcurve (u16) ‖
///     point<1..2^8-1>
/// ```
///
/// This is exposed because the message lives in the codec but the
/// `client_random` / `server_random` come from the connection state.
pub(crate) fn signed_message(randoms: Randoms<'_>, group: Group12, point: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + 32 + 1 + 2 + 1 + point.len());
    out.extend_from_slice(&randoms.hello_order());
    write_parameters(&mut out, group, point);
    out
}

fn write_parameters(out: &mut Vec<u8>, group: Group12, point: &[u8]) {
    put_u8(out, NAMED_CURVE);
    put_u16(out, group.name().codepoint());
    with_len_u8(out, |p| p.extend_from_slice(point));
}

/// `opaque point <1..2^8-1>` (RFC 8422 section 5.4). Whether it is any good is up to the
/// key exchange, which knows the group.
fn read_point(c: &mut Cursor<'_>, message: Message) -> Result<Vec<u8>, Error> {
    let place = message.field(Field::KeyShare);
    match c.vec_u8(place)? {
        [] => Err(place.breaks(FormRule::Empty)),
        point => Ok(point.to_vec()),
    }
}

/// `ClientKeyExchange` for ECDHE cipher suites (RFC 4492 §5.7).
///
/// Wire form is just the client's ephemeral EC point inside a `u8`-length
/// prefix.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ClientKeyExchange {
    pub(crate) point: Vec<u8>,
}

impl ClientKeyExchange {
    /// Encodes the full handshake message (type + u24 length + body).
    pub(crate) fn encode(&self) -> Vec<u8> {
        encode_handshake(hs_type::CLIENT_KEY_EXCHANGE, 0, |b| {
            with_len_u8(b, |p| p.extend_from_slice(&self.point));
        })
    }

    /// Decodes a `ClientKeyExchange` from a handshake-message body.
    pub(crate) fn decode(body: &[u8]) -> Result<Self, Error> {
        const THIS: Message = Message::ClientKeyExchange;
        let mut c = Cursor::new(body);
        let point = read_point(&mut c, THIS)?;
        c.end(THIS.field(Field::Body))?;
        Ok(ClientKeyExchange { point })
    }
}

/// `CertificateRequest` for TLS 1.2 (RFC 5246 §7.4.4). This wire format is
/// distinct from TLS 1.3's `CertificateRequest` (RFC 8446 §4.3.2), which
/// carries extensions instead.
///
/// Wire form:
/// ```text
/// struct {
///     ClientCertificateType certificate_types<1..2^8-1>;
///     SignatureAndHashAlgorithm supported_signature_algorithms<2..2^16-2>;
///     DistinguishedName certificate_authorities<0..2^16-1>;
/// }
/// opaque DistinguishedName<1..2^16-1>;
/// ```
///
/// Each `DistinguishedName` is a u16-length-prefixed opaque DER blob.
///
/// Standard certificate type codes (RFC 5246 §7.4.4):
/// - 1 = rsa_sign
/// - 64 = ecdsa_sign
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CertificateRequest12 {
    pub(crate) cert_types: Vec<SigKind>,
    pub(crate) sig_schemes: Vec<SignatureScheme>,
    pub(crate) cas: Vec<Vec<u8>>,
}

impl CertificateRequest12 {
    /// Encodes the full handshake message (type + u24 length + body).
    pub(crate) fn encode(&self) -> Vec<u8> {
        encode_handshake(hs_type::CERTIFICATE_REQUEST, 0, |b| {
            with_len_u8(b, |t| {
                t.extend(self.cert_types.iter().map(|k| k.certificate_type()));
            });
            with_len_u16(b, |s| {
                for sch in &self.sig_schemes {
                    put_u16(s, sch.codepoint());
                }
            });
            with_len_u16(b, |cas| {
                for ca in &self.cas {
                    with_len_u16(cas, |d| d.extend_from_slice(ca));
                }
            });
        })
    }

    /// Decodes a `CertificateRequest12` from a handshake-message body.
    pub(crate) fn decode(body: &[u8]) -> Result<Self, Error> {
        const THIS: Message = Message::CertificateRequest;
        let types = THIS.field(Field::CertificateTypes);
        let schemes = THIS.field(Field::SignatureSchemes);
        let authorities = THIS.field(Field::Authorities);
        let mut c = Cursor::new(body);
        let cert_types = c.vec_u8(types)?;
        let sig_bytes = c.vec_u16(schemes)?;
        // RFC 5246 §7.4.4, with erratum 2865: at least one of each, and two bytes
        // for every SignatureAndHashAlgorithm.
        if cert_types.is_empty() {
            return Err(types.breaks(FormRule::Empty));
        }
        if sig_bytes.is_empty() {
            return Err(schemes.breaks(FormRule::Empty));
        }
        let mut sig_cur = Cursor::entries(sig_bytes);
        let mut sig_schemes = Vec::with_capacity(sig_bytes.len() / 2);
        while !sig_cur.is_empty() {
            if let Some(scheme) = SignatureScheme::from_codepoint(sig_cur.u16(schemes)?) {
                sig_schemes.push(scheme);
            }
        }

        let mut ca_cur = Cursor::entries(c.vec_u16(authorities)?);
        let mut cas = Vec::new();
        while !ca_cur.is_empty() {
            let ca = ca_cur.vec_u16(authorities)?;
            if ca.is_empty() {
                return Err(authorities.breaks(FormRule::EmptyEntry));
            }
            cas.push(ca.to_vec());
        }

        c.end(THIS.field(Field::Body))?;
        Ok(CertificateRequest12 {
            cert_types: cert_types
                .iter()
                .copied()
                .filter_map(SigKind::from_certificate_type)
                .collect(),
            sig_schemes,
            cas,
        })
    }
}

/// `ServerHelloDone` (RFC 5246 §7.4.5). Empty body; signals that the server is
/// done with its half of the key-exchange phase. TLS 1.2 only.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub(crate) struct ServerHelloDone;

impl ServerHelloDone {
    /// Encodes the 4-byte handshake header (type = 14, length = 0).
    pub(crate) fn encode(&self) -> Vec<u8> {
        encode_handshake(hs_type::SERVER_HELLO_DONE, 0, |_| {})
    }

    /// Decodes a `ServerHelloDone` body - must be empty.
    pub(crate) fn decode(body: &[u8]) -> Result<Self, Error> {
        empty(Message::ServerHelloDone, body)?;
        Ok(ServerHelloDone)
    }
}

pub(crate) fn empty(message: Message, body: &[u8]) -> Result<(), Error> {
    if !body.is_empty() {
        return Err(message.field(Field::Body).breaks(FormRule::NotEmpty));
    }
    Ok(())
}

/// `HelloRequest` (RFC 5246 §7.4.1.1). Empty body. Our server never sends it.
/// The encoder lets tests play a server that does.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub(crate) struct HelloRequest;

#[cfg(test)]
impl HelloRequest {
    /// Encodes the 4-byte handshake header (type = 0, length = 0).
    pub(crate) fn encode(&self) -> Vec<u8> {
        encode_handshake(hs_type::HELLO_REQUEST, 0, |_| {})
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::codec::read_handshake;

    /// Helper: encode `m`, parse its handshake header via `read_handshake`,
    /// and return the body bytes (so each test can re-decode them).
    fn parse_one(bytes: &[u8], expected_ty: u8) -> Vec<u8> {
        let (ty, body) = read_handshake(bytes).unwrap();
        assert_eq!(bytes[0], expected_ty);
        assert_eq!(ty, Message::of(expected_ty));
        body.to_vec()
    }

    #[test]
    fn finished_encodes_the_verify_data_length() {
        let mut expected = alloc::vec![20, 0, 0, 12];
        expected.extend_from_slice(&[0xab; 12]);
        assert_eq!(crate::tls::codec::Finished(&[0xab; 12]).encode(), expected);
    }

    #[test]
    fn server_key_exchange_roundtrip() {
        let ske = ServerKeyExchange {
            group: crate::tls::groups::NamedGroup::Secp256r1.tls12().unwrap(),
            point: alloc::vec![0x04; 65], // uncompressed P-256 point shape
            scheme: SignatureScheme::ECDSA_SECP256R1_SHA256,
            signature: alloc::vec![0xab; 72],
        };
        let bytes = ske.encode();
        let body = parse_one(&bytes, hs_type::SERVER_KEY_EXCHANGE);
        assert_eq!(ServerKeyExchange::decode(&body).unwrap(), ske);
    }

    #[test]
    fn server_key_exchange_truncated() {
        // body says curve_type=0x03 then a NamedGroup but no point/sig left.
        let body = [0x03u8, 0x00, 0x17];
        let point = Message::ServerKeyExchange.field(Field::KeyShare);
        assert_eq!(
            ServerKeyExchange::decode(&body),
            Err(point.breaks(FormRule::Short))
        );
    }

    #[test]
    fn server_key_exchange_rejects_explicit_curve() {
        // curve_type = 0x01 (explicit_prime) - must be rejected.
        let body = [
            0x01u8, // explicit_prime
            0x00, 0x17, // would-be NamedGroup
        ];
        assert_eq!(
            ServerKeyExchange::decode(&body),
            Err(ProtocolFault::CurveType.into())
        );
    }

    #[test]
    fn client_key_exchange_roundtrip() {
        let cke = ClientKeyExchange {
            point: alloc::vec![0x04; 65],
        };
        let bytes = cke.encode();
        let body = parse_one(&bytes, hs_type::CLIENT_KEY_EXCHANGE);
        assert_eq!(ClientKeyExchange::decode(&body).unwrap(), cke);
    }

    #[test]
    fn client_key_exchange_truncated() {
        // Body claims a 65-byte point but only one byte follows the prefix.
        let body = [65u8, 0x04];
        let point = Message::ClientKeyExchange.field(Field::KeyShare);
        assert_eq!(
            ClientKeyExchange::decode(&body),
            Err(point.breaks(FormRule::Short))
        );
    }

    #[test]
    fn unknown_certificate_types_and_schemes_do_not_authorize_a_signature() {
        let request = CertificateRequest12::decode(&[1, 255, 0, 2, 255, 255, 0, 0]).unwrap();
        assert!(request.cert_types.is_empty());
        assert!(request.sig_schemes.is_empty());
        let request =
            CertificateRequest12::decode(&[2, 255, 1, 0, 4, 255, 255, 8, 4, 0, 0]).unwrap();
        assert_eq!(request.cert_types, [SigKind::Rsa]);
        assert_eq!(request.sig_schemes, [SignatureScheme::RSA_PSS_RSAE_SHA256]);
    }

    #[test]
    fn certificate_request_12_roundtrip() {
        let cr = CertificateRequest12 {
            cert_types: alloc::vec![SigKind::Rsa, SigKind::Ecdsa], // rsa_sign, ecdsa_sign
            sig_schemes: alloc::vec![
                SignatureScheme::ECDSA_SECP384R1_SHA384,
                SignatureScheme::ECDSA_SECP256R1_SHA256,
                SignatureScheme::RSA_PSS_RSAE_SHA256,
            ],
            cas: alloc::vec![alloc::vec![0xdeu8; 16], alloc::vec![0xadu8; 8],],
        };
        let bytes = cr.encode();
        let body = parse_one(&bytes, hs_type::CERTIFICATE_REQUEST);
        assert_eq!(CertificateRequest12::decode(&body).unwrap(), cr);
    }

    #[test]
    fn certificate_request_12_empty_cas() {
        // Real-world servers often send an empty CA list.
        let cr = CertificateRequest12 {
            cert_types: alloc::vec![SigKind::Rsa, SigKind::Ecdsa],
            sig_schemes: alloc::vec![SignatureScheme::ECDSA_SECP256R1_SHA256],
            cas: Vec::new(),
        };
        let bytes = cr.encode();
        let body = parse_one(&bytes, hs_type::CERTIFICATE_REQUEST);
        assert_eq!(CertificateRequest12::decode(&body).unwrap(), cr);
    }

    fn form(field: Field, rule: FormRule) -> Result<CertificateRequest12, Error> {
        Err(Message::CertificateRequest.field(field).breaks(rule))
    }

    #[test]
    fn certificate_request_12_truncated() {
        for (body, field) in [
            // cert_types list claims 3 bytes but only 1 follows.
            (&[3u8, 0x01][..], Field::CertificateTypes),
            // No types, and schemes that are not there. Both are read before either is judged.
            (&[0, 0, 2, 4], Field::SignatureSchemes),
        ] {
            assert_eq!(
                CertificateRequest12::decode(body),
                form(field, FormRule::Short)
            );
        }
    }

    /// Only the list of authorities may be empty.
    #[test]
    fn certificate_request_12_has_no_empty_vectors() {
        let whole = CertificateRequest12 {
            cert_types: alloc::vec![SigKind::Rsa],
            sig_schemes: alloc::vec![SignatureScheme::ECDSA_SECP256R1_SHA256],
            cas: alloc::vec![alloc::vec![0x30, 0]],
        };
        for (change, fault) in [
            ((|_| ()) as fn(&mut CertificateRequest12), None),
            (|cr| cr.cas.clear(), None),
            (
                |cr| cr.cert_types.clear(),
                Some((Field::CertificateTypes, FormRule::Empty)),
            ),
            (
                |cr| cr.sig_schemes.clear(),
                Some((Field::SignatureSchemes, FormRule::Empty)),
            ),
            (
                |cr| cr.cas.push(Vec::new()),
                Some((Field::Authorities, FormRule::EmptyEntry)),
            ),
        ] {
            let mut cr = whole.clone();
            change(&mut cr);
            let body = parse_one(&cr.encode(), hs_type::CERTIFICATE_REQUEST);
            let expected = fault.map_or(Ok(cr), |(field, rule)| form(field, rule));
            assert_eq!(CertificateRequest12::decode(&body), expected);
        }
    }

    #[test]
    fn certificate_request_12_odd_sig_list() {
        // cert_types = [1], then sig_schemes list is 3 bytes (not a multiple
        // of 2) - must be rejected.
        let body = [
            1u8, 0x01, // cert_types: [1]
            0x00, 0x03, // sig_schemes outer length = 3
            0x04, 0x03, 0x05, // dangling odd byte
            0x00, 0x00, // empty CA list
        ];
        assert_eq!(
            CertificateRequest12::decode(&body),
            form(Field::SignatureSchemes, FormRule::CutEntry)
        );
    }

    #[test]
    fn server_hello_done_roundtrip() {
        let bytes = ServerHelloDone.encode();
        assert_eq!(bytes, alloc::vec![hs_type::SERVER_HELLO_DONE, 0, 0, 0]);
        let body = parse_one(&bytes, hs_type::SERVER_HELLO_DONE);
        assert_eq!(ServerHelloDone::decode(&body).unwrap(), ServerHelloDone);
    }

    #[test]
    fn server_hello_done_rejects_nonempty_body() {
        let body = Message::ServerHelloDone.field(Field::Body);
        assert_eq!(
            ServerHelloDone::decode(&[0x00]),
            Err(body.breaks(FormRule::NotEmpty))
        );
    }

    #[test]
    fn hello_request_encode() {
        let place = Message::HelloRequest.field(Field::Body);
        assert_eq!(
            empty(Message::HelloRequest, &[1]),
            Err(place.breaks(FormRule::NotEmpty))
        );
        let bytes = HelloRequest.encode();
        assert_eq!(bytes, alloc::vec![hs_type::HELLO_REQUEST, 0, 0, 0]);
    }

    #[test]
    fn signed_message_layout() {
        for (group, length) in [
            (
                crate::tls::groups::NamedGroup::Secp256r1.tls12().unwrap(),
                65,
            ),
            (
                crate::tls::groups::NamedGroup::Secp384r1.tls12().unwrap(),
                97,
            ),
            (crate::tls::groups::NamedGroup::X25519.tls12().unwrap(), 32),
        ] {
            let exchange = ServerKeyExchange {
                group,
                point: alloc::vec![4; length],
                scheme: SignatureScheme::ECDSA_SECP384R1_SHA384,
                signature: alloc::vec![2; 72],
            };
            let signed = signed_message(
                Randoms {
                    client: &crate::tls::codec::ClientRandom([11; 32]),
                    server: &crate::tls::codec::ServerRandom([22; 32]),
                },
                group,
                &exchange.point,
            );
            let body = parse_one(&exchange.encode(), hs_type::SERVER_KEY_EXCHANGE);
            assert_eq!(&signed[64..], &body[..4 + length]);
        }
        let cr = [0x11u8; 32];
        let sr = [0x22u8; 32];
        let point = [0x04u8, 0xaa, 0xbb, 0xcc];
        let m = signed_message(
            Randoms {
                client: &crate::tls::codec::ClientRandom(cr),
                server: &crate::tls::codec::ServerRandom(sr),
            },
            crate::tls::groups::NamedGroup::Secp256r1.tls12().unwrap(),
            &point,
        );

        let mut expected = Vec::new();
        expected.extend_from_slice(&cr);
        expected.extend_from_slice(&sr);
        expected.push(0x03); // curve_type
        expected.extend_from_slice(
            &crate::tls::groups::NamedGroup::Secp256r1
                .codepoint()
                .to_be_bytes(),
        );
        expected.push(u8::try_from(point.len()).unwrap());
        expected.extend_from_slice(&point);

        assert_eq!(m, expected);
    }

    /// RFC 8422 section 5.4: `opaque point <1..2^8-1>`. One that is cut off cannot be read
    /// either. What is in it is the business of the key exchange.
    #[test]
    fn an_empty_or_cut_point_is_no_message() {
        for (point, expected) in [
            (&[0][..], Err(FormRule::Empty)),
            (&[2, 4], Err(FormRule::Short)),
            (&[1, 4], Ok(alloc::vec![4])),
        ] {
            let client = ClientKeyExchange::decode(point).map(|cke| cke.point);
            let place = Message::ClientKeyExchange.field(Field::KeyShare);
            assert_eq!(client, expected.clone().map_err(|rule| place.breaks(rule)));
            // With the rest of the message behind it, of which a cut point takes its bytes. It is
            // the signature that is short then.
            let server = [&[3, 0, 29], point, &[8, 4, 0, 1, 0]].concat();
            let server = ServerKeyExchange::decode(&server).map(|ske| ske.point);
            let field = match expected {
                Err(FormRule::Short) => Field::Signature,
                _ => Field::KeyShare,
            };
            let place = Message::ServerKeyExchange.field(field);
            assert_eq!(server, expected.map_err(|rule| place.breaks(rule)));
        }
        let point = Message::ServerKeyExchange.field(Field::KeyShare);
        assert_eq!(
            ServerKeyExchange::decode(&[3, 0, 29, 2, 4]),
            Err(point.breaks(FormRule::Short))
        );
    }

    #[test]
    fn ec_point_formats_roundtrip() {
        use crate::tls::codec::extension::{check_ec_point_formats, ec_point_formats};
        let (_, body) = ec_point_formats();
        // u8-length(1) || uncompressed(0).
        assert_eq!(body, alloc::vec![1u8, 0u8]);
        assert_eq!(check_ec_point_formats(&body, Message::ServerHello), Ok(()));
    }

    #[test]
    fn ec_point_formats_rejects_length_mismatch() {
        use crate::tls::codec::{ExtensionType, extension::check_ec_point_formats};
        // claims length=1 but two payload bytes follow. That the uncompressed format is not among
        // them comes second.
        let formats = Message::ServerHello.extension(ExtensionType::EC_POINT_FORMATS);
        assert_eq!(
            check_ec_point_formats(&[1u8, 1u8, 2u8], Message::ServerHello),
            Err(formats.breaks(FormRule::Trailing))
        );
    }
}
