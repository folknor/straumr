//! TLS wire identifiers. Connections accept only TLS 1.2 and TLS 1.3.

/// A TLS protocol version, as carried on the wire (a `u16`).
/// Peer extensions can name legacy and unknown versions. Policies reject
/// those values explicitly so a mixed list cannot silently lose entries.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum ProtocolVersion {
    /// SSL 3.0 (0x0300).
    SSLv3,
    /// TLS 1.0 (0x0301).
    TLSv1_0,
    /// TLS 1.1 (0x0302).
    TLSv1_1,
    /// TLS 1.2 (0x0303).
    TLSv1_2,
    /// TLS 1.3 (0x0304).
    TLSv1_3,
    /// An unrecognized version code.
    Unknown(u16),
}

impl ProtocolVersion {
    /// The 16-bit wire encoding.
    pub fn as_u16(self) -> u16 {
        match self {
            ProtocolVersion::SSLv3 => 0x0300,
            ProtocolVersion::TLSv1_0 => 0x0301,
            ProtocolVersion::TLSv1_1 => 0x0302,
            ProtocolVersion::TLSv1_2 => 0x0303,
            ProtocolVersion::TLSv1_3 => 0x0304,
            ProtocolVersion::Unknown(v) => v,
        }
    }

    /// Decodes a 16-bit version code.
    pub fn from_u16(v: u16) -> Self {
        match v {
            0x0300 => ProtocolVersion::SSLv3,
            0x0301 => ProtocolVersion::TLSv1_0,
            0x0302 => ProtocolVersion::TLSv1_1,
            0x0303 => ProtocolVersion::TLSv1_2,
            0x0304 => ProtocolVersion::TLSv1_3,
            other => ProtocolVersion::Unknown(other),
        }
    }
}

/// A TLS record content type (the first byte of a record).
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub(crate) enum ContentType {
    /// `change_cipher_spec` (20) - ignored in TLS 1.3 (middlebox compat).
    ChangeCipherSpec,
    /// `alert` (21).
    Alert,
    /// `handshake` (22).
    Handshake,
    /// `application_data` (23) - also the outer type of all encrypted records.
    ApplicationData,
    /// An unrecognized content type.
    Unknown(u8),
}

impl ContentType {
    /// The 8-bit wire encoding.
    pub(crate) fn as_u8(self) -> u8 {
        match self {
            ContentType::ChangeCipherSpec => 20,
            ContentType::Alert => 21,
            ContentType::Handshake => 22,
            ContentType::ApplicationData => 23,
            ContentType::Unknown(v) => v,
        }
    }

    /// Decodes an 8-bit content type.
    pub(crate) fn from_u8(v: u8) -> Self {
        match v {
            20 => ContentType::ChangeCipherSpec,
            21 => ContentType::Alert,
            22 => ContentType::Handshake,
            23 => ContentType::ApplicationData,
            other => ContentType::Unknown(other),
        }
    }
}
