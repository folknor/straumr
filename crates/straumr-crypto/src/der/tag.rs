/// `BOOLEAN`.
pub const BOOLEAN: u8 = 0x01;
/// `INTEGER`.
pub const INTEGER: u8 = 0x02;
/// `BIT STRING`.
pub const BIT_STRING: u8 = 0x03;
/// `OCTET STRING`.
pub const OCTET_STRING: u8 = 0x04;
/// `NULL`.
pub const NULL: u8 = 0x05;
/// `OBJECT IDENTIFIER`.
pub const OID: u8 = 0x06;
/// `UTF8String`.
pub const UTF8_STRING: u8 = 0x0c;
/// `PrintableString`.
pub const PRINTABLE_STRING: u8 = 0x13;
/// `IA5String`.
pub const IA5_STRING: u8 = 0x16;
/// `UTCTime`.
pub const UTC_TIME: u8 = 0x17;
/// `GeneralizedTime`.
pub const GENERALIZED_TIME: u8 = 0x18;
/// `SEQUENCE` (constructed).
pub const SEQUENCE: u8 = 0x30;
/// `SET` (constructed).
pub const SET: u8 = 0x31;

/// ENUMERATED.
pub const ENUMERATED: u8 = 0x0a;
/// TeletexString.
pub const TELETEX_STRING: u8 = 0x14;
/// BMPString.
pub const BMP_STRING: u8 = 0x1e;
/// UniversalString.
pub const UNIVERSAL_STRING: u8 = 0x1c;

/// A context number that fits in one identifier octet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShortTag(u8);
impl ShortTag {
    /// Checks a runtime context number.
    pub const fn new(n: u8) -> Option<Self> {
        if n < 31 { Some(Self(n)) } else { None }
    }
    /// Primitive tag.
    pub const fn primitive(self) -> u8 {
        0x80 | self.0
    }
    /// Constructed tag.
    pub const fn constructed(self) -> u8 {
        0xa0 | self.0
    }
}
/// Primitive context tag checked at compile time.
pub const fn context_primitive<const N: u8>() -> u8 {
    const { ShortTag::new(N).unwrap().primitive() }
}
/// Constructed context tag checked at compile time.
pub const fn context<const N: u8>() -> u8 {
    const { ShortTag::new(N).unwrap().constructed() }
}
