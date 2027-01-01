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

/// One tag octet accepted by the short-form DER reader. This checks framing
/// only. The writer of the contents is responsible for their value grammar.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tag(u8);

impl Tag {
    pub const fn new(value: u8) -> Option<Self> {
        if value & 0x1f == 0x1f || matches!(value, 0 | 0x20 | 15 | 0x2f) {
            None
        } else {
            Some(Self(value))
        }
    }
    pub const fn fixed<const VALUE: u8>() -> Self {
        const { Self::new(VALUE).unwrap() }
    }
    pub(crate) const fn byte(self) -> u8 {
        self.0
    }
}

/// A string encoded from UTF-8 bytes or an ASCII subset.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TextTag(pub(super) Tag);
impl TextTag {
    pub const fn new(value: u8) -> Option<Self> {
        match value {
            UTF8_STRING | PRINTABLE_STRING | IA5_STRING | UTC_TIME | GENERALIZED_TIME => {
                Some(Self(Tag(value)))
            }
            _ => None,
        }
    }
    pub const fn fixed<const VALUE: u8>() -> Self {
        const { Self::new(VALUE).unwrap() }
    }
}

/// INTEGER or a primitive context-specific implicit tag.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IntegerTag(pub(super) Tag);
impl IntegerTag {
    pub const INTEGER: Self = Self(Tag(INTEGER));
    pub const fn implicit<const N: u8>() -> Self {
        Self(Tag(context_primitive::<N>()))
    }
}

impl Tag {
    pub const fn context<const N: u8>() -> Self {
        Self(context::<N>())
    }
    pub const fn primitive<const N: u8>() -> Self {
        Self(context_primitive::<N>())
    }
}

impl Tag {
    pub const GENERALIZED_TIME: Self = Self::fixed::<{ GENERALIZED_TIME }>();
    pub const BIT_STRING: Self = Self::fixed::<{ BIT_STRING }>();
    pub const BOOLEAN: Self = Self::fixed::<{ BOOLEAN }>();
    pub const ENUMERATED: Self = Self::fixed::<{ ENUMERATED }>();
    pub const INTEGER: Self = Self::fixed::<{ INTEGER }>();
    pub const NULL: Self = Self::fixed::<{ NULL }>();
    pub const OCTET_STRING: Self = Self::fixed::<{ OCTET_STRING }>();
    pub const OID: Self = Self::fixed::<{ OID }>();
    pub const SEQUENCE: Self = Self::fixed::<{ SEQUENCE }>();
    pub const SET: Self = Self::fixed::<{ SET }>();
    pub const UTC_TIME: Self = Self::fixed::<{ UTC_TIME }>();
    pub const UTF8_STRING: Self = Self::fixed::<{ UTF8_STRING }>();
}

impl TextTag {
    pub const GENERALIZED_TIME: Self = Self::fixed::<{ GENERALIZED_TIME }>();
    pub const IA5_STRING: Self = Self::fixed::<{ IA5_STRING }>();
    pub const UTC_TIME: Self = Self::fixed::<{ UTC_TIME }>();
    pub const UTF8_STRING: Self = Self::fixed::<{ UTF8_STRING }>();
}
