//! `keyUsage` (RFC 5280 §4.2.1.3), and which keys must not have a usage.
use super::{Extension, Kind};
use crate::x509::{Error, Fault};
use alloc::vec::Vec;
use straumr_crypto::der::{OidBuf, Reader, encode_tlv, tag};
use straumr_crypto::keys::AnyPublicKey;

macro_rules! key_usage_bits {
    ($($name:ident = $index:literal),+ $(,)?) => {
        /// A named X.509 key usage, in BIT STRING order.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum KeyUsageBit {
            $(#[doc = concat!("BIT STRING bit ", stringify!($index), ".")]
            $name = $index,)+
        }

        impl KeyUsageBits {
            const DEFINED: u16 = 0 $(| Self::from_bit(KeyUsageBit::$name).0)+;
            pub(in crate::x509) const fn width() -> usize { (u16::BITS - Self::DEFINED.leading_zeros()).div_ceil(8) as usize }
        }
    };
}

key_usage_bits! {
    DigitalSignature = 0,
    NonRepudiation = 1,
    KeyEncipherment = 2,
    DataEncipherment = 3,
    KeyAgreement = 4,
    KeyCertSign = 5,
    CrlSign = 6,
    EncipherOnly = 7,
    DecipherOnly = 8,
}

/// The presence and contents of an X.509 keyUsage extension.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum KeyUsage {
    /// The certificate carries no keyUsage restriction.
    #[default]
    Absent,
    /// The certificate declares these usages.
    Present(KeyUsageBits),
}

impl KeyUsage {
    /// Whether the extension allows this usage.
    pub fn permits(self, bit: KeyUsageBit) -> bool {
        matches!(self, Self::Absent) || self.is_set(bit)
    }

    /// Whether the certificate explicitly asserts this usage.
    pub fn is_set(self, bit: KeyUsageBit) -> bool {
        matches!(self, Self::Present(bits) if bits.contains(KeyUsageBits::from_bit(bit)))
    }

    /// A usage that is asserted here and that a key of this kind must not have.
    /// RFC 9881 §5 has such a rule for ML-DSA. A present KeyUsage already has at
    /// least one known bit by construction in the DER reader. Role checks still
    /// apply separately.
    pub(crate) fn forbidden_for(self, key: &AnyPublicKey) -> Option<KeyUsageBit> {
        usage_rules(key)
            .iter()
            .copied()
            .find(|&bit| self.is_set(bit))
    }
}

/// Keys with forbidden bits require readable usage to enforce the restriction.
pub(crate) fn usage_rules(key: &AnyPublicKey) -> &'static [KeyUsageBit] {
    use KeyUsageBit::*;
    match key {
        AnyPublicKey::MlDsa(_) => &[
            KeyEncipherment,
            DataEncipherment,
            KeyAgreement,
            EncipherOnly,
            DecipherOnly,
        ],
        AnyPublicKey::Rsa(_)
        | AnyPublicKey::RsaPss(..)
        | AnyPublicKey::Ecdsa(_)
        | AnyPublicKey::X25519(_) => &[],
    }
}

/// A set of X.509 key usages. The first BIT STRING octet occupies the
/// low byte of the mask, and the second octet occupies the high byte.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KeyUsageBits(pub(super) u16);

impl KeyUsageBits {
    /// `digitalSignature` (BIT STRING bit 0).
    pub const DIGITAL_SIGNATURE: Self = Self::from_bit(KeyUsageBit::DigitalSignature);
    /// `nonRepudiation` (BIT STRING bit 1) - sometimes called
    /// `contentCommitment` in newer profiles.
    pub const NON_REPUDIATION: Self = Self::from_bit(KeyUsageBit::NonRepudiation);
    /// `keyEncipherment` (BIT STRING bit 2).
    pub const KEY_ENCIPHERMENT: Self = Self::from_bit(KeyUsageBit::KeyEncipherment);
    /// `dataEncipherment` (BIT STRING bit 3).
    pub const DATA_ENCIPHERMENT: Self = Self::from_bit(KeyUsageBit::DataEncipherment);
    /// `keyAgreement` (BIT STRING bit 4).
    pub const KEY_AGREEMENT: Self = Self::from_bit(KeyUsageBit::KeyAgreement);
    /// `keyCertSign` (BIT STRING bit 5).
    pub const KEY_CERT_SIGN: Self = Self::from_bit(KeyUsageBit::KeyCertSign);
    /// `cRLSign` (BIT STRING bit 6).
    pub const CRL_SIGN: Self = Self::from_bit(KeyUsageBit::CrlSign);
    /// `encipherOnly` (BIT STRING bit 7).
    pub const ENCIPHER_ONLY: Self = Self::from_bit(KeyUsageBit::EncipherOnly);
    /// `decipherOnly` (BIT STRING bit 8, second byte).
    pub const DECIPHER_ONLY: Self = Self::from_bit(KeyUsageBit::DecipherOnly);

    const fn from_bit(bit: KeyUsageBit) -> Self {
        let index = bit as u16;
        Self(0x80 >> (index % 8) << (8 * (index / 8)))
    }

    /// An empty bit-mask.
    pub fn empty() -> Self {
        Self(0)
    }

    /// `true` if every bit in `other` is set in `self`.
    pub fn contains(&self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// Set every bit from `other` in `self`.
    pub fn insert(&mut self, other: Self) {
        self.0 |= other.0;
    }

    /// `true` if no bits are set.
    pub fn is_empty(&self) -> bool {
        self.0 == 0
    }

    /// The BIT STRING that ends with the last bit that is set.
    pub(super) fn to_der(self) -> Vec<u8> {
        let [first, second] = self.0.to_le_bytes();
        let last = if second == 0 { first } else { second };
        let unused = u8::try_from(last.trailing_zeros()).expect("an octet has eight bits");
        let value = [unused, first, second];
        let len = if second == 0 { 2 } else { 3 };
        encode_tlv(tag::BIT_STRING, &value[..len])
    }
}

pub(crate) fn parse_key_usage(value: &[u8]) -> Result<KeyUsage, Error> {
    // Parse the BIT STRING manually so we accept non-zero unused-
    // bits prefixes (the `Reader::read_bit_string` helper only
    // handles `unused_bits == 0`, which is fine for SPKI keys but
    // not for `keyUsage`).
    let mut r = Reader::new(value);
    let raw = r.read_tlv(tag::BIT_STRING)?;
    let refuse = |fault| Err(Error::Malformed(fault));
    if !straumr_crypto::der::is_canonical_bit_string(raw) {
        return refuse(Fault::KeyUsageBits);
    }
    let unused = raw[0];
    let bytes = &raw[1..];
    // DER §11.2.2 (named bit list): trailing zero bits are
    // removed, so the final content octet is never 0x00 and
    // `KeyUsage` (nine named bits) never needs more than two
    // octets. Anything longer either carries bits RFC 5280 does
    // not define or pads with zero octets a strict decoder
    // would not emit - reject both rather than silently ignore
    // the extra octets.
    if bytes.len() > KeyUsageBits::width() {
        return refuse(Fault::KeyUsageLength);
    }
    let Some(last) = bytes.last() else {
        return refuse(Fault::KeyUsageEmpty);
    };
    // Equality with the trailing-zero count also checks that all unused bits are zero.
    if last.trailing_zeros() != u32::from(unused) {
        return refuse(Fault::KeyUsagePadding);
    }
    let mask = u16::from_le_bytes([bytes[0], bytes.get(1).copied().unwrap_or_default()]);
    if mask & !KeyUsageBits::DEFINED != 0 {
        return refuse(Fault::KeyUsageUndefined);
    }
    // No trailing bytes after the BIT STRING inside extnValue.
    r.finish()?;

    Ok(KeyUsage::Present(KeyUsageBits(mask)))
}

impl core::ops::BitOr for KeyUsageBits {
    type Output = Self;
    fn bitor(self, rhs: Self) -> Self {
        Self(self.0 | rhs.0)
    }
}

impl core::ops::BitOrAssign for KeyUsageBits {
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

/// `keyUsage` (RFC 5280 §4.2.1.3). Always critical per the RFC's SHOULD.
///
/// The BIT STRING value carries the minimal trailing-zero-trimmed wire form
/// described in DER §11.2.2: bits beyond the last 1 are dropped, the
/// unused-bits prefix is updated accordingly.
///
/// # Errors
///
/// At least one usage must be set.
pub fn key_usage(bits: KeyUsageBits) -> Result<Extension, Error> {
    if bits.is_empty() {
        return Err(Error::Malformed(Fault::KeyUsageEmpty));
    }
    Ok(Extension {
        oid: OidBuf::from_static(Kind::Usage.oid()),
        critical: Kind::Usage.write_critical(),
        value: bits.to_der(),
    })
}
