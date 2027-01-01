//! DER fields retain their role across borrowed and owned storage.
//! A located field alone does not imply a valid key or a usable name.
//! In particular the platform path reader must tolerate unrelated defects.
use super::{EMPTY_NAME, Error, Name};
use alloc::vec::Vec;

macro_rules! field {
    ($name:ident,$borrowed:ident,$doc:literal) => {
        #[doc=$doc]
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
        pub struct $name<T>(pub(crate) T);
        pub type $borrowed<'a> = $name<&'a [u8]>;
        impl<'a> $name<&'a [u8]> {
            pub fn as_bytes(self) -> &'a [u8] {
                self.0
            }
            pub(crate) fn owned(self) -> $name<Vec<u8>> {
                $name(self.0.to_vec())
            }
        }
        impl $name<Vec<u8>> {
            pub(crate) fn borrow(&self) -> $borrowed<'_> {
                $name(&self.0)
            }
        }
    };
}
field!(EncodedName, NameRef, "An encoded X.509 Name.");
/// A framed SubjectPublicKeyInfo, including the position of its key bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct EncodedSpki<T> {
    der: T,
    start: usize,
}
pub type SpkiRef<'a> = EncodedSpki<&'a [u8]>;

impl EncodedSpki<Vec<u8>> {
    pub(crate) fn borrow(&self) -> SpkiRef<'_> {
        EncodedSpki {
            der: &self.der,
            start: self.start,
        }
    }
}

impl<'a> NameRef<'a> {
    pub fn from_der(der: &'a [u8]) -> Result<Self, Error> {
        Name::from_der(der)?;
        Ok(EncodedName(der))
    }
    pub fn is_empty(self) -> bool {
        self.0 == EMPTY_NAME
    }
}
impl Name {
    pub fn encoded(&self) -> NameRef<'_> {
        EncodedName(self.to_der())
    }
}
impl<'a> SpkiRef<'a> {
    pub fn from_der(der: &'a [u8]) -> Result<Self, Error> {
        let bits = straumr_crypto::keys::SubjectPublicKeyInfo::from_der(der)?.key();
        Ok(Self::framed(der, bits.len()))
    }
    pub(super) fn framed(der: &'a [u8], length: usize) -> Self {
        Self {
            der,
            start: der.len() - length,
        }
    }
    pub fn as_bytes(self) -> &'a [u8] {
        self.der
    }
    pub(crate) fn owned(self) -> EncodedSpki<Vec<u8>> {
        EncodedSpki {
            der: self.der.to_vec(),
            start: self.start,
        }
    }
    pub fn key_bits(self) -> &'a [u8] {
        &self.der[self.start..]
    }
    pub fn fingerprint(self) -> crate::fingerprint::SpkiSha256 {
        self.into()
    }
}
