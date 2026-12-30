//! DER fields retain their role across borrowed and owned storage.
//! A located field alone does not imply a valid key or a usable name.
//! In particular the platform path reader must tolerate unrelated defects.
use super::{EMPTY_NAME, Error, Name};
use alloc::vec::Vec;

macro_rules! field {
    ($name:ident,$borrowed:ident,$doc:literal) => {
        #[doc=$doc]
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
        pub struct $name<T>(pub(super) T);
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
field!(
    EncodedSpki,
    SpkiRef,
    "SubjectPublicKeyInfo with the original encoding of its key."
);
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
        straumr_crypto::keys::SubjectPublicKeyInfo::from_der(der)?;
        Ok(EncodedSpki(der))
    }
    pub fn key_bits(self) -> Result<&'a [u8], Error> {
        Ok(straumr_crypto::keys::SubjectPublicKeyInfo::from_der(self.0)?.key())
    }
    pub fn fingerprint(self) -> crate::SpkiSha256 {
        self.into()
    }
}
