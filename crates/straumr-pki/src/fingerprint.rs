//! The digests that certificates and keys are known by.

/// A text that is no fingerprint: one has exactly 64 hexadecimal digits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct InvalidFingerprint;

impl core::fmt::Display for InvalidFingerprint {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("a SHA-256 fingerprint is 64 hexadecimal digits")
    }
}

impl core::error::Error for InvalidFingerprint
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for InvalidFingerprint {}

macro_rules! fingerprint {
    ($name:ident, $description:literal) => {
        #[doc = $description]
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name([u8; 32]);
        impl $name {
            /// The digest in network byte order.
            pub fn as_bytes(&self) -> &[u8; 32] {
                &self.0
            }
        }

        impl core::borrow::Borrow<[u8; 32]> for $name {
            fn borrow(&self) -> &[u8; 32] {
                self.as_bytes()
            }
        }
        impl core::fmt::Display for $name {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                for byte in self.0 {
                    write!(f, "{byte:02x}")?;
                }
                Ok(())
            }
        }

        impl core::str::FromStr for $name {
            type Err = InvalidFingerprint;

            fn from_str(text: &str) -> Result<Self, Self::Err> {
                let mut bytes = [0; 32];
                let digits: &[u8; 64] =
                    text.as_bytes().try_into().map_err(|_| InvalidFingerprint)?;
                let digit = |c: u8| {
                    let value = char::from(c).to_digit(16).ok_or(InvalidFingerprint)?;
                    u8::try_from(value).map_err(|_| InvalidFingerprint)
                };
                for (byte, [high, low]) in bytes.iter_mut().zip(digits.as_chunks::<2>().0) {
                    *byte = digit(*high)? << 4 | digit(*low)?;
                }
                Ok(Self(bytes))
            }
        }
    };
}

fingerprint!(
    CertSha256,
    "SHA-256 of a DER certificate, written as 64 hex digits."
);
fingerprint!(
    SpkiSha256,
    "SHA-256 of DER SubjectPublicKeyInfo, written as 64 hex digits."
);

/// Legacy certificate thumbprint for JWT x5t. Never used as a trust anchor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CertSha1([u8; 20]);
impl From<&crate::x509::Certificate> for CertSha1 {
    fn from(cert: &crate::x509::Certificate) -> Self {
        Self(straumr_crypto::hash::sha1(cert.to_der()))
    }
}
impl CertSha1 {
    pub fn as_bytes(&self) -> &[u8; 20] {
        &self.0
    }
}

impl CertSha256 {
    /// Includes unparseable certificates received or refused at ingress.
    pub fn of_der(der: &[u8]) -> Self {
        Self(straumr_crypto::hash::sha256(der))
    }
}
impl From<crate::x509::SpkiRef<'_>> for SpkiSha256 {
    fn from(spki: crate::x509::SpkiRef<'_>) -> Self {
        Self(straumr_crypto::hash::sha256(spki.as_bytes()))
    }
}
impl SpkiSha256 {
    pub(crate) fn compressed(key: &straumr_crypto::ec::EcPublicKey) -> Self {
        Self(straumr_crypto::hash::sha256(&key.compressed_spki_der()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(test)]
    #[test]
    fn fingerprint_hex() {
        use alloc::string::ToString;
        let hex = "aB".repeat(32);
        assert_eq!(hex.parse::<CertSha256>(), Ok(CertSha256([0xab; 32])));
        assert_eq!(SpkiSha256([0xab; 32]).to_string(), hex.to_lowercase());
        assert!(hex[..62].parse::<CertSha256>().is_err());
        assert_eq!(
            "gg".repeat(32).parse::<SpkiSha256>(),
            Err(InvalidFingerprint)
        );
    }
}
