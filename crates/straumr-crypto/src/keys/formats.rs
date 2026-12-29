use crate::SecretBytes;
use crate::der::{PemBlock, PemError, PemLabel, private_candidate};
macro_rules! private_formats {
    ($($format:ident $label:ident),+) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub(crate) enum PrivateFormat { $($format,)+ }
        impl PrivateFormat {
            pub(crate) const fn label(self) -> PemLabel {
                match self { $(Self::$format => PemLabel::$label,)+ }
            }
        }
        impl PemLabel {
            fn private_format(self) -> Option<PrivateFormat> {
                match self { $(Self::$label => Some(PrivateFormat::$format),)+ _ => None }
            }
        }
    };
}
private_formats!(Pkcs8 PrivateKey, Encrypted EncryptedPrivateKey, Sec1 EcPrivateKey, Pkcs1 RsaPrivateKey);

/// A selected private key has no unguarded decoding operation.
pub(crate) struct PrivateBlock<'a> {
    block: PemBlock<'a>,
    pub(crate) format: PrivateFormat,
}

impl PrivateBlock<'_> {
    pub(crate) fn decoded_len(&self) -> Result<usize, PemError> {
        self.block.decoded_len()
    }
    pub(crate) fn decode_secret(&self) -> Result<SecretBytes, PemError> {
        self.block.decode_secret()
    }
    pub(crate) fn unwanted(&self) -> PemError {
        self.block.unwanted()
    }
}

/// Count even damaged and unknown private labels before choosing a decoder.
pub(crate) fn only_private_key(text: &str) -> Result<PrivateBlock<'_>, PemError> {
    let block = private_candidate(text)?;
    let format = block
        .known()
        .and_then(PemLabel::private_format)
        .ok_or_else(|| block.unwanted())?;
    Ok(PrivateBlock { block, format })
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::der::pem_encode;
    #[test]
    fn private_formats_have_only_guarded_decoding() {
        for format in [
            PrivateFormat::Pkcs8,
            PrivateFormat::Encrypted,
            PrivateFormat::Sec1,
            PrivateFormat::Pkcs1,
        ] {
            let text = pem_encode(format.label(), b"key");
            let block = only_private_key(&text).unwrap();
            assert_eq!(block.format, format);
            let bytes: SecretBytes = block.decode_secret().unwrap();
            assert_eq!(&bytes[..], b"key");
        }
    }
}
