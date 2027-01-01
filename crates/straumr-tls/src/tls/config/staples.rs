//! Whether what a server staples fits the message that it travels in.

use super::ConfigError;
use crate::tls::codec::extension::{certificate_status_len, leaf_staples_len};

/// In the extensions of the leaf, whose length has 16 bits (RFC 8446 section 4.4.2).
pub(crate) fn check_staples(ocsp: Option<&[u8]>, crl: Option<&[u8]>) -> Result<(), ConfigError> {
    let size = leaf_staples_len(ocsp, crl);
    let maximum = usize::from(u16::MAX);
    if size > maximum {
        return Err(ConfigError::StaplesTooLarge { size, maximum });
    }
    Ok(())
}

/// The same for TLS 1.2, which has a message for an OCSP response, and 24 bits for the length of
/// that.
pub(crate) fn check_status(ocsp: &[u8]) -> Result<(), ConfigError> {
    let size = certificate_status_len(ocsp);
    let maximum = (1 << 24) - 1;
    if size > maximum {
        return Err(ConfigError::StatusTooLarge { size, maximum });
    }
    Ok(())
}
