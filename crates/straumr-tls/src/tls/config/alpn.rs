//! The protocols that an endpoint offers or selects from (RFC 7301), and what HTTP/2 wants of TLS
//! 1.2.

use super::Http2Baseline;
use crate::tls::codec::RawExtension;
use crate::tls::codec::extension::{AlpnName, alpn_list, alpn_list_len};
use crate::tls::crypto::SupportedCipherSuite;
use crate::tls::groups::NamedGroup;
use crate::tls::limits::MAX_ALPN_BYTES;
use crate::version::ProtocolVersion;
use alloc::sync::Arc;
use alloc::vec::Vec;

/// An empty or overlong protocol name, counted from zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InvalidAlpnName {
    pub index: usize,
    pub length: usize,
}

impl core::fmt::Display for InvalidAlpnName {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "ALPN name at index {} has {} bytes, expected 1 through 255",
            self.index, self.length
        )
    }
}
impl core::error::Error for InvalidAlpnName
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for InvalidAlpnName {}

/// Why a client cannot encode this list of protocols.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum AlpnError {
    Name(InvalidAlpnName),
    TooLarge { size: usize, maximum: usize },
}
impl core::fmt::Display for AlpnError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Name(e) => e.fmt(f),
            Self::TooLarge { size, maximum } => {
                write!(f, "ALPN offer has {size} bytes, maximum {maximum}")
            }
        }
    }
}
impl core::error::Error for AlpnError
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for AlpnError {}

/// Whether each of `protocols` can be named in an ALPN extension.
fn check_names(protocols: &[Vec<u8>]) -> Result<(), InvalidAlpnName> {
    match protocols.iter().position(|name| !AlpnName::fits(name)) {
        Some(index) => Err(InvalidAlpnName {
            index,
            length: protocols[index].len(),
        }),
        None => Ok(()),
    }
}

/// Whether every hello of a client can offer `protocols` whatever else it has to say, which is
/// 49151 bytes with one for the length of each. Its extensions
/// have 16 bits for their length (RFC 8446 section 4.1.2). A cookie of the server's can be
/// among them, and the rest, with the longest name and every key share, is far below
/// 8 KiB.
fn check_offer(protocols: &[Vec<u8>]) -> Result<(), AlpnError> {
    check_names(protocols).map_err(AlpnError::Name)?;
    let size = alpn_list_len(protocols.iter().map(Vec::as_slice));
    if size > MAX_ALPN_BYTES {
        return Err(AlpnError::TooLarge {
            size,
            maximum: MAX_ALPN_BYTES,
        });
    }
    Ok(())
}

/// The protocols that a server selects from, best first, each with a name that fits. It is
/// apart from the rest, which does not depend on it, so that configurations with different
/// lists can share that.
#[derive(Clone)]
pub(crate) struct AlpnList(Arc<[Vec<u8>]>);

impl AlpnList {
    pub(super) fn new(protocols: Vec<Vec<u8>>) -> Result<Self, InvalidAlpnName> {
        check_names(&protocols)?;
        Ok(Self(protocols.into()))
    }

    pub(crate) fn as_slice(&self) -> &[Vec<u8>] {
        &self.0
    }

    /// The first that `accept` takes.
    pub(crate) fn select(&self, mut accept: impl FnMut(&[u8]) -> bool) -> Option<AlpnName> {
        let chosen = self.0.iter().find(|name| accept(name))?;
        AlpnName::checked(chosen)
    }
}

/// The ALPN protocols that a client offers, best first, checked and encoded once.
#[derive(Clone, Default)]
pub struct AlpnOffer {
    names: Arc<[Vec<u8>]>,
    encoded: Option<Arc<RawExtension>>,
}
impl AlpnOffer {
    /// Check every name and the total wire length, then encode the offer once.
    pub fn new(protocols: Vec<Vec<u8>>) -> Result<Self, AlpnError> {
        check_offer(&protocols)?;
        Ok(Self::encode(protocols))
    }
    pub(super) fn http1() -> Self {
        Self::encode(alloc::vec![crate::ALPN_HTTP_11.to_vec()])
    }
    fn encode(protocols: Vec<Vec<u8>>) -> Self {
        let encoded = (!protocols.is_empty())
            .then(|| Arc::new(alpn_list(protocols.iter().map(Vec::as_slice))));
        Self {
            names: protocols.into(),
            encoded,
        }
    }
    pub(crate) fn contains(&self, name: &AlpnName) -> bool {
        self.names.iter().any(|own| own == name.bytes())
    }
    /// Protocols in preference order.
    pub fn names(&self) -> &[Vec<u8>] {
        &self.names
    }
    pub(crate) fn extension(&self) -> Option<RawExtension> {
        self.encoded.as_deref().cloned()
    }
}

/// RFC 9113 §9.2.2 requires support for a baseline, even when
/// another suite or group wins. Server configurations do not guarantee
/// that support, so selection skips names that require it.
pub(crate) fn requires_http2_baseline(name: &[u8], version: ProtocolVersion) -> bool {
    version == ProtocolVersion::TLSv1_2 && name == crate::ALPN_H2
}

/// Check either the compiled offer or the ClientHello that was sent, once TLS 1.2 is chosen.
/// The RFC has P-256 alone, and we take P-384 in its place. X25519 is no substitute.
pub(crate) fn check_http2_baseline(
    mut groups: impl Iterator<Item = NamedGroup>,
    mut suites: impl Iterator<Item = SupportedCipherSuite>,
) -> Result<(), Http2Baseline> {
    let missing_curve = !groups.any(|g| matches!(g, NamedGroup::Secp256r1 | NamedGroup::Secp384r1));
    let baseline = SupportedCipherSuite::EcdheRsaAes128GcmSha256;
    let missing_suite = !suites.any(|s| s == baseline);
    Err(match (missing_curve, missing_suite) {
        (true, true) => Http2Baseline::Both,
        (true, false) => Http2Baseline::Curve,
        (false, true) => Http2Baseline::Suite,
        (false, false) => return Ok(()),
    })
}
