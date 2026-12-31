//! The TLS 1.2 master secret.

#[cfg(test)]
use straumr_crypto::ct::ConstantTimeEq;

/// TLS 1.2 master material, wiped on drop. Finished, exporters and key setup
/// borrow it.
#[derive(Clone, Debug)]
pub(crate) struct MasterSecret(straumr_base::wipe::Zeroizing<[u8; 48]>);

impl From<[u8; 48]> for MasterSecret {
    fn from(bytes: [u8; 48]) -> Self {
        Self(bytes.into())
    }
}
impl MasterSecret {
    pub(crate) fn derive(fill: impl FnOnce(&mut [u8; 48])) -> Self {
        let mut secret = Self::from([0; 48]);
        fill(&mut secret.0);
        secret
    }

    pub(crate) fn bytes(&self) -> &[u8; 48] {
        &self.0
    }
}
#[cfg(test)]
impl PartialEq for MasterSecret {
    fn eq(&self, other: &Self) -> bool {
        self.bytes().ct_eq(other.bytes()).declassify()
    }
}
