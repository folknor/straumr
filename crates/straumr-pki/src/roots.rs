//! Where roots come from. Each source loads into a [`RootCertStore`], which knows none of them.
//!
//! The installed roots have a type, `RootPlan`, since there is something to choose and to load again.
//! The compiled-in ones have nothing to choose, so they are methods of the store in `mozilla`, and
//! the union of what is enabled is one here.
use crate::RootCertStore;

mod error;
#[cfg(any(feature = "native-roots", feature = "system-trust"))]
mod installed;
#[cfg(any(feature = "native-roots", feature = "system-trust"))]
pub(crate) mod limits;
#[cfg(feature = "webpki-roots")]
mod mozilla;
mod pem;
#[cfg(test)]
mod tests;

pub use error::RootsError;
#[cfg(any(feature = "native-roots", feature = "system-trust"))]
pub use installed::{
    InstalledRootsError, InstalledRootsReason, LoadStop, NativeRoots, RootBase, RootLimit,
    RootLoadReport, RootPlan, RootRequirement, RootSetting, RootSourceIndex, SkipReason, Skipped,
};
#[cfg(feature = "webpki-roots")]
pub use mozilla::{SkippedRoot, WebpkiRoots};
pub use pem::{PemRoots, PemRootsError};

impl RootCertStore {
    /// Union of enabled sources. Feature unification may add sources.
    /// Use one source by itself for a fixed trust policy.
    ///
    /// With `native-roots` it is an error, whatever else is enabled, if the
    /// installed bundle and certificate directories give no usable root or a
    /// named one cannot be read. A resource shortage anywhere in the load
    /// also fails the union. Only Unix systems have known places for them:
    /// elsewhere, as on Windows, the feature adds nothing unless
    /// `SSL_CERT_FILE` or `SSL_CERT_DIR` names a source. A union without any
    /// root is an error too.
    ///
    /// What Windows or macOS itself trusts or distrusts does not count, for
    /// the compiled-in roots either. `SystemTrust`, with the `system-trust`
    /// feature, asks the system.
    pub fn configured() -> Result<Self, RootsError> {
        Self::configured_loader()()
    }

    /// Capture the sources of [Self::configured] now, without opening files.
    /// Each call reads those locations anew, even after a previous read failure.
    /// A failure to resolve relative paths is captured too and returned on every call.
    pub fn configured_loader() -> impl Fn() -> Result<Self, RootsError> + Send + Sync + 'static {
        #[cfg(feature = "native-roots")]
        let plan = RootPlan::from_env();
        move || {
            #[cfg(feature = "native-roots")]
            let plan = plan.as_ref().map_err(Clone::clone)?;
            #[cfg(feature = "webpki-roots")]
            #[allow(unused_mut)]
            let mut roots = Self::mozilla();
            #[cfg(not(feature = "webpki-roots"))]
            #[allow(unused_mut)]
            let mut roots = Self::new();
            #[cfg(feature = "native-roots")]
            plan.load_if_expected(&mut roots)?;
            if roots.is_empty() {
                return Err(RootsError::NoSource);
            }
            Ok(roots)
        }
    }
}
