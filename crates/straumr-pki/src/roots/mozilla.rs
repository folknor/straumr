//! The compiled-in roots of Mozilla.
use crate::pki::Origin;
use crate::{CertSha256, RootCertStore, StoreError};

impl RootCertStore {
    /// The bundled Mozilla server roots alone.
    ///
    /// The bundle comes from `webpki-root-certs`, whose version is up to your lock
    /// file. A root that Mozilla trusts only for some names is trusted for those alone.
    /// A root in it that this crate cannot use is left out.
    /// [`add_webpki_roots`](Self::add_webpki_roots) says which and why. The first call
    /// here also reports how many as an event of `straumr-diagnostics`, if the
    /// application has turned that on.
    pub fn mozilla() -> Self {
        Self::bundled().0.clone()
    }

    /// Results of loading the shared Mozilla bundle, available even if the
    /// application started observing diagnostics after initialization.
    pub fn mozilla_report() -> &'static WebpkiRoots {
        &Self::bundled().1
    }

    fn bundled() -> &'static (Self, WebpkiRoots) {
        static MOZILLA: std::sync::OnceLock<(RootCertStore, WebpkiRoots)> =
            std::sync::OnceLock::new();
        Self::cached_bundle(&MOZILLA, Self::add_webpki_roots)
    }

    pub(super) fn cached_bundle(
        cache: &std::sync::OnceLock<(Self, WebpkiRoots)>,
        load: impl FnOnce(&mut Self) -> WebpkiRoots,
    ) -> &(Self, WebpkiRoots) {
        let mut initialized = false;
        let pair = cache.get_or_init(|| {
            let mut roots = Self::new();
            let report = load(&mut roots);
            initialized = true;
            (roots, report)
        });
        // Outside initialization so an application logger may request the roots.
        if initialized && !pair.1.skipped.is_empty() {
            straumr_diagnostics::report!(crate::telemetry::Event::PkiBundledRootsSkipped {
                count: pair.1.skipped.len()
            });
        }
        pair
    }

    /// Adds the bundled Mozilla server roots, and says which of them this crate
    /// cannot use and left out.
    pub fn add_webpki_roots(&mut self) -> WebpkiRoots {
        self.add_bundle(
            webpki_root_certs::TLS_SERVER_ROOT_CERTS
                .iter()
                .map(AsRef::as_ref),
        )
    }

    pub(super) fn add_bundle(
        &mut self,
        bundle: impl Iterator<Item = &'static [u8]>,
    ) -> WebpkiRoots {
        let before = self.len();
        let mut skipped = alloc::vec::Vec::new();
        for der in bundle {
            if let Err(reason) = self.admit(der, Origin::Bundle) {
                skipped.push(SkippedRoot { der, reason });
            }
        }
        WebpkiRoots {
            loaded: self.len() - before,
            skipped,
        }
    }
}

/// What [`RootCertStore::add_webpki_roots`] did.
#[derive(Clone, Debug, Default)]
#[non_exhaustive]
pub struct WebpkiRoots {
    /// Roots newly added to the store.
    pub loaded: usize,
    /// Roots of the bundle that were left out. One that was in the store already
    /// is not among them.
    pub skipped: alloc::vec::Vec<SkippedRoot>,
}

/// A root of the bundle that this crate cannot use. It prints as the SHA-256
/// fingerprint of the certificate, by which it can be looked up, and the reason.
#[derive(Clone)]
#[non_exhaustive]
pub struct SkippedRoot {
    /// The certificate as it is in the bundle.
    pub der: &'static [u8],
    pub reason: StoreError,
}

impl core::fmt::Debug for SkippedRoot {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        core::fmt::Display::fmt(self, f)
    }
}

impl core::fmt::Display for SkippedRoot {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}: {}", CertSha256::of_der(self.der), self.reason)
    }
}
