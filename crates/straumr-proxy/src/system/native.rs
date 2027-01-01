//! The settings where the system itself has them, and not a desktop.
use super::SystemSettings;
use crate::error::LookupResult as Result;
use straumr_base::time::Cutoff;

/// Each read asks the system anew, whatever the environment says.
pub(crate) struct DesktopReader;
impl DesktopReader {
    pub(crate) const SUPPORTED: bool = cfg!(any(windows, unix));

    pub(crate) fn new(
        environment: crate::environment::EnvironmentSnapshot,
        helpers: crate::helpers::HelperEnvironment,
    ) -> Self {
        drop((environment, helpers));
        Self
    }
    pub(super) fn standalone() -> Self {
        Self
    }
    pub(crate) fn issues(&self) -> &[crate::error::DesktopIssue] {
        &[]
    }
    pub(crate) fn read(&self, end: &Cutoff) -> Result<Option<SystemSettings>> {
        #[cfg(windows)]
        {
            super::native_read(
                end,
                crate::error::LookupError::WinHttpSettings,
                super::windows::read,
            )
        }
        #[cfg(target_os = "macos")]
        {
            super::native_read(end, crate::error::LookupError::MacOsSettings, || {
                super::macos::read().map(|values| super::macos::settings(&values))
            })
        }
        #[cfg(not(any(windows, unix)))]
        {
            let _ = end;
            Ok(None)
        }
    }
}
