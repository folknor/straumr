//! What of a cause may be printed. An error made by somebody else can quote a
//! URL, a header or a credential, and `Debug` ends up in panic messages of
//! people who never saw them.
use std::error::Error as StdError;
use straumr_base::Known;

/// The errors of this crate and of those below it, for [`Shown`](straumr_base::Shown).
///
/// Our own error passes on what a connector has vouched for with `ConnectError::with_plain_source`.
/// That of straumr-proxy, for one, names the proxies that it has tried.
pub(crate) fn known<'a>(error: &'a (dyn StdError + 'static)) -> Option<Known<'a>> {
    straumr_dial::known(error).or_else(|| {
        straumr_base::plain!(error;
            crate::body::Missed,
            crate::body::Panicked,
            crate::body::ImpossibleCount,
            crate::InvalidSetting,
            crate::BodyMismatch,
            crate::DecodeError,crate::TextError,
            crate::InvalidJson,
            crate::ResumeError,
            crate::error::InvariantSite,
            crate::Error,
            crate::BuildError,crate::AdmissionRule,crate::ContextError,
        )
    })
}
