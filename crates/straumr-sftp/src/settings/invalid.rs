//! Which setting cannot be used, and why.
use std::fmt;

/// The setting that an [`InvalidConfig`] is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Setting {
    /// The monotonic session clock.
    Clock,
    /// A session timeout.
    Timeout,
}

impl fmt::Display for Setting {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Clock => "the session clock",
            Self::Timeout => "the timeout",
        })
    }
}

/// The rule that a setting broke.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SettingFault {
    /// A blocking call would prevent this clock from advancing.
    BlockingClock,
    /// No Tokio runtime was available.
    Runtime,
    /// The number is zero or beyond its limit.
    OutOfRange,
}

impl fmt::Display for SettingFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Runtime => "needs a Tokio runtime",
            Self::BlockingClock => "requires a running executor",
            Self::OutOfRange => "is out of range",
        })
    }
}
#[derive(Clone, Debug)]
/// A rejected session setting.
pub struct InvalidConfig {
    setting: Setting,
    fault: SettingFault,
}

impl InvalidConfig {
    pub(crate) fn new(setting: Setting, fault: SettingFault) -> Self {
        Self { setting, fault }
    }
    /// The setting.
    pub fn setting(&self) -> Setting {
        self.setting
    }

    /// The violated rule.
    pub fn fault(&self) -> SettingFault {
        self.fault
    }
}

impl fmt::Display for InvalidConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if matches!(self.setting, Setting::Timeout) && self.fault == SettingFault::OutOfRange {
            return write!(
                f,
                "{} must be positive and at most {:?}",
                self.setting,
                crate::limits::MAX_TIMEOUT
            );
        }
        write!(f, "{} {}", self.setting, self.fault)
    }
}

impl std::error::Error for InvalidConfig
where
    Self: Send + Sync + 'static,
{
    straumr_base::quotes_nobody!();
}
impl straumr_base::QuotesNobody for InvalidConfig {}
