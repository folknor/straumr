//! The options that only newer clients know.

/// A minimum-version option named in a diagnostic on shared standard error.
/// This is a hint only. A jump host or the server can supply that text.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum RejectedOption {
    /// The command sets `PermitRemoteOpen` even in isolated mode.
    PermitRemoteOpen,
    /// Commands reading configuration files also set `StdinNull`.
    StdinNull,
    /// Login diagnostics use `LogVerbose`.
    LogVerbose,
}

impl RejectedOption {
    /// Minimum OpenSSH release required by this client for the named option.
    pub fn required_version(self) -> (u8, u8) {
        match self {
            Self::PermitRemoteOpen | Self::LogVerbose => (8, 5),
            Self::StdinNull => (8, 7),
        }
    }
}

pub(crate) const TIMEOUT: &str = "ConnectTimeout";
impl RejectedOption {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::PermitRemoteOpen => "PermitRemoteOpen",
            Self::StdinNull => "StdinNull",
            Self::LogVerbose => "LogVerbose",
        }
    }
    pub(crate) fn applies(self, config: super::login::ConfigSource) -> bool {
        self != Self::StdinNull || config == super::login::ConfigSource::Files
    }
    pub(crate) fn hint(name: &str, config: super::login::ConfigSource) -> Option<Self> {
        [Self::PermitRemoteOpen, Self::StdinNull, Self::LogVerbose]
            .into_iter()
            .find(|option| option.applies(config) && same(option.name(), name))
    }
}

pub(crate) fn same(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}
