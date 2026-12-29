//! Inspect only the selected plan. Never format a route, callback or input value.
use super::*;
use crate::Origin;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigOption {
    Settings,
    Environment,
    Refresh,
    SettingsFailureTtl,
    PacFailure,
    PacAutoLogon,
    LookupTimeout,
    HelperEnvironment,
    PacTls,
    PacTuning,
    DnsTimeout,
    Timeout,
}

/// A startup finding. Names are fixed by the crate. Ignored options and skipped
/// exceptions are advisory, and an invalid slot affects only targets selecting it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConfigIssue {
    InvalidVariable(crate::VariableProblem),
    SkippedBypass {
        source: ProxyBypassList,
        count: usize,
    },
    SkippedSystemBypass {
        origin: Origin,
        count: usize,
    },
    Unreadable(crate::SystemProblem),
    EmptyRoutes,
    InvalidPacLocation,
    InlineScriptTooLong,
    MissingHelperPath,
    UnsupportedDesktop,
    Desktop(crate::DesktopIssue),
    MissingPacEngine,
    ZeroTimeout(ConfigOption),
    Ignored(ConfigOption),
    ShadowedLogins(usize),
}

impl fmt::Debug for Options {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut d = f.debug_struct("Options");
        d.field("requested_source", &self.requested_source)
            .field("custom_clock", &self.clock.is_some())
            .field("lookup_timeout", &self.lookup_timeout())
            .field("refresh", &self.refresh())
            .field("settings_failure_ttl", &self.failure_ttl())
            .field("pac_failure", &self.failure.unwrap_or_default())
            .field("pac_auto_logon", &self.auto_logon.unwrap_or_default())
            .field("helper_environment", &self.helpers.is_pinned())
            .field("logins", &self.logins.len())
            .field("shadowed_logins", &self.logins.duplicates);
        #[cfg(feature = "pac")]
        d.field("pac_tuning", &self.pac_tuning.clone().unwrap_or_default());
        d.finish()
    }
}

impl fmt::Debug for ResolverBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolverBuilder")
            .field("custom_environment", &self.environment.is_some())
            .field("source", &self.source.kind())
            .field("requested", &self.options)
            .finish()
    }
}

impl fmt::Debug for Resolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut d = f.debug_struct("Resolver");
        let options = &self.0.options;
        match &self.0.kind {
            Kind::Fixed(routes) => {
                d.field("fixed_routes", &routes.as_ref().map_or(0, Vec::len));
            }
            Kind::Pac(source) => {
                d.field("pac", source);
            }
            Kind::Table(t) => {
                d.field(
                    "source",
                    &if t.origin == TableOrigin::Explicit {
                        "explicit"
                    } else {
                        "environment"
                    },
                )
                .field("bypass", &t.bypass)
                .field("invalid_variables", &self.variable_problems().count());
                slots(&mut d, &t.proxies);
            }
            Kind::System(s) => {
                d.field(
                    "source",
                    &options.requested_source.unwrap_or(SourceKind::Desktop),
                )
                .field("bypass", &s.bypass);
                if let Some(given) = s.given() {
                    d.field("origin", &given.origin)
                        .field("auto_detect", &given.auto_detect)
                        .field("pac", &given.pac)
                        .field("system_bypass", &given.bypass);
                    slots(&mut d, &given.proxies);
                }
            }
        }
        #[cfg(feature = "pac")]
        d.field("custom_pac_tls", &self.0.pac_tls);
        d.field("options", options)
            .field("issues", &self.validate())
            .finish()
    }
}

fn fields(proxies: &ManualProxies) -> impl Iterator<Item = (RouteSlot, &ProxySlot)> {
    RouteSlot::ALL.iter().map(|&key| (key, proxies.get(key)))
}

fn slots(d: &mut fmt::DebugStruct<'_, '_>, proxies: &ManualProxies) {
    for (name, slot) in fields(proxies) {
        match slot {
            ProxySlot::Unset => d.field(name.field(), &0),
            ProxySlot::Invalid(_) => d.field(name.field(), &"unreadable"),
            ProxySlot::Set(list) => d.field(name.field(), &list.as_slice().len()),
        };
    }
}

fn location(url: &str, issues: &mut Vec<ConfigIssue>) {
    if crate::pac::location(url, ScriptKind::Location.backend()).is_none() {
        issues.push(ConfigIssue::InvalidPacLocation);
    }
}
fn inline(text: &str, issues: &mut Vec<ConfigIssue>) {
    if ScriptKind::Text.backend() == Backend::Portable && !crate::pac::inline_fits(text) {
        issues.push(ConfigIssue::InlineScriptTooLong);
    }
}

fn settings(s: &SystemSettings, issues: &mut Vec<ConfigIssue>) {
    let origin = s.origin;
    if let Some(cause) = s.source_problem {
        issues.push(ConfigIssue::Unreadable(crate::SystemProblem {
            origin,
            field: crate::SettingField::Source,
            cause,
            index: None,
        }));
    }
    for (field, slot) in fields(&s.proxies) {
        if let ProxySlot::Invalid(problem) = slot {
            issues.push(ConfigIssue::Unreadable(crate::SystemProblem::slot(
                origin, field, *problem,
            )));
        }
    }
    let count = s.bypass.skipped().len();
    if count != 0 {
        issues.push(ConfigIssue::SkippedSystemBypass { origin, count });
    }
    if let Some(PacSource::Location(url)) = &s.pac {
        location(url, issues);
    }
    if matches!(s.pac, Some(PacSource::Unreadable)) {
        issues.push(ConfigIssue::Unreadable(crate::SystemProblem::new(
            origin,
            crate::SettingField::Pac,
        )));
    }
    if let Some(PacSource::Text(text)) = &s.pac {
        inline(text, issues);
    }
    if Scripts::settings(s).missing {
        issues.push(ConfigIssue::MissingPacEngine);
    }
}

impl Resolver {
    /// Require a clean static inspection, including advisory findings.
    /// Without this check invalid slots remain errors only for targets that select them.
    /// A live settings source is never sampled here.
    pub fn checked(self) -> std::result::Result<Self, Vec<ConfigIssue>> {
        let issues = self.validate();
        if issues.is_empty() {
            Ok(self)
        } else {
            Err(issues)
        }
    }

    /// Inspect the snapshot without reading settings, executing PAC or opening sockets.
    /// Zero cache lifetimes disable reuse and are valid. A dynamic source may
    /// supply different settings on each refresh.
    pub fn validate(&self) -> Vec<ConfigIssue> {
        use ConfigIssue::*;
        let mut issues: Vec<_> = self.variable_problems().map(InvalidVariable).collect();
        if let Some(source) = self.skipped_bypass_source() {
            issues.push(SkippedBypass {
                source,
                count: self.skipped_bypass_entries().len(),
            });
        }
        let o = &self.0.options;
        if o.logins.duplicates != 0 {
            issues.push(ShadowedLogins(o.logins.duplicates));
        }
        let mut live = false;
        let scripts = &self.0.scripts;
        match &self.0.kind {
            Kind::Fixed(routes) => {
                if routes.is_err() {
                    issues.push(EmptyRoutes);
                }
            }
            Kind::Pac(source) => {
                if o.requested_source.is_some() {
                    issues.push(Ignored(ConfigOption::Settings));
                }
                if o.custom_environment {
                    issues.push(Ignored(ConfigOption::Environment));
                }
                match source {
                    Named::Location(None) => issues.push(InvalidPacLocation),
                    Named::Text(None) => issues.push(InlineScriptTooLong),
                    Named::Location(Some(_)) | Named::Text(Some(_)) => {}
                }
                if scripts.missing {
                    issues.push(MissingPacEngine);
                }
            }
            Kind::Table(_) => {
                if let Some(source) = o.requested_source
                    && source != SourceKind::Disabled
                {
                    issues.push(Ignored(ConfigOption::Settings));
                }
            }
            Kind::System(system) => {
                if let Some(s) = system.given() {
                    settings(s, &mut issues);
                } else {
                    live = true;
                }
            }
        }
        let lookup = live || scripts.runs;
        // The desktop is read through them, and a lease for a search of our own.
        issues.extend(o.desktop_issues.iter().copied().map(Desktop));
        let desktop = o.requested_source.unwrap_or(SourceKind::Desktop) == SourceKind::Desktop;
        if cfg!(not(any(unix, windows))) && live && desktop {
            issues.push(UnsupportedDesktop);
        }
        let helpers =
            cfg!(all(unix, not(target_os = "macos"))) && (live && desktop || scripts.helpers);
        if helpers && o.helpers.unavailable() {
            issues.push(MissingHelperPath);
        }
        for (set, used, name) in [
            (
                o.helpers.is_pinned(),
                helpers,
                ConfigOption::HelperEnvironment,
            ),
            (o.refresh.is_some(), live, ConfigOption::Refresh),
            (
                o.failure_ttl.is_some(),
                live,
                ConfigOption::SettingsFailureTtl,
            ),
            (
                o.failure.is_some(),
                scripts.fallback,
                ConfigOption::PacFailure,
            ),
            (
                o.auto_logon.is_some(),
                scripts.auto_logon,
                ConfigOption::PacAutoLogon,
            ),
            (
                o.lookup_timeout.is_some(),
                lookup,
                ConfigOption::LookupTimeout,
            ),
        ] {
            if set && !used {
                issues.push(Ignored(name));
            }
        }
        if lookup && o.lookup_timeout().is_zero() {
            issues.push(ZeroTimeout(ConfigOption::LookupTimeout));
        }
        #[cfg(feature = "pac")]
        if self.0.pac_tls && !scripts.web {
            issues.push(Ignored(ConfigOption::PacTls));
        }
        #[cfg(feature = "pac")]
        if let Some(tuning) = &o.pac_tuning {
            if !scripts.portable {
                issues.push(Ignored(ConfigOption::PacTuning));
            } else if tuning.script.dns_timeout.is_zero() {
                issues.push(ZeroTimeout(ConfigOption::DnsTimeout));
            }
        }
        issues
    }

    /// Also inspect one settings snapshot using the shared cache. This may
    /// run desktop helpers or the supplied reader and block on other readers.
    /// It never fetches a script or inspects a shadowed source.
    /// The second result preserves the error from this read, alongside all static issues.
    pub fn validate_with_settings(&self) -> (Vec<ConfigIssue>, Result<()>) {
        let mut issues = self.validate();
        if matches!(&self.0.kind,Kind::System(s) if s.given().is_none()) {
            match self.settings() {
                Ok(Some(s)) => settings(&s, &mut issues),
                Ok(None) => {}
                Err(error) => return (issues, Err(error)),
            }
        }
        (issues, Ok(()))
    }
}
