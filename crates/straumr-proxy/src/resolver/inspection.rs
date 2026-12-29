//! Inspect only the selected plan. Never format a route, callback or input value.
use super::*;
use crate::Origin;

/// A startup finding. Names are fixed by the crate. Ignored options and skipped
/// exceptions are advisory, and an invalid slot affects only targets selecting it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConfigIssue {
    InvalidVariable(ProxyVariable),
    SkippedBypass { source: &'static str, count: usize },
    SkippedSystemBypass { origin: Origin, count: usize },
    Unreadable { origin: Origin, field: &'static str },
    EmptyRoutes,
    InvalidPacLocation,
    InlineScriptTooLong,
    MissingHelperPath,
    UnsupportedDesktop,
    MissingPacEngine,
    ZeroTimeout(&'static str),
    Ignored(&'static str),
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
                    &if t.explicit {
                        "explicit"
                    } else {
                        "environment"
                    },
                )
                .field("bypass", &t.bypass)
                .field("invalid_variables", &t.invalid.len());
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

fn fields(proxies: &ManualProxies) -> impl Iterator<Item = (&'static str, &ProxySlot)> {
    RouteSlot::ALL
        .iter()
        .map(|&key| (key.field(), proxies.get(key)))
}

fn slots(d: &mut fmt::DebugStruct<'_, '_>, proxies: &ManualProxies) {
    for (name, slot) in fields(proxies) {
        match slot {
            ProxySlot::Unreadable => d.field(name, &"unreadable"),
            ProxySlot::Proxies(list) => d.field(name, &list.len()),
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
    for (field, slot) in fields(&s.proxies) {
        if matches!(slot, ProxySlot::Unreadable) {
            issues.push(ConfigIssue::Unreadable { origin, field });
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
        issues.push(ConfigIssue::Unreadable {
            origin,
            field: "pac",
        });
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
        let mut issues: Vec<_> = self
            .invalid_environment_variables()
            .map(InvalidVariable)
            .collect();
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
                match source {
                    Source::Location(url) => location(url, &mut issues),
                    Source::Text(text) => inline(text, &mut issues),
                    #[cfg(target_os = "macos")]
                    Source::Apple(_) => {}
                    Source::Detect => {}
                }
                if scripts.missing {
                    issues.push(MissingPacEngine);
                }
            }
            Kind::Table(_) => {
                if let Some(source) = o.requested_source
                    && source != SourceKind::Disabled
                {
                    issues.push(Ignored("settings"));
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
            (o.helpers.is_pinned(), helpers, "helper_environment"),
            (o.refresh.is_some(), live, "refresh"),
            (o.failure_ttl.is_some(), live, "settings_failure_ttl"),
            (o.failure.is_some(), scripts.fallback, "pac_failure"),
            (o.auto_logon.is_some(), scripts.auto_logon, "pac_auto_logon"),
            (o.lookup_timeout.is_some(), lookup, "lookup_timeout"),
        ] {
            if set && !used {
                issues.push(Ignored(name));
            }
        }
        if lookup && o.lookup_timeout().is_zero() {
            issues.push(ZeroTimeout("lookup_timeout"));
        }
        #[cfg(feature = "pac")]
        if self.0.pac_tls && !scripts.web {
            issues.push(Ignored("pac_tls"));
        }
        #[cfg(feature = "pac")]
        if let Some(tuning) = &o.pac_tuning {
            if !scripts.portable {
                issues.push(Ignored("pac_tuning"));
            } else if tuning.script.dns_timeout.is_zero() {
                issues.push(ZeroTimeout("dns_timeout"));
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
