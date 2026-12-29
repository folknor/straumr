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
                d.field("fixed_routes", &routes.len());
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
    // The portable fetcher parses a URL, then converts a local file or
    // sends a web request. Native engines decide what they can actually load.
    let valid = url::Url::parse(url).is_ok_and(|url| match url.scheme() {
        "file" => cfg!(any(windows, target_os = "macos")) || url.to_file_path().is_ok(),
        "http" | "https" => {
            #[cfg(feature = "http-connector")]
            {
                // The portable HTTP client rejects URL credentials before sending.
                (NATIVE || url.username().is_empty() && url.password().is_none())
                    && straumr_http::OriginHost::from_url(url).is_some()
            }
            #[cfg(not(feature = "http-connector"))]
            {
                url.has_host()
            }
        }
        _ => false,
    });
    if !valid {
        issues.push(ConfigIssue::InvalidPacLocation);
    }
}

const NATIVE: bool = cfg!(any(windows, target_os = "macos"));
const PORTABLE: bool = cfg!(all(feature = "pac", not(target_os = "macos")));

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
    if (s.auto_detect || matches!(s.pac, Some(PacSource::Location(_)))) && !NATIVE && !PORTABLE
        || matches!(s.pac, Some(PacSource::Text(_))) && !cfg!(target_os = "macos") && !PORTABLE
    {
        issues.push(ConfigIssue::MissingPacEngine);
    }
}

impl Selection {
    /// Whether this crate can come to ask a web server for a script. The engines of Windows
    /// and macOS do that themselves. Settings that are read again can name one any time.
    #[cfg(feature = "pac")]
    pub(super) fn fetches_scripts(&self) -> bool {
        let web = |url: &str| {
            url::Url::parse(url).is_ok_and(|url| matches!(url.scheme(), "http" | "https"))
        };
        let asked = match &self.kind {
            Kind::Fixed(_) | Kind::Table(_) | Kind::Pac(Source::Text(_)) => false,
            Kind::Pac(Source::Location(url)) => web(url),
            Kind::Pac(Source::Detect) => true,
            Kind::System(system) => system.given().is_none_or(|s| {
                s.auto_detect || matches!(&s.pac, Some(PacSource::Location(url)) if web(url))
            }),
        };
        asked && !NATIVE
    }
}

impl Resolver {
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
        let mut text = false;
        let mut named = false;
        let mut detect = false;
        match &self.0.kind {
            Kind::Fixed(routes) => {
                if routes.is_empty() {
                    issues.push(EmptyRoutes);
                }
            }
            Kind::Pac(source) => {
                if let Source::Location(url) = source {
                    location(url, &mut issues);
                }
                if !NATIVE && !PORTABLE
                    || matches!(source, Source::Text(_))
                        && !cfg!(any(target_os = "macos", feature = "pac"))
                {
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
                    text = matches!(s.pac, Some(PacSource::Text(_)));
                    named = matches!(s.pac, Some(PacSource::Location(_)));
                    detect = s.auto_detect;
                } else {
                    live = true;
                }
            }
        }
        let remote = live || named || detect;
        let portable = PORTABLE && (live || text || !cfg!(windows) && remote);
        let lookup = live || portable || NATIVE && remote || cfg!(target_os = "macos") && text;
        // The desktop is read through them, and a lease for a search of our own.
        let desktop = o.requested_source.unwrap_or(SourceKind::Desktop) == SourceKind::Desktop;
        let helpers = cfg!(all(unix, not(target_os = "macos")))
            && (live && desktop || PORTABLE && (live || detect));
        for (set, used, name) in [
            (o.helpers.is_pinned(), helpers, "helper_environment"),
            (o.refresh.is_some(), live, "refresh"),
            (o.failure_ttl.is_some(), live, "settings_failure_ttl"),
            (
                o.failure.is_some(),
                (live || named) && (NATIVE || PORTABLE),
                "pac_failure",
            ),
            (
                o.auto_logon.is_some(),
                cfg!(windows) && remote,
                "pac_auto_logon",
            ),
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
        if self.0.pac_tls && !self.0.fetches_scripts() {
            issues.push(Ignored("pac_tls"));
        }
        #[cfg(feature = "pac")]
        if let Some(tuning) = &o.pac_tuning {
            if !portable {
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
