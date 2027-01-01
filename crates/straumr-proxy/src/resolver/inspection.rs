//! Inspect only the selected plan. Never format a route, callback or input value.
use super::{
    Resolver,
    issue::{ConfigIssue, ConfigOption},
    plan::{Live, Plan},
    snapshot::Snapshot,
};
use crate::error::LookupResult as Result;
use crate::pac_source::Backend;
use crate::routing::{ManualProxies, ProxySlot, RouteSlot};
use crate::system::DesktopReader;
use crate::work::Runner;
use futures_lite::future::block_on;
use std::fmt;

impl fmt::Debug for Resolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut d = f.debug_struct("Resolver");
        let options = &self.0.options;
        match &self.0.plan {
            Plan::Fixed(routes) => {
                d.field("fixed_routes", &routes.as_ref().map_or(0, Vec::len));
            }
            Plan::Pac(source) => {
                d.field("pac", source);
            }
            Plan::Table(t) => {
                d.field(
                    "source",
                    &if matches!(t.context, crate::bypass::Context::Explicit) {
                        "explicit"
                    } else {
                        "environment"
                    },
                )
                .field("bypass", &t.bypass)
                .field("invalid_variables", &self.variable_problems().count());
                slots(&mut d, &t.proxies);
            }
            Plan::System(s) => {
                let source = match self.0.plan.live() {
                    None => "Fixed",
                    Some(Live::Reader(_)) => "Reader",
                    Some(Live::Desktop(_)) => "Desktop",
                };
                d.field("source", &source).field("bypass", &s.bypass);
                if let Some(snapshot) = s.given() {
                    d.field("origin", &snapshot.settings.origin())
                        .field("stages", &snapshot.stages);
                    if let Ok(rules) = snapshot.settings.rules() {
                        d.field("system_bypass", &rules.bypass);
                        slots(&mut d, &rules.proxies);
                    }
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

fn fields<F>(proxies: &ManualProxies<F>) -> impl Iterator<Item = (RouteSlot, &ProxySlot<F>)> {
    RouteSlot::ALL.iter().map(|&key| (key, proxies.get(key)))
}

fn slots<F>(d: &mut fmt::DebugStruct<'_, '_>, proxies: &ManualProxies<F>) {
    for (name, slot) in fields(proxies) {
        match slot {
            ProxySlot::Unset => d.field(name.field(), &0),
            ProxySlot::Invalid(_) => d.field(name.field(), &"unreadable"),
            ProxySlot::Set(list) => d.field(name.field(), &list.as_slice().len()),
        };
    }
}

fn settings(snapshot: &Snapshot, issues: &mut Vec<ConfigIssue>) {
    let s = match snapshot.settings.rules() {
        Ok(s) => s,
        Err(p) => {
            issues.push(ConfigIssue::Unreadable(p));
            return;
        }
    };
    let origin = s.origin;
    for (field, slot) in fields(&s.proxies) {
        if let ProxySlot::Invalid(problem) = slot {
            issues.push(ConfigIssue::Unreadable(
                crate::routing::SystemProblem::slot(origin, field, *problem),
            ));
        }
    }
    let count = s.bypass.skipped().len();
    if count != 0 {
        issues.push(ConfigIssue::SkippedSystemBypass { origin, count });
    }
    for stage in &snapshot.stages {
        stage.inspect(issues);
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
        issues.extend(o.ignored.iter().copied().map(Ignored));
        let plan = &self.0.plan;
        match plan {
            Plan::Fixed(Err(_)) => issues.push(EmptyRoutes),
            Plan::Pac(stage) => stage.inspect(&mut issues),
            Plan::System(system) => {
                if let Some(snapshot) = system.given() {
                    settings(snapshot, &mut issues);
                }
            }
            Plan::Fixed(Ok(_)) | Plan::Table(_) => {}
        }
        let live = plan.live().is_some();
        let lookup = live || plan.runs();
        if let Some(Live::Desktop(reader)) = plan.live() {
            issues.extend(reader.issues().iter().copied().map(Desktop));
            if !DesktopReader::SUPPORTED {
                issues.push(UnsupportedDesktop);
            }
        }
        let helpers = plan.helpers();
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
                plan.uses().any(|u| u.fallback()),
                ConfigOption::PacFailure,
            ),
            (
                o.auto_logon.is_some(),
                plan.uses().any(|u| u.backend == Backend::WinHttp),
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
        if self.0.pac_tls && !plan.web() {
            issues.push(Ignored(ConfigOption::PacTls));
        }
        #[cfg(feature = "pac")]
        if let Some(tuning) = &o.pac_tuning {
            if !plan.uses().any(|u| u.backend == Backend::Portable) {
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
        if let Plan::System(system) = &self.0.plan
            && matches!(system.source, super::plan::Settings::Live { .. })
        {
            if let Err(error) = self.check_blocking() {
                return (issues, Err(error));
            }
            let _caller = match self.0.callers.enter() {
                Ok(c) => c,
                Err(e) => return (issues, Err(e)),
            };
            match block_on(self.settings_with(system, &Runner::Caller, &mut self.allowance())) {
                Ok(Some(s)) => settings(&s, &mut issues),
                Ok(None) => {}
                Err(error) => return (issues, Err(error)),
            }
        }
        (issues, Ok(()))
    }
}
