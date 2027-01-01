//! What can be said of a connector and its routes before a dial.
use super::{Connected, ProxyConnector, choice::Mode, opening, search};
use crate::error::{ConnectError, ConnectFailure, TimeLimit};
use crate::logins::Key;
use crate::target::Target;
use std::net::SocketAddr;
use straumr_base::time::Cutoff;

impl ProxyConnector {
    /// Inspect the resolver snapshot and connector limits without I/O.
    pub fn validate(&self) -> Vec<crate::resolver::ConfigIssue> {
        self.check_timeout(self.config.resolver.validate())
    }
    /// Also check one system settings snapshot. May block and run helpers.
    pub fn validate_with_settings(
        &self,
    ) -> (
        Vec<crate::resolver::ConfigIssue>,
        crate::error::LookupResult<()>,
    ) {
        let (issues, read) = self.config.resolver.validate_with_settings();
        (self.check_timeout(issues), read)
    }
    fn check_timeout(
        &self,
        mut issues: Vec<crate::resolver::ConfigIssue>,
    ) -> Vec<crate::resolver::ConfigIssue> {
        if self.config.timeout.is_zero() {
            issues.push(crate::resolver::ConfigIssue::ZeroTimeout(
                crate::resolver::ConfigOption::Timeout,
            ));
        }
        issues
    }

    /// Fail if [`Self::connect`] would end with a login blocked by a refusal or
    /// exhausted Digest renewal. Nothing is sent to the target or its proxies. Only the
    /// routes are looked up: a proxy can also fail before its login matters. A later connection
    /// looks its route up again and checks for itself. If a `LoginProvider` logs in
    /// as somebody else there, only the proxy can say whether they are needed, and
    /// this does not fail. The connector timeout bounds discovery.
    pub async fn check(&self, target: &Target) -> Connected<()> {
        let clock = self
            .config
            .clock
            .clone()
            .unwrap_or_else(|| std::sync::Arc::clone(straumr_host::SystemClock::shared()));
        let end = Cutoff::after(clock, self.config.timeout);
        self.check_routes(target, None, Mode::Tunnel, end, TimeLimit::Connector)
            .await
    }

    pub(crate) async fn check_routes(
        &self,
        target: &Target,
        address: Option<SocketAddr>,
        mode: Mode,
        end: Cutoff,
        limit: TimeLimit,
    ) -> Connected<()> {
        let routes = self.find(target, &end, limit, None).await?;
        let asked = opening::asked(target, address).map_err(ConnectError::lookup)?;
        let (_, _, order) = self.ordered(&asked, &routes, mode, end.left());
        search::check(order, |choice, p| {
            // With no block to explain, a tunnel check need not call a
            // stateful provider that would otherwise see only the dial.
            let error = self.config.memory.logins.blocked(&Key::configured(p)?)?;
            choice.select(self, p).needs_turn().then_some(error.into())
        })
    }

    /// What is wrong with a TLS policy, as far as that shows without a target. That for
    /// proxies counts only if one with TLS is known already.
    #[cfg(feature = "http-connector")]
    pub(crate) fn check_policies(&self) -> std::result::Result<(), ConnectFailure> {
        self.config
            .origin_tls
            .check()
            .map_err(|e| ConnectFailure::OriginTlsSetup(e.into()))?;
        self.prepare()
    }
    /// Check the TLS policy for statically known HTTPS proxies before dialing.
    /// Standalone tunnels leave origin TLS to their caller. Dynamic routes are
    /// checked when selected. Unlike validation this can invoke policy callbacks.
    pub fn prepare(&self) -> std::result::Result<(), ConnectFailure> {
        if self.config.resolver.names_https_proxy() {
            self.config
                .proxy_tls
                .check()
                .map_err(|e| ConnectFailure::ProxyTlsSetup(e.into()))?;
        }
        Ok(())
    }
}
