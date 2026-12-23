//! Bounded, expiring memory of unreachable proxies.
use crate::{Proxy, Route, proxy::ProxyAddress};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use straumr_http::Clock;

/// Proxies that could not be reached, and when, on the list's own clock: the
/// attempts that report and ask need not be on the same one.
pub(crate) struct DownList {
    clock: Arc<dyn Clock>,
    since: Mutex<HashMap<ProxyAddress, Instant>>,
}

impl DownList {
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self {
            clock,
            since: Mutex::default(),
        }
    }

    pub fn recovered(&self, proxy: &Proxy) {
        crate::util::lock(&self.since).remove(&proxy.address());
    }

    #[cfg(test)]
    pub fn holds(&self, proxy: &Proxy) -> bool {
        crate::util::lock(&self.since).contains_key(&proxy.address())
    }

    pub fn mark(&self, proxy: &Proxy) {
        let key = proxy.address();
        let now = self.clock.now();
        let mut down = crate::util::lock(&self.since);
        if down.len() >= crate::tuning::DOWN_CAPACITY
            && !down.contains_key(&key)
            && let Some(oldest) = down
                .iter()
                .min_by_key(|(_, at)| *at)
                .map(|(key, _)| key.clone())
        {
            down.remove(&oldest);
        }
        down.entry(key)
            .and_modify(|at| *at = (*at).max(now))
            .or_insert(now);
    }

    /// A failure must never move a proxy behind a direct route.
    pub fn order(&self, routes: &mut [Route], ttl: Duration) {
        let now = self.clock.now();
        // Clones share observations but can have different lifetimes. Expiry
        // only affects this ordering. The capacity bound evicts old entries.
        let down = crate::util::lock(&self.since);
        if down.is_empty() || ttl.is_zero() {
            return;
        }
        for proxies in routes.split_mut(|r| *r == Route::Direct) {
            proxies.sort_by_cached_key(|r| match r {
                Route::Direct => false,
                Route::Proxy(p) => down
                    .get(&p.address())
                    .is_some_and(|at| now.saturating_duration_since(*at) < ttl),
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_connectors_ttl_does_not_erase_anothers_history() {
        let down = DownList::new(Arc::new(straumr_http::SystemClock));
        let first = Proxy::parse("one").unwrap();
        down.mark(&first);
        let mut routes = [
            Route::Proxy(first.clone()),
            Route::Proxy(Proxy::parse("two").unwrap()),
        ];
        down.order(&mut routes, Duration::ZERO);
        assert_eq!(routes[0], Route::Proxy(first.clone()));
        down.order(&mut routes, Duration::MAX);
        assert_eq!(routes[1], Route::Proxy(first));
    }
}
