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
        down.insert(key, now);
    }

    /// A failure must never move a proxy behind a direct route.
    pub fn order(&self, routes: &mut [Route], ttl: Duration) {
        let now = self.clock.now();
        let mut down = crate::util::lock(&self.since);
        down.retain(|_, at| now.saturating_duration_since(*at) < ttl);
        if !down.is_empty() {
            for proxies in routes.split_mut(|r| *r == Route::Direct) {
                proxies.sort_by_cached_key(
                    |r| matches!(r,Route::Proxy(p) if down.contains_key(&p.address())),
                );
            }
        }
    }
}
