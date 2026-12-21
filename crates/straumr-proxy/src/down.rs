//! Bounded, expiring memory of unreachable proxies.
use crate::{Proxy, Route, proxy::ProxyAddr};
use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};

#[derive(Default)]
pub(crate) struct DownList(Mutex<HashMap<ProxyAddr, Instant>>);

impl DownList {
    pub fn recovered(&self, proxy: &Proxy) {
        crate::util::lock(&self.0).remove(&proxy.address());
    }

    pub fn mark(&self, proxy: &Proxy, now: Instant) {
        let key = proxy.address();
        let mut down = crate::util::lock(&self.0);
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
    pub fn order(&self, routes: &mut [Route], now: Instant, ttl: Duration) {
        let mut down = crate::util::lock(&self.0);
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
