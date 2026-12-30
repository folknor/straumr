//! Bounded path memory. The pool lock orders updates, eviction and forgetting.
use super::*;
/// The way that the connector has found for a path. It holds for later requests until it was not
/// used for as long as an idle connection stays. While they come, and any connection goes that
/// way, the connector is not asked again.
///
/// An entry that is of no more use stays for its number, until its place is needed.
pub(super) struct Known {
    pub(super) route: WeakRouteId,
    /// Of the question that this is the answer to, in the order of the pool. The answer to an
    /// earlier one can come later, and does not replace this.
    pub(super) lookup: Stamp,
    /// The last use in the same order, which holds across runtimes, and on the clock of its own.
    used: Stamp,
    at: straumr_time::Reading,
    /// Which clock that was. That of a runtime goes when no request, dial or connection has it
    /// any more, and the next one cannot be compared with it. No connection was left then
    /// either, so nothing is lost if the connector is asked again.
    base: straumr_time::TimeBase,
}
pub(super) type PathKey = (session::HomeId, Arc<str>);

/// A question to the connector, whose answer can be told to the pool.
pub(in crate::client) struct Asked {
    pub(super) origin: url::Origin,
    pub(super) path: PathKey,
    pub(super) lookup: Stamp,
    /// Of the clock of the request that asks, which is also the one that tells.
    base: straumr_time::TimeBase,
}

impl Pool {
    pub(super) fn forget(&self, lookup: Stamp) {
        self.forgotten.fetch_max(lookup.get(), SeqCst);
    }

    /// A place on a connection that is known to go the way of `path`. If there is none, the
    /// connector has to be asked, also if the way itself is known: the route of a new connection is
    /// always a new answer. Whoever can wait leaves alone what is offered to others, as in
    /// [`Self::enter`].
    pub fn recall(
        &self,
        key: &url::Origin,
        preferred: Protocol,
        path: Arc<str>,
        home: &Home,
        after: Option<Stamp>,
        deadline: &Cutoff,
    ) -> Result<Recalled> {
        // As in `checkout`.
        let now = straumr_time::now(deadline.clock().as_ref());
        if deadline.end().passed(now) {
            return Err(Error::timeout(ConnectStage::Pool, deadline.end()));
        }
        let base = straumr_base::ambient::foreign(|| deadline.clock().base());
        let path = (home.id(), path);
        let mut origins = self.lock();
        let number = self.number(&mut origins);
        // None admits any age.
        let ask = |path| {
            Ok(Recalled::Ask(Asked {
                origin: key.clone(),
                path,
                lookup: number,
                base,
            }))
        };
        let Some(origin) = origins.get_mut(key) else {
            return ask(path);
        };
        origin.last_checkout = number;
        let known = origin.paths.get(&path).filter(|known| {
            if known.base != base {
                return false;
            }
            let idle = now.saturating_duration_since(known.at);
            self.idle_time
                .is_some_and(|time| straumr_time::Timeout::After(idle) < time)
        });
        let Some(route) = known.and_then(|known| known.route.upgrade()) else {
            return ask(path);
        };
        let route = Wanted {
            key: RouteKey(RoutePartition::Chosen(route), home.id()),
            preferred,
            after,
        };
        let claim = if origin.shares(&route) {
            Claim::Newcomer
        } else {
            Claim::Any
        };
        let Some(place) = origin.reserve(&route, now, claim) else {
            return ask(path);
        };
        if let Some(known) = origin.paths.get_mut(&path) {
            (known.used, known.at) = (number, now);
        }
        Ok(Recalled::Reused(place))
    }

    /// The answer to the question, unless there is that of a later one. One that began before
    /// something was forgotten may be older than that.
    pub(super) fn learn(
        &self,
        origin: &mut Origin,
        asked: Asked,
        route: &RouteId,
        used: Stamp,
        now: straumr_time::Reading,
    ) {
        let Asked {
            path, lookup, base, ..
        } = asked;
        if self.idle_time.is_none() || path.1.len() > KNOWN_PATH_BYTES {
            return;
        }
        let last = match origin.paths.get(&path) {
            Some(known) => known.lookup.get(),
            None => self.forgotten.load(SeqCst),
        };
        if lookup.get() <= last {
            return;
        }
        if origin.paths.len() >= KNOWN_PATHS && !origin.paths.contains_key(&path) {
            let oldest = origin.paths.iter().min_by_key(|(_, known)| known.used);
            let oldest = oldest.map(|(path, _)| path.clone());
            if let Some(known) = oldest.and_then(|path| origin.paths.remove(&path)) {
                self.forget(known.lookup);
            }
        }
        let known = Known {
            route: route.downgrade(),
            lookup,
            used,
            at: now,
            base,
        };
        origin.paths.insert(path, known);
    }

    /// The answer to a request that has no more time to use it. It came in time, so it counts.
    pub(super) fn hear(
        &self,
        key: &url::Origin,
        way: &RoutePartition,
        asked: Option<Asked>,
        now: straumr_time::Reading,
    ) {
        let (Some(asked), RoutePartition::Chosen(way)) = (asked, way) else {
            return;
        };
        let mut origins = self.lock();
        let used = self.number(&mut origins);
        match origins.get_mut(key) {
            Some(origin) => self.learn(origin, asked, way, used, now),
            None => self.forget(asked.lookup),
        }
    }
}
