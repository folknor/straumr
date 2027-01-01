//! Bounded path memory. The pool lock orders updates, eviction and forgetting.
use super::*;
/// The way that the connector has found for a path. It holds for later requests until it was not
/// used for as long as an idle connection stays. While they come, and any connection goes that
/// way, the connector is not asked again, unless its [`RouteWatch`] shows that what it has
/// answered is void.
///
/// An entry that is of no more use stays for its number, until its place is needed.
pub(super) struct Known {
    pub(super) route: WeakRouteId,
    /// Of the question that this is the answer to, in the order of the pool. The answer to an
    /// earlier one can come later, and does not replace this.
    pub(super) lookup: Stamp,
    epoch: RouteEpoch,
    /// The last use in the same order, which holds across runtimes, and on the clock of its own.
    used: Stamp,
    at: straumr_base::time::Reading,
}
pub(super) type PathKey = (session::HomeId, Arc<str>);

/// Which way a path goes, with what says that the answers to this are void.
pub(in crate::client) struct Question<'a> {
    pub(in crate::client) path: Arc<str>,
    pub(in crate::client) changes: RouteWatch<'a>,
}

/// A question to the connector, whose answer can be told to the pool.
pub(in crate::client) struct Asked {
    pub(super) origin: Arc<url::Origin>,
    pub(super) home: Home,
    pub(super) path: PathKey,
    pub(super) lookup: Stamp,
    /// Read under the lock together with the number, before the connector is asked. So of the
    /// questions by one count of changes the later ones never have an earlier epoch, and where the
    /// answer to one is void those to all before it are as well.
    epoch: RouteEpoch,
}

impl Pool {
    /// No earlier answer may pass for the last from now on. This goes for a void one too: it can
    /// have taken the place of one that goes by other changes and holds. At worst a connector that
    /// has several is asked once more.
    pub(super) fn forget(&self, lookup: Stamp) {
        self.forgotten.fetch_max(lookup.get(), SeqCst);
    }

    /// A place on a connection that is known to go the way of `path`. If there is none, the
    /// connector has to be asked, also if the way itself is known: the route of a new connection is
    /// always a new answer. Whoever can wait leaves alone what is offered to others, as in
    /// [`Self::enter`].
    ///
    /// A remembered way is accepted at the one look at `changes` in here. If they advance after
    /// that, the request was there first.
    pub fn recall(
        &self,
        key: &url::Origin,
        preferred: HttpProtocol,
        Question { path, changes }: Question<'_>,
        home: &Home,
        after: Option<Stamp>,
        deadline: &Cutoff,
    ) -> Result<Recalled> {
        // As in `checkout`.
        let now = straumr_base::time::now(deadline.clock().as_ref());
        if deadline.end().passed(now).expect("one request clock") {
            return Err(Error::timeout(ConnectStage::Pool, deadline.end()));
        }
        let path = (home.id(), path);
        // The reference upgraded below can be the last one.
        let route;
        let mut origins = self.lock();
        let number = self.number(&mut origins);
        // A plain count, and no code of the connector.
        let epoch = changes.epoch();
        // None admits any age.
        let ask = |path, epoch| {
            Ok(Recalled::Ask(Asked {
                origin: Arc::new(key.clone()),
                home: home.clone(),
                path,
                lookup: number,
                epoch,
            }))
        };
        let Some(origin) = origins.get_mut(key) else {
            return ask(path, epoch);
        };
        origin.last_checkout = number;
        let known = origin.paths.get(&path).filter(|known| {
            if known.epoch != epoch {
                return false;
            }
            let Some(idle) = now.saturating_duration_since(known.at) else {
                return false;
            };
            self.idle_time
                .is_some_and(|time| straumr_base::time::Timeout::After(idle) < time)
        });
        let Some(id) = known.and_then(|known| known.route.upgrade()) else {
            return ask(path, epoch);
        };
        route = Wanted {
            key: RouteKey(RoutePartition::Chosen(id), home.id()),
            preferred,
            after,
        };
        let claim = if scheduler::shares(route.preferred, origin.live(&route)) {
            Claim::Newcomer
        } else {
            Claim::Any
        };
        let Some(place) = origin.reserve(&route, now, claim) else {
            return ask(path, epoch);
        };
        if let Some(known) = origin.paths.get_mut(&path) {
            (known.used, known.at) = (number, now);
        }
        Ok(Recalled::Reused(place))
    }

    /// The answer to the question, unless there is that of a later one. One that began before
    /// something was forgotten may be older than that. One that is void by now is of no use to others,
    /// and takes no place from those that are.
    pub(super) fn learn(
        &self,
        origin: &mut Origin,
        asked: Asked,
        route: &RouteId,
        used: Stamp,
        now: straumr_base::time::Reading,
    ) {
        let Asked {
            path,
            lookup,
            epoch,
            ..
        } = asked;
        if self.idle_time.is_none() || path.1.len() > KNOWN_PATH_BYTES || !epoch.holds() {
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
            epoch,
            used,
            at: now,
        };
        origin.paths.insert(path, known);
    }

    /// The answer to a request that has no more time to use it. It came in time, so it counts.
    pub(super) fn hear(
        &self,
        key: &url::Origin,
        way: &RoutePartition,
        asked: Option<Asked>,
        now: straumr_base::time::Reading,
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
