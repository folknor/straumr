//! From a target to an open connection: the routes, their order, and the time that they have.
use super::{
    Connected, ProxyConnector,
    attempt::{self, RoutePlan},
    choice::{Mode, RouteCandidate},
    report::SelectionFailure,
    search::Search,
    service::Service,
};
use crate::down::{DownList, Reader};
use crate::error::TimeLimit;
use crate::logins::{Helped, Key, Permit};
use crate::network::Means;
use crate::proxy::Route;
use crate::target::Target;
use std::{net::SocketAddr, sync::Weak};
use straumr_base::time::Cutoff;

/// What a proxy is asked for: the address, where the caller has chosen one.
pub(super) fn asked(
    target: &Target,
    address: Option<SocketAddr>,
) -> crate::error::LookupResult<Target> {
    match address {
        Some(a) => target.at_address(a),
        None => Ok(target.clone()),
    }
}

impl ProxyConnector {
    /// The routes in the order in which to try them, with the memory that says so.
    pub(super) fn ordered<'a>(
        &self,
        asked: &Target,
        routes: &'a [Route],
        mode: Mode,
        left: straumr_base::time::Remaining,
    ) -> (DownList, Reader, Vec<RouteCandidate<'a>>) {
        let down = self.config.memory.down();
        let reader = self.reader(left, routes);
        let ordered = down.has_winners(asked, reader);
        let candidates = RouteCandidate::list(routes, mode);
        // A login provider may be asked here, which is code of others. The memory is locked only
        // after that.
        let contender = |candidate: &RouteCandidate<'a>| {
            candidate.contender(|choice, proxy| ordered && choice.tunnels(self, proxy))
        };
        let contenders = candidates.iter().map(contender).collect();
        let order = down.order(asked, contenders, reader);
        let mut candidates: Vec<_> = candidates.into_iter().map(Some).collect();
        let order = order.into_iter().filter_map(|i| candidates[i].take());
        (down, reader, order.collect())
    }

    /// `left` is for all of `routes`.
    pub(super) fn reader(&self, left: straumr_base::time::Remaining, routes: &[Route]) -> Reader {
        let count = attempt::divisor(routes.len());
        Reader {
            ttl: self.config.down_ttl,
            share: left.timeout().share(count).budget(),
        }
    }

    /// The time under a deadline from outside, and whose limit it is.
    #[cfg(feature = "http-connector")]
    pub(crate) fn within(&self, outer: &Cutoff) -> (Cutoff, TimeLimit) {
        Self::capped(outer, self.config.timeout)
    }
    /// This connector's own time from now, whatever limits it from outside.
    #[cfg(feature = "http-connector")]
    pub(crate) fn lookup_budget(&self, outer: &Cutoff) -> (Cutoff, Cutoff, TimeLimit) {
        Self::budget(outer, self.config.timeout)
    }
    #[cfg(feature = "http-connector")]
    pub(crate) fn capped(outer: &Cutoff, own: straumr_base::time::Timeout) -> (Cutoff, TimeLimit) {
        let (_, end, limit) = Self::budget(outer, own);
        (end, limit)
    }
    #[cfg(feature = "http-connector")]
    fn budget(outer: &Cutoff, own: straumr_base::time::Timeout) -> (Cutoff, Cutoff, TimeLimit) {
        let (own, end, first) = outer.cap_with_budget(own);
        let limit = match first {
            straumr_base::time::CutoffSource::Added => TimeLimit::Connector,
            straumr_base::time::CutoffSource::Outer => TimeLimit::Caller,
        };
        (own, end, limit)
    }
    /// The routes for a target, in the order of the resolver.
    pub(crate) async fn find(
        &self,
        target: &Target,
        end: &Cutoff,
        limit: TimeLimit,
        connection: Option<straumr_base::ids::ClientConnection>,
    ) -> Connected<Vec<Route>> {
        let lookup = async {
            self.config
                .resolver
                .lookup_async(target)
                .await
                .map_err(SelectionFailure::Lookup)
        };
        end.race(lookup, SelectionFailure::Timeout(limit))
            .await
            .map_err(|e| e.report(connection))
    }
    /// `routes` are those of [`Self::find`]. `address` replaces the resolved address of the origin. A proxy is
    /// asked for that address then.
    ///
    /// The first route that opens or fails for good decides. Which one is asked first is up to the resolver
    /// and to what is remembered of proxies, and that can be wrong. So it is only a
    /// preference: a route that opens the connection is used, and one that fails for good
    /// ends the search for those behind it in the resolver's order alone. Whichever comes
    /// before it there and was not asked still is. Otherwise a proxy that was silent once
    /// would leave its targets to another one that refuses them, until it is forgotten.
    ///
    /// The time that is left is shared out in the order of the attempts, see [`Search`], and
    /// a login that one of them has spent stays spent. Neither is made up for.
    pub(crate) async fn open<F: Service>(
        &self,
        target: &Target,
        routes: &[Route],
        address: Option<SocketAddr>,
        means: Means,
        plan: RoutePlan,
    ) -> Connected<F::Opened> {
        let asked = asked(target, address)
            .map_err(|e| SelectionFailure::Lookup(e).report(Some(means.context.connection())))?;
        let (down, reader, order) = self.ordered(&asked, routes, plan.mode, plan.end.left());
        let search = Search::<F>::new(self, &asked, &means, &plan, (down, reader), order);
        search.run().await
    }

    /// `attempt` is what asks, if others can poll it while it has the turn.
    pub(crate) async fn admit(
        &self,
        route: crate::model::ProxyRoute,
        key: &Key,
        attempt: Option<Weak<dyn Helped>>,
    ) -> crate::error::HandshakeResult<Permit> {
        let logins = &self.config.memory.logins;
        logins
            .admit(route, key, self.config.login_backoff, attempt)
            .await
    }
    /// Until a login could have its turn, which it does not take.
    pub(crate) async fn login_is_free(&self, key: &Key) -> crate::error::HandshakeResult<()> {
        self.config.memory.logins.free(key).await
    }
}
