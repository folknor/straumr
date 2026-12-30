//! Bounded, expiring memory of proxies that did not answer, and the order that it puts
//! routes in.
//!
//! Two things are kept apart, since they say something about different ones:
//!
//! - The proxy itself did not answer: no connection, no TLS, no reply to the greeting of
//!   SOCKS 5. It goes behind the others for every target.
//! - It took the connection and never answered for one target. A proxy that waits for an
//!   origin is silent too, so this alone blames nobody. It counts once another proxy has
//!   opened that same target in less time, and then for that target only: that the other
//!   one gets there does not say which of the two is at fault, and any number of targets
//!   can be out of reach of a proxy that is in order.
//!
//! What is kept here can be wrong. It decides who is asked first and nothing else: see
//! `ProxyConnector::open` for why a route that fails rules out none that it was put before.
#[derive(Debug, Default, Clone, Copy, Eq, PartialEq, Hash, Ord, PartialOrd)]
struct ChainId(u64);
#[derive(Debug, Default, Clone, Copy, Eq, PartialEq, Hash, Ord, PartialOrd)]
struct Answers(u64);

use crate::{
    Proxy, Route, Target,
    host::HostName,
    locks::DownLock,
    proxy::ProxyAddress,
    tuning::health::{BUDGETS, DOWN_CAPACITY, FAIR_WAIT, SHORT_GAP},
};
use std::time::Instant;
use std::{collections::HashMap, sync::Arc, time::Duration};
use straumr_time::Clock;

/// On the list's own clock: the attempts that report and ask need not be on the same one.
/// So how long a wait was is told by whoever waited, and which wait came after which by
/// what it had seen here when it began.
#[derive(Clone)]
pub(crate) struct DownList {
    clock: Arc<dyn Clock>,
    known: Arc<DownLock<Known>>,
}

/// For whom the memory is read. Clones share it and can differ in both.
#[derive(Clone, Copy)]
pub(crate) struct Reader {
    pub ttl: straumr_time::Timeout,
    /// Time left after lookup divided by the original route count. Local waits
    /// and changes to later turns affect the evidence, never this class.
    pub share: straumr_time::Remaining,
}

#[derive(Default)]
struct Known {
    proxies: HashMap<ProxyAddress, Record>,
    rivals: HashMap<Place, Vec<Rival>>,
    /// The proxies that somebody waits for right now, held down or not.
    asked: HashMap<ProxyAddress, Asked>,
    /// The last one given out to a chain.
    chains: u64,
}

/// An answer that comes during a wait is noticed here: often there is nothing else about the
/// proxy. The last wait takes this with it.
#[derive(Default)]
struct Asked {
    waits: usize,
    answers: Answers,
}

/// What is held against a proxy. The two are never merged: a reader for whom one has
/// expired can still go by the other.
#[derive(Default)]
struct Record {
    /// Whether it has ever put the proxy behind for whoever found out, whatever became of
    /// that with time.
    marked: bool,
    /// It failed, or was silent for `FAIR_WAIT` at once.
    down: Option<Instant>,
    /// Waits too short for that, by the share that the request had for each route. Every
    /// class needs evidence of its own: a proxy that takes 200 ms is of no use to who has
    /// 100 ms, and of use to everybody with more.
    short: [Option<Chain>; BUDGETS.len() + 1],
}

/// Short waits that came one after the other.
#[derive(Clone, Copy)]
struct Chain {
    id: ChainId,
    silent: Duration,
    last: Instant,
}
impl Chain {
    /// Nobody asked for so long that the next silence is not a continuation. One that has
    /// come to `FAIR_WAIT` stays, and it is for each reader to say how long it counts.
    /// So one more silent wait confirms it.
    fn is_over(&self, now: Instant) -> bool {
        self.silent < FAIR_WAIT && now.saturating_duration_since(self.last) >= SHORT_GAP
    }
}

/// Somebody waits for a proxy, and this is how things were when that began.
pub(crate) struct Wait {
    list: DownList,
    proxy: ProxyAddress,
    /// Of the share that the request had.
    class: usize,
    /// Of the proxy, to whomever.
    answers: Answers,
    /// What this goes on from, and how long it was.
    chain: Option<(ChainId, Duration)>,
}

/// The origin that a proxy is asked for.
type Place = (HostName, u16);
fn place(target: &Target) -> Place {
    (target.host.clone(), target.port())
}

/// One proxy opened a target for which another was silent for longer than that took.
struct Rival {
    winner: ProxyAddress,
    beaten: ProxyAddress,
    at: Instant,
}

fn class(share: straumr_time::Remaining) -> usize {
    BUDGETS.partition_point(|most| straumr_time::Remaining::For(*most) <= share)
}

impl Reader {
    fn is_fresh(self, at: Instant, now: Instant) -> bool {
        straumr_time::Timeout::After(now.saturating_duration_since(at)) < self.ttl
    }
}

impl Record {
    fn is_behind(&self, reader: Reader, now: Instant) -> bool {
        // Who was silent for a second at a time was so for half a second too.
        let mut chains = self.short[class(reader.share)..].iter().flatten();
        self.down.is_some_and(|at| reader.is_fresh(at, now))
            || chains.any(|c| c.silent >= FAIR_WAIT && reader.is_fresh(c.last, now))
    }
    fn last(&self) -> Option<Instant> {
        let chains = self.short.iter().flatten().map(|chain| chain.last);
        chains.chain(self.down).max()
    }
}

impl Known {
    /// Whether the proxy goes behind for `reader` only since `change`.
    fn change(
        &mut self,
        key: ProxyAddress,
        reader: Reader,
        now: Instant,
        change: impl FnOnce(&mut Record),
    ) -> bool {
        if self.proxies.len() >= DOWN_CAPACITY && !self.proxies.contains_key(&key) {
            let oldest = self.proxies.iter().min_by_key(|(_, record)| record.last());
            if let Some(oldest) = oldest.map(|(key, _)| key.clone()) {
                self.proxies.remove(&oldest);
            }
        }
        let record = self.proxies.entry(key).or_default();
        let before = record.is_behind(reader, now);
        change(record);
        let news = !before && record.is_behind(reader, now);
        record.marked |= news;
        news
    }

    fn forget(&mut self, place: &Place, which: impl Fn(&Rival) -> bool) {
        if let Some(rivals) = self.rivals.get_mut(place) {
            rivals.retain(|rival| !which(rival));
            if rivals.is_empty() {
                self.rivals.remove(place);
            }
        }
    }

    fn forget_oldest_rival(&mut self) {
        let all = self.rivals.iter().flat_map(|(place, rivals)| {
            let rivals = rivals.iter().enumerate();
            rivals.map(move |(i, rival)| (rival.at, place, i))
        });
        let oldest = all.min_by_key(|(at, ..)| *at);
        let Some((place, i)) = oldest.map(|(_, place, i)| (place.clone(), i)) else {
            return;
        };
        if let Some(rivals) = self.rivals.get_mut(&place) {
            rivals.remove(i);
            if rivals.is_empty() {
                self.rivals.remove(&place);
            }
        }
    }

    /// Whoever opened the target goes right before the first one here that was silent for
    /// it, and otherwise the order stays. If they beat each other in a circle, the one that
    /// comes first gives way.
    fn prefer_winners(
        &self,
        target: &Tunnels<'_>,
        routes: &[Route],
        group: &mut [usize],
        reader: Reader,
        now: Instant,
    ) {
        let Some(rivals) = self.rivals.get(&place(target.to)) else {
            return;
        };
        let is = |address: &ProxyAddress, i: usize| match &routes[i] {
            Route::Proxy(proxy) => target.through[i] && address == proxy.address(),
            Route::Direct => false,
        };
        let beat = |winner: usize, beaten: usize| {
            rivals.iter().any(|rival| {
                is(&rival.winner, winner)
                    && is(&rival.beaten, beaten)
                    && reader.is_fresh(rival.at, now)
            })
        };
        let mut placed = Vec::with_capacity(group.len());
        let mut waiting: Vec<_> = group.iter().rev().copied().collect();
        // Those that wait for a winner of theirs to be placed.
        let mut begun = Vec::new();
        while let Some(i) = waiting.pop() {
            if placed.contains(&i) {
                continue;
            }
            let mut winners: Vec<_> = group.iter().copied().filter(|w| beat(*w, i)).collect();
            winners.retain(|w| !placed.contains(w) && !begun.contains(w) && *w != i);
            if winners.is_empty() || begun.contains(&i) {
                placed.push(i);
                continue;
            }
            begun.push(i);
            waiting.push(i);
            waiting.extend(winners.iter().rev());
        }
        group.copy_from_slice(&placed);
    }
}

/// What a tunnel is asked for, and by which of the routes: another one would forward the
/// request, and what is known of a tunnel says nothing about that.
pub(crate) struct Tunnels<'a> {
    pub to: &'a Target,
    routes: &'a [Route],
    through: Vec<bool>,
}
impl<'a> Tunnels<'a> {
    pub fn new(
        to: &'a Target,
        routes: &'a [Route],
        through: impl Fn(usize, &Proxy) -> bool,
    ) -> Self {
        let through = routes
            .iter()
            .enumerate()
            .map(|(i, route)| match route {
                Route::Direct => false,
                Route::Proxy(p) => through(i, p),
            })
            .collect();
        Self {
            to,
            routes,
            through,
        }
    }
}

impl DownList {
    // Every key and every comparison in this private index comes from this
    // one immutable source. No timestamp enters or leaves with a request.
    fn sample(&self) -> Instant {
        let now = straumr_time::now(self.clock.as_ref());
        now.on(now.base()).expect("the list clock")
    }

    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self {
            clock,
            known: Arc::default(),
        }
    }

    /// Asked right before the proxy is dialled.
    pub fn before(&self, proxy: &Proxy, share: straumr_time::Remaining) -> Wait {
        let (now, proxy, class) = (self.sample(), proxy.address().clone(), class(share));
        let mut known = self.known.lock();
        let record = known.proxies.get(&proxy);
        let chain = record.and_then(|record| record.short[class]);
        let chain = chain.filter(|chain| !chain.is_over(now));
        let asked = known.asked.entry(proxy.clone()).or_default();
        asked.waits += 1;
        let answers = asked.answers;
        drop(known);
        Wait {
            list: self.clone(),
            proxy,
            class,
            answers,
            chain: chain.map(|chain| (chain.id, chain.silent)),
        }
    }

    /// The proxy itself has answered. Nothing is held against it any more, and the silence of
    /// a wait that is under way counts for nothing. Whether [`Self::failed`] or
    /// [`Wait::silent`] had said that it goes behind. Most often it is asked again only once
    /// that is over with time, so this does not depend on it.
    pub fn answered(&self, proxy: &Proxy) -> bool {
        let proxy = proxy.address().clone();
        let mut known = self.known.lock();
        if let Some(asked) = known.asked.get_mut(&proxy) {
            asked.answers.0 += 1;
        }
        let record = known.proxies.remove(&proxy);
        record.is_some_and(|record| record.marked)
    }

    /// The proxy could not be reached. Whether that puts it behind for `reader`, for whom
    /// it was not before.
    pub fn failed(&self, proxy: &Proxy, reader: Reader) -> bool {
        let now = self.sample();
        let mut known = self.known.lock();
        known.change(proxy.address().clone(), reader, now, |record| {
            record.down = record.down.max(Some(now));
        })
    }

    /// `winner` opened `target`, in less time than each of `beaten` had been silent.
    ///
    /// One of these can have answered for that target since then, or the winner failed for
    /// another connection. That is not noticed: until this is known to be of use, nobody
    /// can tell. The price is a detour for one target, through a proxy that has opened it.
    ///
    /// The result is what came with those of `beaten` that `reader` did not know this of.
    pub fn opened<'a, T>(
        &self,
        target: &Target,
        winner: &Proxy,
        beaten: impl Iterator<Item = (&'a Proxy, T)>,
        reader: Reader,
    ) -> Vec<T> {
        let mut news = Vec::new();
        let now = self.sample();
        let (place, winner) = (place(target), winner.address().clone());
        let mut known = self.known.lock();
        for (beaten, tag) in beaten.map(|(proxy, tag)| (proxy.address().clone(), tag)) {
            if beaten == winner {
                continue;
            }
            known.forget(&place, |r| r.winner == beaten && r.beaten == winner);
            let same = |r: &&mut Rival| r.winner == winner && r.beaten == beaten;
            let mut there = known.rivals.get_mut(&place).into_iter().flatten();
            if let Some(rival) = there.find(same) {
                let known = reader.is_fresh(rival.at, now);
                rival.at = rival.at.max(now);
                if !known && reader.is_fresh(now, now) {
                    news.push(tag);
                }
                continue;
            }
            if reader.is_fresh(now, now) {
                news.push(tag);
            }
            if known.rivals.values().map(Vec::len).sum::<usize>() >= DOWN_CAPACITY {
                known.forget_oldest_rival();
            }
            known.rivals.entry(place.clone()).or_default().push(Rival {
                winner: winner.clone(),
                beaten,
                at: now,
            });
        }
        news
    }

    /// Whether some proxy goes before another for `target`, if both are asked for a tunnel.
    pub fn has_winners(&self, target: &Target, reader: Reader) -> bool {
        let now = self.sample();
        let known = self.known.lock();
        let mut rivals = known.rivals.get(&place(target)).into_iter().flatten();
        rivals.any(|rival| reader.is_fresh(rival.at, now))
    }

    /// `proxy` has answered for `target`, whatever it said.
    pub fn answered_for(&self, target: &Target, proxy: &Proxy) {
        self.forget(target, |rival| &rival.beaten == proxy.address());
    }

    /// `proxy` did not open `target`. For that it no longer goes before others.
    pub fn failed_for(&self, target: &Target, proxy: &Proxy) {
        self.forget(target, |rival| &rival.winner == proxy.address());
    }

    fn forget(&self, target: &Target, which: impl Fn(&Rival) -> bool) {
        self.known.lock().forget(&place(target), which);
    }

    /// Indexes of `routes` in the order in which to try them. Nothing here ever moves a
    /// proxy behind a direct route.
    pub fn order(&self, target: &Tunnels<'_>, reader: Reader) -> Vec<usize> {
        let now = self.sample();
        let routes = target.routes;
        let mut order: Vec<_> = (0..routes.len()).collect();
        let known = self.known.lock();
        if known.proxies.is_empty() && known.rivals.is_empty() {
            return order;
        }
        let proxy = |i: usize| matches!(routes[i], Route::Proxy(_));
        let is_behind = |i: usize| match &routes[i] {
            Route::Direct => false,
            Route::Proxy(p) => known
                .proxies
                .get(p.address())
                .is_some_and(|record| record.is_behind(reader, now)),
        };
        for group in order.chunk_by_mut(|a, b| proxy(*a) && proxy(*b)) {
            group.sort_by_cached_key(|i| is_behind(*i));
            // Who has won something and is down stays behind those that are not.
            let up = group.partition_point(|i| !is_behind(*i));
            let (up, down) = group.split_at_mut(up);
            for part in [up, down] {
                known.prefer_winners(target, routes, part, reader, now);
            }
        }
        order
    }

    #[cfg(test)]
    pub fn holds(&self, proxy: &Proxy) -> bool {
        self.known.lock().proxies.contains_key(proxy.address())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Mark {
    Single,
    Accumulated,
}

impl Wait {
    /// The proxy did not answer while it was waited for. The result is that of
    /// [`DownList::failed`].
    pub fn silent(self, reader: Reader, waited: Duration) -> Option<Mark> {
        let now = self.list.sample();
        let class = self.class;
        let mut known = self.list.known.lock();
        // Somebody was answered in the meantime.
        let asked = known.asked.get(&self.proxy);
        if asked.is_none_or(|asked| asked.answers != self.answers) {
            return None;
        }
        let key = self.proxy.clone();
        if waited >= FAIR_WAIT {
            return known
                .change(key, reader, now, |record| {
                    record.down = record.down.max(Some(now));
                })
                .then_some(Mark::Single);
        }
        let there = known
            .proxies
            .get(&key)
            .and_then(|record| record.short[class]);
        let earlier = self.chain;
        // It has got too old meanwhile, and others have begun anew.
        if earlier.is_some_and(|(id, _)| there.is_none_or(|chain| chain.id != id)) {
            return None;
        }
        let there = there.filter(|chain| !chain.is_over(now));
        // The longest row of waits that are known not to overlap: each was over and told
        // here before the proxy was dialled for the next. However many run side by side,
        // they make it longer by one.
        let silent = earlier
            .filter(|_| there.is_some())
            .map_or(Duration::ZERO, |(_, silent)| silent)
            .saturating_add(waited);
        let chain = if let Some(chain) = there {
            Chain {
                silent: chain.silent.max(silent),
                last: chain.last.max(now),
                ..chain
            }
        } else {
            known.chains += 1;
            Chain {
                id: ChainId(known.chains),
                silent,
                last: now,
            }
        };
        known
            .change(key, reader, now, |record| {
                record.short[class] = Some(chain);
            })
            .then_some(Mark::Accumulated)
    }
}

impl Drop for Wait {
    fn drop(&mut self) {
        let mut known = self.list.known.lock();
        if let Some(asked) = known.asked.get_mut(&self.proxy) {
            asked.waits -= 1;
            if asked.waits == 0 {
                known.asked.remove(&self.proxy);
            }
        }
    }
}

#[cfg(test)]
mod tests;
