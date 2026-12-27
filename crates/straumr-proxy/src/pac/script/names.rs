//! The names that a script looks up. All of it is on the script's own thread but the
//! lookups, which have one each: the system's resolver has no time limit.
use super::{BUDGET, DNS_LOOKUPS, RUNTIME, Refused, Runtime, fell_short, limits, spend};
use crate::{
    answer::NoAnswer,
    aside::{Unanswered, Underway, begin},
};
use std::{
    cell::RefCell,
    collections::{HashMap, HashSet},
    io,
    net::IpAddr,
    sync::Arc,
    time::{Duration, Instant},
};
use straumr_diagnostics::ProxyPacShortage as Shortage;
use straumr_http::Cutoff;

thread_local! {
    /// Of the one script that runs on this thread.
    pub(super) static NAMES: RefCell<Names> = RefCell::default();
}

/// What the resolver said, and when.
type Answer = (Instant, io::Result<Vec<IpAddr>>);

/// Until then the script is made to wait for it, by whichever call asks.
struct Asked {
    until: Cutoff,
    lookup: Underway<Answer>,
}

/// That a name is not known is no answer to keep. What is kept is the lookup, so it lasts
/// no longer than the resolver takes and costs no second lookup and no second wait.
enum Entry {
    /// Since then. Without an address it does not exist.
    Known(Instant, Vec<IpAddr>),
    Asked(Asked),
}

#[derive(Default)]
pub(super) struct Names {
    entries: HashMap<String, Entry>,
    /// Under way still, and taken for missing by the script while it was loaded.
    doubts: HashSet<String>,
    /// What the script made of its names while it was loaded does not hold, or could not
    /// be told from what this host lacked at the moment.
    stale: bool,
}

impl Names {
    /// The script is about to be loaded, and forgets what it was told.
    pub(super) fn forget_doubts(&mut self) {
        self.doubts.clear();
        self.stale = false;
    }

    /// Whether to load the script again before it is asked. Once this is so, only another
    /// load changes it.
    pub(super) fn contradict_the_load(&mut self) -> bool {
        self.harvest();
        self.stale
    }

    /// Every end of a lookup passes here. Otherwise one that a call has read would be
    /// news to nobody who was loaded without it.
    fn settle(&mut self, host: &str, end: Result<Option<Answer>, NoAnswer>) -> Option<Vec<IpAddr>> {
        let known = match end {
            Ok(Some((at, Ok(list)))) => Some((at, list)),
            Ok(Some((at, Err(e)))) if !lookup_broke(&e) => Some((at, Vec::new())),
            _ => None,
        };
        // That it does not exist is what the script had assumed.
        let assumed = known.as_ref().is_some_and(|(_, list)| list.is_empty());
        self.stale |= self.doubts.remove(host) && !assumed;
        let (at, list) = known?;
        self.entries
            .insert(host.into(), Entry::Known(at, list.clone()));
        Some(list)
    }

    fn harvest(&mut self) {
        let mut over = Vec::new();
        for (host, entry) in &self.entries {
            if let Entry::Asked(asked) = entry {
                match asked.lookup.look() {
                    Err(NoAnswer::Expired) => {}
                    end => over.push((host.clone(), end)),
                }
            }
        }
        for (host, end) in over {
            self.entries.remove(&host);
            self.settle(&host, end);
        }
    }

    fn refresh(&mut self, now: Instant, ttl: Duration) {
        self.harvest();
        self.entries.retain(|_, entry| match entry {
            Entry::Known(at, _) => now.saturating_duration_since(*at) < ttl,
            Entry::Asked(_) => true,
        });
    }

    /// Capacity bounds what is remembered, and never makes a new name a missing one. A
    /// lookup that is under way is not let go for another.
    fn make_room(&mut self) -> bool {
        if self.entries.len() < limits::CACHED_NAMES {
            return true;
        }
        let known = self.entries.iter().filter_map(|(name, entry)| match entry {
            Entry::Known(at, _) => Some((at, name)),
            Entry::Asked(_) => None,
        });
        let oldest = known.min_by_key(|(at, _)| **at).map(|(_, name)| name);
        let Some(oldest) = oldest.cloned() else {
            return false;
        };
        self.entries.remove(&oldest);
        true
    }

    /// The script was told that `host` is missing, which nobody knows.
    fn doubt(&mut self, host: &str) {
        if matches!(self.entries.get(host), Some(Entry::Asked(_))) {
            self.doubts.insert(host.into());
        } else {
            self.stale = true;
        }
    }

    #[cfg(test)]
    pub(super) fn know(&mut self, host: &str, at: Instant, list: Vec<IpAddr>) {
        self.entries.insert(host.into(), Entry::Known(at, list));
    }

    pub(super) fn known(&self, host: &str) -> Option<&[IpAddr]> {
        match self.entries.get(host) {
            Some(Entry::Known(_, list)) => Some(list),
            _ => None,
        }
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.entries.len()
    }
}

/// The addresses of `host`. None are there for a name that does not exist, and for one that
/// is not known: scripts ask for the names of an office to find out whether they are in
/// it, and a resolver out of reach of that office can keep silent. The second is reported.
///
/// One load, or one call, is told the same of such a name each time.
pub(super) fn resolve(host: &str) -> Result<Vec<IpAddr>, Refused> {
    if let Ok(ip) = host.parse() {
        return Ok(vec![ip]);
    }
    let told = BUDGET.with_borrow(|budget| {
        budget
            .as_ref()
            .is_some_and(|budget| budget.unknown.contains(host))
    });
    if told {
        return Ok(Vec::new());
    }
    let deadline = spend(|budget| Some(budget.deadline.clone()))?;
    let runtime = RUNTIME.with_borrow(Runtime::clone);
    // Not while the names are borrowed, for this and the wait run code of others.
    let now = runtime.clock.now();
    let known = NAMES.with_borrow_mut(|names| {
        names.refresh(now, runtime.tuning.dns_ttl);
        names.known(host).map(<[IpAddr]>::to_vec)
    });
    if let Some(list) = known {
        return Ok(list);
    }
    // Of a lookup that begins here nobody has told yet, however late this thread looks.
    let (asked, told) = match NAMES.with_borrow_mut(|names| names.entries.remove(host)) {
        Some(Entry::Asked(asked)) => {
            let over = asked.until.expired();
            (Some(asked), over)
        }
        _ => (ask(host, &runtime)?, false),
    };
    let unknown = |cause| {
        fell_short(cause);
        let loading = BUDGET.with_borrow_mut(|budget| {
            budget.as_mut().is_some_and(|budget| {
                budget.unknown.insert(host.into());
                budget.loading
            })
        });
        // Without time for any lookup the next load would find out no more.
        if loading && !runtime.tuning.dns_timeout.is_zero() {
            NAMES.with_borrow_mut(|names| names.doubt(host));
        }
        Vec::new()
    };
    let Some(asked) = asked else {
        let none = unknown(Shortage::NameTimeout);
        spend(|_| Some(()))?;
        return Ok(none);
    };
    let end = if deadline.end() < asked.until.end() {
        &deadline
    } else {
        &asked.until
    };
    let list = match asked.lookup.wait(end) {
        Err(NoAnswer::Expired) => {
            NAMES.with_borrow_mut(|names| names.entries.insert(host.into(), Entry::Asked(asked)));
            unknown(if told {
                Shortage::NamePending
            } else {
                Shortage::NameTimeout
            })
        }
        end => {
            let begun = !matches!(end, Ok(None));
            NAMES
                .with_borrow_mut(|names| names.settle(host, end))
                .unwrap_or_else(|| {
                    unknown(if begun {
                        Shortage::NameLookup
                    } else {
                        Shortage::NameTimeout
                    })
                })
        }
    };
    // An exhausted evaluation deadline must never produce a false DNS predicate.
    spend(|_| Some(()))?;
    Ok(list)
}

/// `None` if there was no time to begin.
fn ask(host: &str, runtime: &Runtime) -> Result<Option<Asked>, Refused> {
    let deadline = spend(|budget| {
        budget.lookups = budget.lookups.checked_sub(1)?;
        Some(budget.deadline.clone())
    })?;
    // The next load can find what this one did not get.
    let refused = |cause| {
        fell_short(cause);
        if BUDGET.with_borrow(|budget| budget.as_ref().is_some_and(|budget| budget.loading)) {
            NAMES.with_borrow_mut(|names| names.stale = true);
        }
        Err(Refused { late: false })
    };
    if runtime.tuning.dns_timeout.is_zero() {
        return Ok(None);
    }
    if !NAMES.with_borrow_mut(Names::make_room) {
        return refused(Shortage::NameCapacity);
    }
    let until = Cutoff::after(Arc::clone(deadline.clock()), runtime.tuning.dns_timeout);
    let (name, runtime) = (host.to_string(), runtime.clone());
    let lookup = begin(&until, &DNS_LOOKUPS, move |_slot| {
        let answer = (runtime.resolver)(&name);
        (runtime.clock.now(), answer)
    });
    match lookup {
        Ok(lookup) => Ok(Some(Asked { until, lookup })),
        Err(Unanswered::Expired) => Ok(None),
        #[cfg(any(not(windows), test))]
        Err(Unanswered::Gone) => Ok(None),
        Err(Unanswered::Capacity) => refused(Shortage::NameCapacity),
        // Bound, so that the error counts as read where no other code reads it.
        Err(Unanswered::Start(_error)) => refused(Shortage::NameThread),
    }
}

/// Unix reserves raw resolver errors for system failures. Winsock also
/// assigns codes to missing names, so only count known resource failures there.
pub(super) fn lookup_broke(e: &io::Error) -> bool {
    straumr_time::tcp::exhausted(e) || (cfg!(unix) && e.raw_os_error().is_some())
}

#[cfg(test)]
mod tests;
