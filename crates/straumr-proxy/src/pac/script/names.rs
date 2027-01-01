//! The names that a script looks up. All of it is on the script's own thread but the
//! lookups, which have one each: the system's resolver has no time limit.
use super::{BUDGET, RUNTIME, Refused, Runtime, fell_short, limits, spend};
use crate::error::WorkerFailure;
use crate::model::ProxyPacShortage as Shortage;
use crate::work::aside::{Completion, Unanswered, Underway, begin};
use std::{
    cell::RefCell,
    collections::{HashMap, HashSet},
    net::IpAddr,
};
use straumr_base::time::Cutoff;
use straumr_base::time::Reading;

pub(super) mod system;
use system::{Found, Unresolved};

thread_local! {
    /// Of the one script that runs on this thread.
    pub(super) static NAMES: RefCell<Names> = RefCell::default();
}

/// What the resolver said, and when.
type Answer = (Reading, Found);

/// Until then the script is made to wait for it, by whichever call asks.
struct Asked {
    until: Cutoff,
    lookup: Underway<Answer>,
}

/// That a name is not known is no answer to keep. While the resolver is at it the lookup is
/// kept, so that it costs no second one and no second wait. When it has given up, that is kept
/// for a short pause, or every question would load a script again for as long as no name
/// server answers.
enum Entry {
    /// Since then. Without an address it does not exist.
    Known(Reading, Vec<IpAddr>),
    Asked(Asked),
    /// The resolver could not say, since then.
    Failed(Reading),
}

/// What a script makes of a name that nobody knows.
#[derive(Clone, Copy)]
pub(super) enum Told {
    /// That it is missing.
    Missing,
    /// Nothing: it gets an exception, for this.
    Refused(Shortage),
}

/// Why nobody knows a name, by what the script is told.
#[derive(Clone, Copy)]
enum Lack {
    /// It was asked for, and there was no answer yet or none that says anything. A script that
    /// looks for the names of an office finds out that way that it is not there.
    Answer(Shortage),
    /// This host could not ask. That is no sign of anything, and a script that took it for one
    /// would send what belongs to the office another way, without anybody hearing of it.
    Means(Shortage),
}

#[derive(Default)]
pub(super) struct Names {
    entries: HashMap<String, Entry>,
    /// Taken for missing by the script while it was loaded, though nobody knew. Between two
    /// uses of the names each has an entry that is `Asked` or `Failed`, and whatever ends
    /// that entry settles the doubt too.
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

    /// Every end of a lookup passes here. Otherwise one that a call has read would be
    /// news to nobody who was loaded without it. If nobody knows the name, this returns why.
    fn settle(&mut self, host: &str, end: Completion<Answer>) -> Result<Vec<IpAddr>, Lack> {
        let (at, list) = match end {
            Completion::Finished((at, Ok(list))) => (at, list),
            Completion::Finished((at, Err(Unresolved::Missing))) => (at, Vec::new()),
            // The script had better not be loaded again before there is a new lookup.
            Completion::Finished((at, Err(Unresolved::Unknown))) => {
                self.entries.insert(host.into(), Entry::Failed(at));
                return Err(Lack::Answer(Shortage::NameUnavailable));
            }
            // It never began.
            Completion::Skipped => {
                self.lose(host);
                return Err(Lack::Answer(Shortage::NameTimeout));
            }
            Completion::Finished((_, Err(Unresolved::TooMany))) => {
                self.lose(host);
                return Err(Lack::Means(Shortage::WorkLimit));
            }
            Completion::Finished((_, Err(Unresolved::Local))) | Completion::Lost => {
                self.lose(host);
                return Err(Lack::Means(Shortage::NameLookup));
            }
        };
        // That it does not exist is what the script had assumed.
        let doubted = self.doubts.remove(host);
        self.stale |= doubted && !list.is_empty();
        self.entries
            .insert(host.into(), Entry::Known(at, list.clone()));
        Ok(list)
    }

    /// Nothing is known of the name any more, not even that it is not known. A script that
    /// was loaded in doubt of it finds out by another load.
    fn lose(&mut self, host: &str) {
        self.entries.remove(host);
        self.stale |= self.doubts.remove(host);
    }

    fn harvest(&mut self) {
        let mut over = Vec::new();
        for (host, entry) in &self.entries {
            if let Entry::Asked(asked) = entry {
                match asked.lookup.look() {
                    std::task::Poll::Pending => {}
                    std::task::Poll::Ready(end) => over.push((host.clone(), end)),
                }
            }
        }
        for (host, end) in over {
            self.entries.remove(&host);
            // The next question tells what it lacks.
            let _settled = self.settle(&host, end);
        }
    }

    fn refresh(&mut self, now: Reading, ttl: straumr_base::time::Timeout) {
        self.harvest();
        let pause = ttl.min(straumr_base::time::Timeout::After(
            limits::UNKNOWN_NAME_PAUSE,
        ));
        let old = self.entries.iter().filter(|(_, entry)| {
            let (at, lasts) = match entry {
                Entry::Known(at, _) => (at, ttl),
                Entry::Failed(at) => (at, pause),
                Entry::Asked(_) => return false,
            };
            !crate::work::is_fresh(*at, now, lasts)
        });
        let old: Vec<_> = old.map(|(host, _)| host.clone()).collect();
        for host in old {
            self.lose(&host);
        }
    }

    /// Capacity bounds what is remembered, and never makes a new name a missing one. A
    /// lookup that is under way is not let go for another, and what a load is in doubt of
    /// goes last, since that costs another load.
    fn make_room(&mut self) -> bool {
        if self.entries.len() < limits::CACHED_NAMES {
            return true;
        }
        let settled = self.entries.iter().filter_map(|(name, entry)| match entry {
            Entry::Known(at, _) | Entry::Failed(at) => {
                Some(((self.doubts.contains(name), *at), name))
            }
            Entry::Asked(_) => None,
        });
        let first =
            settled.min_by(|(a, _), (b, _)| a.partial_cmp(b).expect("one name cache clock"));
        let Some(first) = first.map(|(_, name)| name.clone()) else {
            return false;
        };
        self.lose(&first);
        true
    }

    /// The script was told that `host` is missing, which nobody knows.
    fn doubt(&mut self, host: &str) {
        if matches!(
            self.entries.get(host),
            Some(Entry::Asked(_) | Entry::Failed(_))
        ) {
            self.doubts.insert(host.into());
        } else {
            self.stale = true;
        }
    }

    #[cfg(test)]
    pub(super) fn know(&mut self, host: &str, at: Reading, list: Vec<IpAddr>) {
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

/// Whether to load the script again before it is asked. Once this is so, only another load
/// changes it.
///
/// It is asked once for each question. What a load finds out about its own doubts is for the
/// next one, or a question could load for ever and never be answered.
pub(super) fn contradict_the_load() -> bool {
    let runtime = RUNTIME.with_borrow(Runtime::clone);
    // Not while the names are borrowed: it is code of others.
    let now = straumr_base::time::now(runtime.clock.as_ref());
    NAMES.with_borrow_mut(|names| {
        names.refresh(now, runtime.tuning.dns_ttl);
        names.stale
    })
}

/// The addresses of `host`. None are there for a name that does not exist, and for one that
/// nobody could say anything about: scripts ask for the names of an office to find out whether
/// they are in it, and a resolver out of reach of that office can keep silent. If this host
/// could not even ask, there is no answer. The second and the third are reported.
///
/// One load, or one call, is told the same of such a name each time. That its own time is up
/// goes before all of it.
pub(super) fn resolve(host: &str) -> Result<Vec<IpAddr>, Refused> {
    if host.len() > limits::DNS_NAME_BYTES {
        fell_short(Shortage::WorkLimit);
        return Err(Refused::Short(Shortage::WorkLimit));
    }
    if let Some(known) = straumr_dial::socket::known_addresses(host) {
        return Ok(known);
    }
    let (deadline, told) =
        spend(|budget| Some((budget.deadline.clone(), budget.told.get(host).copied())))?;
    if let Some(told) = told {
        return told.answer();
    }
    let runtime = RUNTIME.with_borrow(Runtime::clone);
    // Not while the names are borrowed, for this and the wait run code of others.
    let now = straumr_base::time::now(runtime.clock.as_ref());
    let known = NAMES.with_borrow_mut(|names| {
        names.refresh(now, runtime.tuning.dns_ttl);
        names.known(host).map(<[IpAddr]>::to_vec)
    });
    if let Some(list) = known {
        return Ok(list);
    }
    let found = look_up(host, &deadline, &runtime)?;
    let told = found.map_err(|lack| {
        let (cause, told) = match lack {
            Lack::Answer(cause) => (cause, Told::Missing),
            Lack::Means(cause) => (cause, Told::Refused(cause)),
        };
        fell_short(cause);
        let loading = BUDGET.with_borrow_mut(|budget| {
            budget.as_mut().is_some_and(|budget| {
                budget.told.insert(host.into(), told);
                budget.loading
            })
        });
        if loading {
            NAMES.with_borrow_mut(|names| match told {
                // Without time for any lookup the next load would find out no more.
                Told::Missing if runtime.tuning.dns_timeout.is_zero() => {}
                Told::Missing => names.doubt(host),
                // The next load can find what this one did not get, also if the script went on.
                Told::Refused(_) => names.stale = true,
            });
        }
        told
    });
    // An exhausted evaluation deadline must never produce a false DNS predicate.
    spend(|_| Some(()))?;
    told.or_else(Told::answer)
}

impl Told {
    fn answer(self) -> Result<Vec<IpAddr>, Refused> {
        match self {
            Self::Missing => Ok(Vec::new()),
            Self::Refused(cause) => Err(Refused::Short(cause)),
        }
    }
}

/// For a name that is not known.
fn look_up(
    host: &str,
    deadline: &Cutoff,
    runtime: &Runtime,
) -> Result<Result<Vec<IpAddr>, Lack>, Refused> {
    let failed = |names: &Names| matches!(names.entries.get(host), Some(Entry::Failed(_)));
    if NAMES.with_borrow(failed) {
        return Ok(Err(Lack::Answer(Shortage::NameUnavailable)));
    }
    // Of a lookup that begins here nobody has told yet, however late this thread looks.
    let (asked, told) = match NAMES.with_borrow_mut(|names| names.entries.remove(host)) {
        Some(Entry::Asked(asked)) => {
            let over = asked.until.expired();
            (asked, over)
        }
        _ => {
            spend(|budget| {
                let Some(left) = budget.lookups.checked_sub(1) else {
                    // The script may catch this refusal and keep a decision made
                    // without the name. On reload earlier answers can be cached,
                    // leaving room for this lookup.
                    if budget.loading {
                        NAMES.with_borrow_mut(|names| names.stale = true);
                    }
                    return None;
                };
                budget.lookups = left;
                Some(())
            })?;
            match ask(host, deadline, runtime) {
                Ok(asked) => (asked, false),
                Err(lack) => return Ok(Err(lack)),
            }
        }
    };
    let end = if deadline.end() < asked.until.end() {
        deadline
    } else {
        &asked.until
    };
    Ok(match asked.lookup.wait(end) {
        std::task::Poll::Pending => {
            NAMES.with_borrow_mut(|names| names.entries.insert(host.into(), Entry::Asked(asked)));
            Err(Lack::Answer(if told {
                Shortage::NamePending
            } else {
                Shortage::NameTimeout
            }))
        }
        std::task::Poll::Ready(end) => NAMES.with_borrow_mut(|names| names.settle(host, end)),
    })
}

/// Has a thread ask the system.
fn ask(host: &str, deadline: &Cutoff, runtime: &Runtime) -> Result<Asked, Lack> {
    // There was no time to begin.
    const NO_TIME: Lack = Lack::Answer(Shortage::NameTimeout);
    if runtime.tuning.dns_timeout.is_zero() {
        return Err(NO_TIME);
    }
    if !NAMES.with_borrow_mut(Names::make_room) {
        return Err(Lack::Means(Shortage::NameCapacity));
    }
    let until = Cutoff::after(deadline.clock().clone(), runtime.tuning.dns_timeout);
    let places = &runtime.capacity.lookups;
    let (name, runtime) = (host.to_string(), runtime.clone());
    let lookup = begin(&until, places, move |_slot| {
        let lookup = runtime
            .tuning
            .inputs
            .dns
            .as_deref()
            .unwrap_or(&system::lookup);
        let answer = lookup(&name).and_then(|list| {
            if list.len() > limits::DNS_ADDRESSES {
                Err(Unresolved::TooMany)
            } else {
                // A supplied resolver may return a tiny answer with an
                // arbitrarily large capacity. Retain only the bounded slice.
                Ok(Vec::from(&list[..]))
            }
        });
        (straumr_base::time::now(runtime.clock.as_ref()), answer)
    });
    match lookup {
        Ok(lookup) => Ok(Asked { until, lookup }),
        Err(Unanswered::Expired) => Err(NO_TIME),
        Err(Unanswered::Worker(why)) => Err(Lack::Means(match why {
            WorkerFailure::Capacity => Shortage::NameCapacity,
            WorkerFailure::Start(_) => Shortage::NameThread,
            WorkerFailure::Stopped => Shortage::NameLookup,
        })),
    }
}

#[cfg(test)]
mod tests;
