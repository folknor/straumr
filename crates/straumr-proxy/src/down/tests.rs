use super::*;
use crate::Route;
use straumr_base::time::{Remaining, Timeout};
use straumr_test_support::HandClock;

const TTL: Duration = Duration::from_secs(300);
const SECOND: Duration = Duration::from_secs(1);
const MOMENT: Duration = Duration::from_millis(1);

struct Fixture {
    clock: Arc<HandClock>,
    list: DownList,
}
fn fixture() -> Fixture {
    let clock = HandClock::new();
    let list = DownList::new(clock.handle());
    Fixture { clock, list }
}
fn with(share: impl Into<Remaining>) -> Reader {
    Reader {
        ttl: Timeout::After(TTL),
        share: share.into(),
    }
}
fn proxy(host: &str) -> Proxy {
    Proxy::parse(host).unwrap()
}
fn target(host: &str) -> Target {
    Target::new("x", host, 25).unwrap()
}
/// `direct`, or a proxy.
fn routes(hosts: &str) -> Vec<Route> {
    let route = |host| match host {
        "direct" => Route::Direct,
        host => Route::Proxy(proxy(host)),
    };
    hosts.split(' ').map(route).collect()
}
impl Fixture {
    /// The order for a request, by name.
    fn order(&self, hosts: &str, to: Option<&str>, reader: Reader) -> String {
        let routes = routes(hosts);
        // Without a target every proxy would forward the request.
        let to_target = target(to.unwrap_or("o"));
        let order = order_of(&self.list, &to_target, &routes, reader, |_| to.is_some());
        let names: Vec<_> = hosts.split(' ').collect();
        let names: Vec<_> = order.iter().map(|i| names[*i]).collect();
        names.join(" ")
    }
    fn is_behind(&self, reader: Reader) -> bool {
        self.order("p q", None, reader) == "q p"
    }
    fn before(&self, share: impl Into<Remaining>) -> Wait {
        self.list.before(&proxy("p"), share.into())
    }
    /// All of the share, after whatever was before.
    fn waits(&self, share: Duration) -> bool {
        self.before(share).silent(with(share), share).is_some()
    }
    fn opens(&self, to: &str, winner: &str, beaten: &str) -> String {
        self.opens_for(with(SECOND), to, winner, beaten)
    }
    /// Those of whom it is news.
    fn opens_for(&self, reader: Reader, to: &str, winner: &str, beaten: &str) -> String {
        let beaten: Vec<_> = beaten.split(' ').map(|host| (proxy(host), host)).collect();
        let beaten = beaten.iter().map(|(proxy, host)| (proxy, *host));
        let winner = proxy(winner);
        let news = self.list.opened(&target(to), &winner, beaten, reader);
        news.join(" ")
    }
}

#[test]
fn mapped_spellings_share_proxy_and_origin_history() {
    let f = fixture();
    let reader = with(SECOND);
    f.opens("192.0.2.1", "q", "10.0.0.1");
    assert_eq!(
        f.order("[::ffff:10.0.0.1] q", Some("::ffff:192.0.2.1"), reader),
        "q [::ffff:10.0.0.1]"
    );
    assert_eq!(
        f.order("10.0.0.1 q", Some("::192.0.2.1"), reader),
        "10.0.0.1 q"
    );
    f.list.failed(&proxy("10.0.0.1"), reader);
    assert!(f.list.holds(&proxy("[::ffff:10.0.0.1]")));
}

#[test]
fn one_connectors_ttl_does_not_erase_anothers_history() {
    let f = fixture();
    let mut reader = with(SECOND);
    assert!(f.list.failed(&proxy("p"), reader));
    reader.ttl = Timeout::After(Duration::ZERO);
    assert!(!f.is_behind(reader));
    f.clock.advance(TTL * 2);
    assert!(!f.is_behind(with(SECOND)));
    reader.ttl = Timeout::Off;
    assert!(f.is_behind(reader));
}

/// Each wait that is too short by itself makes the silence longer, until that is as long
/// as a single one has to be. A proxy that was heard of starts over.
#[test]
fn short_waits_add_up_until_the_proxy_answers() {
    for (share, needed) in [
        (FAIR_WAIT, 1),
        (FAIR_WAIT - MOMENT, 2),
        (SECOND, 2),
        (SECOND / 2, 3),
        (SECOND / 10, 15),
    ] {
        let f = fixture();
        for _ in 0..2 {
            for n in 1..=needed {
                assert!(!f.is_behind(with(share)));
                // Said once, when it changes something.
                assert_eq!(f.waits(share), n == needed, "{share:?} {n}");
            }
            assert!(f.is_behind(with(share)));
            assert!(!f.waits(share));
            assert!(f.list.answered(&proxy("p")));
            assert!(!f.is_behind(with(share)));
        }
    }
}

/// It is told of the answer that ends what was told before, also if that was over with time.
/// Most often a proxy that is down is not asked sooner.
#[test]
fn an_answer_is_news_after_a_mark() {
    let f = fixture();
    let p = proxy("p");
    let answered = || f.list.answered(&p);
    assert!(!answered());
    f.waits(SECOND);
    assert!(!answered());
    f.list.failed(&p, with(SECOND));
    f.clock.advance(TTL * 2);
    assert!(f.list.failed(&p, with(SECOND)));
    f.clock.advance(TTL * 2);
    assert!(answered() && !answered());
    // Nobody was told of what does not count for whoever found out.
    let never = Reader {
        ttl: Timeout::After(Duration::ZERO),
        share: Remaining::For(SECOND),
    };
    assert!(!f.list.failed(&p, never));
    assert!(!answered());
}

/// Each two are told of once, until that is over for whoever finds the same again.
#[test]
fn a_win_is_news_once() {
    let f = fixture();
    assert_eq!(f.opens("o", "q", "p r p q"), "p r");
    assert_eq!(f.opens("o", "q", "p s"), "s");
    assert_eq!(f.opens("other", "q", "p"), "p");
    // The other way round is something else, and takes the place of that.
    assert_eq!(f.opens("o", "p", "q"), "q");
    assert_eq!(f.opens("o", "q", "p"), "p");
    f.clock.advance(TTL);
    assert_eq!(f.opens("o", "q", "p"), "p");
    let never = Reader {
        ttl: Timeout::After(Duration::ZERO),
        share: Remaining::For(SECOND),
    };
    for target in ["o", "new"] {
        assert_eq!(f.opens_for(never, target, "q", "p"), "");
    }
}

/// What a request with little time has found out says nothing to one with more, and the
/// other way round it does.
#[test]
fn short_waits_count_for_requests_with_as_little_time() {
    let f = fixture();
    while !f.waits(SECOND) {}
    for (share, behind) in [
        (MOMENT, true),
        (SECOND / 2, true),
        (SECOND - MOMENT, true),
        // A little more, as the next request of the same client can have.
        (SECOND + MOMENT, true),
        (SECOND * 5 / 4, false),
        (FAIR_WAIT, false),
    ] {
        assert_eq!(f.is_behind(with(share)), behind, "{share:?}");
    }
    assert!(!f.is_behind(with(Remaining::Unlimited)));
    // One wait that is long enough is for all.
    assert!(f.waits(FAIR_WAIT));
    assert!(f.is_behind(with(Remaining::Unlimited)));

    // The time that a request had and what was left of it for the proxy are two things.
    // Little is left of a lot after a wait for a login: then it takes as much silence as
    // ever.
    let f = fixture();
    let (much, rest) = (with(SECOND * 9), SECOND / 10);
    for n in 1..=15 {
        let behind = f.before(much.share).silent(much, rest);
        assert_eq!(behind, (n == 15).then_some(Mark::Accumulated));
    }
}

/// However many requests wait at the same time, it is one silence.
#[test]
fn waits_side_by_side_are_not_added() {
    let f = fixture();
    let reader = with(SECOND);
    let wave = || {
        let begun = [(); 20].map(|()| f.before(SECOND));
        let ended = begun.map(|wait| wait.silent(reader, SECOND).is_some());
        ended.iter().filter(|behind| **behind).count()
    };
    assert_eq!(wave(), 0);
    assert!(!f.is_behind(reader));
    // The next wave goes on from the first, and only one of it says so.
    assert_eq!(wave(), 1);

    // Many short waits during a long one take nothing from it.
    let f = fixture();
    f.waits(SECOND);
    let long = f.before(SECOND);
    for _ in 0..4 {
        let _ = f.before(SECOND).silent(reader, MOMENT);
    }
    assert!(long.silent(reader, SECOND / 2).is_some());

    // One that ends later and adds up to less leaves the longer row as it is.
    let f = fixture();
    let late = f.before(SECOND);
    f.waits(SECOND);
    let _ = late.silent(reader, MOMENT);
    assert!(f.before(SECOND).silent(reader, SECOND / 2).is_some());
}

/// A wait that went on from a silence which somebody's answer has ended adds nothing, and
/// not to the next one either.
#[test]
fn an_answer_ends_the_silence_for_those_who_still_wait() {
    let f = fixture();
    let reader = with(SECOND);
    f.waits(SECOND);
    let waiting = [(); 2].map(|()| f.before(SECOND));
    f.list.answered(&proxy("p"));
    let [first, second] = waiting;
    assert!(first.silent(reader, SECOND).is_none());
    assert!(!f.list.holds(&proxy("p")));
    f.waits(SECOND);
    assert!(second.silent(reader, SECOND).is_none());
    assert!(f.waits(SECOND));

    // However long the wait, and whatever it was that ended with the answer. Most often
    // that is nothing: a proxy that is in order has no record.
    for waited in [SECOND, FAIR_WAIT * 2] {
        for held in ["nothing", "a wait", "a failure"] {
            let f = fixture();
            match held {
                "a wait" => assert!(!f.waits(SECOND / 2)),
                "a failure" => assert!(f.list.failed(&proxy("p"), reader)),
                _ => {}
            }
            let waiting = f.before(SECOND);
            f.list.answered(&proxy("p"));
            assert!(
                waiting.silent(reader, waited).is_none(),
                "{held} {waited:?}"
            );
            // One that begins after the answer counts.
            assert!(!f.is_behind(reader) && !f.waits(SECOND));
            assert!(f.waits(SECOND));
        }
    }
}

/// What is known of a wait lasts as long as somebody waits, however that ends, and the
/// answer of another proxy is nothing to it.
#[test]
fn nothing_is_left_of_a_wait() {
    let f = fixture();
    let asked = || f.list.known.lock().asked.len();
    let (given_up, waiting) = (f.before(SECOND), f.before(SECOND / 2));
    f.list.answered(&proxy("q"));
    assert_eq!(asked(), 1);
    drop(given_up);
    assert_eq!(asked(), 1);
    assert!(waiting.silent(with(SECOND / 2), FAIR_WAIT).is_some());
    assert_eq!(asked(), 0);
}

/// Who made room for others has not answered.
#[test]
fn a_record_that_made_room_ends_no_wait() {
    let f = fixture();
    f.waits(SECOND);
    let waiting = f.before(SECOND);
    for n in 0..DOWN_CAPACITY {
        f.clock.advance(MOMENT);
        f.list.failed(&proxy(&format!("p{n}")), with(SECOND));
    }
    assert!(!f.list.holds(&proxy("p")));
    assert_eq!(waiting.silent(with(SECOND), FAIR_WAIT), Some(Mark::Single));
}

/// Silence that nobody has asked about for long does not go on. One that was long enough
/// is confirmed by the next wait, and counts for as long as a reader wants it to.
#[test]
fn silence_gets_old() {
    let f = fixture();
    f.waits(SECOND);
    // Under way while it gets old, with and without somebody who begins anew meanwhile.
    for anew in [true, false] {
        let waiting = f.before(SECOND);
        assert!(waiting.chain.is_some());
        f.clock.advance(SHORT_GAP);
        assert!(f.before(SECOND).chain.is_none());
        if anew {
            assert!(f.before(SECOND).silent(with(SECOND), SECOND / 2).is_none());
            assert!(waiting.silent(with(SECOND), SECOND).is_none());
            f.list.answered(&proxy("p"));
            f.waits(SECOND);
        } else {
            assert!(waiting.silent(with(SECOND), SECOND).is_none());
        }
    }
    assert!(f.waits(SECOND));
    let forever = Reader {
        ttl: Timeout::Off,
        share: Remaining::For(SECOND),
    };
    f.clock.advance(TTL * 10);
    assert!(!f.is_behind(with(SECOND)) && f.is_behind(forever));
    assert!(f.waits(SECOND));
    assert!(f.is_behind(with(SECOND)));
}

#[test]
fn the_memory_is_bounded() {
    let f = fixture();
    let reader = with(SECOND);
    let name = |n: usize| format!("p{n}");
    for n in 0..=DOWN_CAPACITY {
        f.list.failed(&proxy(&name(n)), reader);
        f.opens(&name(n), "q", "p");
        f.clock.advance(MOMENT);
    }
    let known = f.list.known.lock();
    assert_eq!(known.proxies.len(), DOWN_CAPACITY);
    let rivals: usize = known.rivals.values().map(Vec::len).sum();
    assert_eq!(rivals, DOWN_CAPACITY);
    drop(known);
    // The oldest made room.
    assert!(!f.list.holds(&proxy(&name(0))) && f.list.holds(&proxy(&name(1))));
    assert_eq!(f.order("p q", Some("p0"), reader), "p q");
    assert_eq!(f.order("p q", Some("p1"), reader), "q p");

    // What is there already needs no room, and one more needs that of one.
    let f = fixture();
    let all: Vec<_> = (0..DOWN_CAPACITY).map(name).collect();
    f.opens("o", "q", &all.join(" "));
    let count = || f.list.known.lock().rivals[&origin_key(&target("o"))].len();
    assert_eq!(count(), DOWN_CAPACITY);
    f.opens("o", "q", &all[3]);
    assert_eq!(count(), DOWN_CAPACITY);
    f.opens("o", "q", "p");
    assert_eq!(count(), DOWN_CAPACITY);
}

/// Who opened a target goes before those that were silent for it, for that target alone
/// and never past a direct route.
#[test]
fn a_winner_goes_first_for_its_target() {
    let f = fixture();
    let reader = with(SECOND);
    f.opens("o", "q", "p r");
    for (hosts, order) in [
        ("p q", "q p"),
        ("p r q", "q p r"),
        ("p s q", "q p s"),
        // It moves no further than it has to, and never back.
        ("s p q", "s q p"),
        ("q s p", "q s p"),
        ("p direct q", "p direct q"),
        ("direct p q direct p", "direct q p direct p"),
        ("p s", "p s"),
    ] {
        assert_eq!(f.order(hosts, Some("o"), reader), order);
        assert_eq!(f.order(hosts, Some("other"), reader), hosts);
        assert_eq!(f.order(hosts, None, reader), hosts);
    }
    // One that could not be reached goes last whatever it has won.
    f.list.failed(&proxy("q"), reader);
    assert_eq!(f.order("p q", Some("o"), reader), "p q");
    f.list.answered(&proxy("q"));
    // And one that goes last anyway is no reason to put anybody first.
    f.list.failed(&proxy("p"), reader);
    assert_eq!(f.order("p s q", Some("o"), reader), "s q p");
    f.list.answered(&proxy("p"));
    // The same host on another port is another target.
    let other = Target::new("x", "o", 26).unwrap();
    let pair = routes("p q");
    assert_eq!(order_of(&f.list, &other, &pair, reader, |_| true), [0, 1]);
    // Neither one that would forward the request has won or lost anything.
    for through in [[true, false], [false, true]] {
        let to = &target("o");
        let through = &through;
        let order = order_of(&f.list, to, &pair, reader, |i| through[i]);
        assert_eq!(order, [0, 1]);
    }

    // An answer of one of the beaten is about that one, and a failure of the winner
    // about all.
    f.list.answered_for(&target("o"), &proxy("p"));
    assert_eq!(f.order("p r q", Some("o"), reader), "p q r");
    f.opens("o", "q", "p");
    f.opens("o", "s", "p");
    f.list.failed_for(&target("o"), &proxy("q"));
    assert_eq!(f.order("p r q", Some("o"), reader), "p r q");
    assert_eq!(f.order("p q s", Some("o"), reader), "s p q");
}

/// What was learned later about the same two holds, and with two winners the resolver's
/// order does.
#[test]
fn winners_among_themselves() {
    let reader = with(SECOND);
    let f = fixture();
    f.opens("o", "p", "q");
    f.opens("o", "q", "p");
    assert_eq!(f.order("p q", Some("o"), reader), "q p");
    assert_eq!(f.order("q p", Some("o"), reader), "q p");
    for first in ["q", "r"] {
        let f = fixture();
        f.opens("o", first, "p");
        f.opens("o", if first == "q" { "r" } else { "q" }, "p");
        assert_eq!(f.order("p q r", Some("o"), reader), "q r p");
        // Both hold, although they were learned from different lists of routes.
        assert_eq!(f.order("p r", Some("o"), reader), "r p");
    }
    // All that can hold does.
    let f = fixture();
    f.opens("o", "q", "r");
    f.opens("o", "r", "p");
    assert_eq!(f.order("p q r", Some("o"), reader), "q r p");
    assert_eq!(f.order("r p q", Some("o"), reader), "q r p");
    // A circle.
    f.opens("o", "p", "q");
    assert_eq!(f.order("p q r", Some("o"), reader), "q r p");
    assert_eq!(f.order("s q r p", Some("o"), reader), "s r p q");
    // The same proxy twice in a list.
    let f = fixture();
    f.opens("o", "p", "p");
    assert!(f.list.known.lock().rivals.is_empty());
}

/// What is learned of others does not keep an older observation alive.
#[test]
fn every_win_has_its_own_age() {
    let f = fixture();
    let reader = with(SECOND);
    f.opens("o", "q", "p");
    f.clock.advance(TTL / 2);
    f.opens("o", "q", "r");
    assert_eq!(f.order("p r q", Some("o"), reader), "q p r");
    f.clock.advance(TTL / 2);
    assert_eq!(f.order("p r q", Some("o"), reader), "p q r");
    assert!(f.list.has_winners(&target("o"), reader));
    assert!(!f.list.has_winners(&target("other"), reader));
    f.clock.advance(TTL / 2);
    assert!(!f.list.has_winners(&target("o"), reader));
}

#[test]
fn settings_short_history() {
    for (gap, marked) in [(SHORT_GAP - MOMENT, true), (SHORT_GAP, false)] {
        let f = fixture();
        let a = Reader {
            ttl: Timeout::After(SECOND),
            share: Remaining::For(SECOND),
        };
        let b = Reader {
            ttl: Timeout::After(SHORT_GAP * 2),
            share: Remaining::For(SECOND),
        };
        assert!(f.before(SECOND).silent(a, SECOND).is_none());
        f.clock.advance(gap);
        assert_eq!(f.before(SECOND).silent(b, SECOND).is_some(), marked);
        assert_eq!(f.is_behind(a), marked);
        assert_eq!(f.is_behind(b), marked);
    }
}

#[test]
fn settings_classes() {
    let tick = Duration::from_nanos(1);
    for (i, t) in BUDGETS.into_iter().enumerate() {
        assert_eq!(class(Remaining::For(t - tick)), i);
        assert_eq!(class(Remaining::For(t)), i + 1);
        assert_eq!(class(Remaining::For(t + tick)), i + 1);
    }
    let guide = straumr_test_support::guide::paragraph_with(
        include_str!("../../../../docs/proxy-discovery.md"),
        "Shorter waits add up",
    );
    let list = BUDGETS.map(|t| t.as_millis().to_string()).join(", ");
    assert!(guide.contains(&format!("Classes start at 0, {list} ms")));
    assert!(guide.contains(&format!("within {} seconds", SHORT_GAP.as_secs())));
}

fn order_of(
    list: &DownList,
    to: &Target,
    routes: &[Route],
    reader: Reader,
    through: impl Fn(usize) -> bool,
) -> Vec<usize> {
    let routes = routes.iter().enumerate();
    let contenders = routes.map(|(position, route)| Contender {
        position,
        proxy: match route {
            Route::Direct => None,
            Route::Proxy(proxy) => Some(proxy.address()),
        },
        compares_tunnels: through(position),
    });
    list.order(to, contenders.collect(), reader)
}
