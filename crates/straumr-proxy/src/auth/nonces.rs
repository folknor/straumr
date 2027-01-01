//! What a login knows of its proxy's Digest nonces. One of these is shared by the
//! memory of the login and by every request made with it, so that a request that
//! waited, or had no turn yet, decides by what the others have learned since.
//!
//! A request that the proxy has challenged answers that challenge, unless it is known to be
//! rejected, and not one that another connection got: a proxy can bind its nonces to connections, and takes the
//! answer to a foreign one for a wrong password. A request that goes out before it is
//! asked uses the preferred challenge, which another connection got. Until that is proven, a
//! request that can answer a challenge of its own goes out without a login instead, unless a
//! handshake of the login has come to the end of its limits. All of them share the count of a nonce, what a success has proved, what was rejected, and the one renewal.
//!
//! Replies come in any order, so an offer can be older than the rejection of the same
//! challenge. All that is certain is that the proxy made it after the request began.
//! That is what [`Seen`] is for. Which of two challenges is the newer one, nobody can tell.
use super::digest::{Session, Shared};
use crate::credentials::Credentials;
use crate::error::HandshakeResult as Result;
use crate::locks::NoncesLock;
use crate::tuning::login::IDLE_NONCES;
use std::sync::{
    Arc, OnceLock,
    atomic::{AtomicBool, Ordering::Relaxed},
};
use straumr_base::RankedGuard;
use straumr_base::entropy::EntropySource;

#[derive(Debug, Default, Clone, Copy, Eq, PartialEq, Hash, Ord, PartialOrd)]
struct Generation(u64);

/// How many rejections were known when a request began, or the number of a rejection. A
/// request that began after a rejection can only bring an offer from after it.
#[derive(Debug, Default, Clone, Copy, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub(crate) struct Seen(u64);

/// A challenge from when the proxy made it until it rejects an answer to it. All who were
/// offered the same one have the same instance, so a success of one counts for all. If the
/// proxy comes back to it after a rejection, that is another instance.
///
/// It changes only under the lock of its [`Nonces`].
struct Instance {
    session: Session,
    home: Arc<Home>,
    /// A request answered with it was let through, so the password is right
    /// and a later 407 only means the nonce has gone.
    proven: AtomicBool,
    /// The first time that this was learned.
    rejected: OnceLock<Seen>,
}
impl Instance {
    fn is_live(&self) -> bool {
        self.rejected.get().is_none()
    }
    fn is_proven(&self) -> bool {
        self.proven.load(Relaxed)
    }
}
/// The identity of a [`Nonces`].
#[derive(Default)]
struct Home;

#[derive(Default)]
pub(crate) struct Nonces(NoncesLock<Known>);

#[derive(Default)]
struct Known {
    home: Arc<Home>,
    /// For requests that were not asked yet. Always live.
    preferred: Option<Arc<Instance>>,
    /// The last instance of each challenge, the last one offered at the end.
    instances: Vec<Arc<Instance>>,
    /// The counts of the nonces. They outlive the instances, as a proxy can hand out
    /// one nonce in many challenges.
    counts: Vec<Arc<Shared>>,
    renewal: Renewal,
    /// The number of successes.
    generation: Generation,
    rejections: Seen,
    /// A handshake of this login has come to the end of its limits. One more round trip can be
    /// what does not fit, so the preferred challenge is used unproven from then on.
    confined: bool,
}
#[derive(Default, PartialEq, Eq)]
enum Renewal {
    #[default]
    Available,
    Renewed,
    Exhausted,
}
/// Keeps what somebody uses, and the newest of the others. What gets idle stays until the
/// next offer.
fn trim<T>(list: &mut Vec<Arc<T>>) {
    let idle = |item: &Arc<T>| Arc::strong_count(item) == 1;
    let mut excess = (list.iter().filter(|item| idle(item)).count()).saturating_sub(IDLE_NONCES);
    list.retain(|item| {
        let drops = excess > 0 && idle(item);
        excess -= usize::from(drops);
        !drops
    });
}
impl Known {
    /// For whoever has no live challenge of its own.
    fn alternative(&self) -> Option<Arc<Instance>> {
        let live = || self.instances.iter().rev().find(|known| known.is_live());
        self.preferred.as_ref().or_else(live).cloned()
    }
    /// The live instance to answer this offer with. `seen` is of the request that brought it,
    /// and `answered` is the instance that the request had an answer to.
    fn issue(&mut self, mut offer: Session, seen: Seen, answered: Option<&Arc<Instance>>) -> Offer {
        if let Some(at) = (self.counts.iter()).position(|known| offer.count_with(known)) {
            self.counts.remove(at);
        }
        self.counts.push(Arc::clone(offer.shared()));
        let issued = Offer {
            instance: self.instance(&offer, seen, answered),
            asked: offer,
        };
        trim(&mut self.instances);
        trim(&mut self.counts);
        issued
    }
    fn instance(
        &mut self,
        offer: &Session,
        seen: Seen,
        answered: Option<&Arc<Instance>>,
    ) -> Arc<Instance> {
        let same = |known: &Arc<Instance>| known.session.is_same(offer);
        if let Some(at) = self.instances.iter().position(same) {
            let last = &self.instances[at];
            if let Some(&rejected) = last.rejected.get() {
                let is_new = seen >= rejected || answered.is_some_and(|of| Arc::ptr_eq(of, last));
                if !is_new && let Some(other) = self.alternative() {
                    return other;
                }
                self.instances.remove(at);
            } else {
                let last = self.instances.remove(at);
                self.instances.push(Arc::clone(&last));
                return last;
            }
        }
        let made = Arc::new(Instance {
            session: offer.clone(),
            home: Arc::clone(&self.home),
            proven: AtomicBool::new(false),
            rejected: OnceLock::new(),
        });
        self.instances.push(Arc::clone(&made));
        made
    }
    /// Whether a request that was not asked yet is better off asked. The proxy can have bound the
    /// preferred challenge to the connection that got it, and a refusal of the answer is one of the
    /// password, see [`Nonces::challenged`].
    fn is_better_asked(&self, follow_up: FollowUp) -> bool {
        let unproven = self.preferred.as_ref().is_some_and(|p| !p.is_proven());
        follow_up == FollowUp::Possible && !self.confined && unproven
    }
    fn answer(&self, offer: Option<Arc<Instance>>) -> Option<Answer> {
        let own = offer.as_ref().filter(|own| own.is_live()).cloned();
        Some(Answer {
            used: own.or_else(|| self.preferred.clone())?,
            offer,
            generation: self.generation,
            renewed: self.renewal != Renewal::Available,
            seen: self.rejections,
        })
    }
}

/// Whether a request that the proxy challenges can be followed by one that answers that.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum FollowUp {
    Possible,
    /// It is forwarded, and HTTP does not repeat it, or it is the last that a login may have.
    None,
}

/// What a request that was not asked yet goes out with. The last two have with them what the
/// challenge to it is held against.
pub(crate) enum Opening {
    Digest(Answer),
    /// No login, though the proxy wants Digest. Basic must not go to it.
    Ask(Seen),
    /// Nobody has seen a Digest challenge.
    Unknown(Seen),
}

/// A challenge to one request, which stays its own until it is answered.
pub(crate) struct Offer {
    asked: Session,
    /// It is another one if `asked` is from before its rejection.
    instance: Arc<Instance>,
}

/// The challenge that one request is answered with, and what was known then.
pub(crate) struct Answer {
    used: Arc<Instance>,
    /// What the proxy asked this request for. It is used as long as it is live. None goes out
    /// before the proxy asks.
    offer: Option<Arc<Instance>>,
    generation: Generation,
    /// It is the one renewal.
    renewed: bool,
    seen: Seen,
}
impl Answer {
    #[cfg(feature = "http-connector")]
    pub(super) fn check_user(&self, login: &Credentials) -> Result<()> {
        self.used.session.literal_user(login).map(drop)
    }
    #[cfg(feature = "http-connector")]
    pub(super) fn seen(&self) -> Seen {
        self.seen
    }

    pub fn authorization(
        &self,
        login: &Credentials,
        method: &str,
        uri: &str,
        entropy: &dyn EntropySource,
    ) -> Result<http::HeaderValue> {
        (self.used.session).authorization(login, method, uri, entropy)
    }
}

/// What a 407 says to a Digest answer.
pub(crate) enum Stale {
    Refused,
    Exhausted,
    Again(Offer),
}

impl Nonces {
    fn lock(&self) -> RankedGuard<'_, Known> {
        self.0.lock()
    }
    /// Whether the proxy has asked for Digest. Basic is not sent to it any more.
    pub fn wants_digest(&self) -> bool {
        self.lock().preferred.is_some()
    }
    /// The renewal is used up without a success. Forgetting that would allow another.
    pub fn is_spent(&self) -> bool {
        self.lock().renewal != Renewal::Available
    }
    pub fn is_exhausted(&self) -> bool {
        self.lock().renewal == Renewal::Exhausted
    }
    pub fn look(&self) -> Seen {
        self.lock().rejections
    }
    /// For a request that goes out before the proxy asks.
    pub fn opening(&self, follow_up: FollowUp) -> Opening {
        let known = self.lock();
        if known.is_better_asked(follow_up) {
            return Opening::Ask(known.rejections);
        }
        (known.answer(None)).map_or(Opening::Unknown(known.rejections), Opening::Digest)
    }
    /// A handshake of this login has come to the end of its limits.
    pub fn confine(&self) {
        self.lock().confined = true;
    }
    /// The answer of a request that goes out before the proxy asks and has no follow-up.
    #[cfg(any(test, feature = "http-connector"))]
    pub fn unasked(&self) -> std::result::Result<Answer, Seen> {
        let known = self.lock();
        known.answer(None).ok_or(known.rejections)
    }
    /// For a prepared answer of which nothing has gone out. The request counts as made now, and
    /// so does what its reply will be held against. That is no part of what is sent, so an answer
    /// to the same instance keeps its header and its count. With another one it has to be made
    /// again, from what this returns. The instance decides and not the text of the nonce: the same
    /// nonce can come with another realm or algorithm.
    ///
    /// Whoever was asked already has an answer in any case.
    pub fn refresh(&self, prepared: &mut Answer, follow_up: FollowUp) -> Option<Opening> {
        let known = self.lock();
        let now = known.answer(prepared.offer.clone())?;
        if !Arc::ptr_eq(&now.used, &prepared.used) {
            let asks = prepared.offer.is_none() && known.is_better_asked(follow_up);
            return Some(if asks {
                Opening::Ask(known.rejections)
            } else {
                Opening::Digest(now)
            });
        }
        *prepared = now;
        None
    }
    /// Once it is the turn of the request, whose login may have begun anew since the offer.
    /// Then the challenge itself goes with it, and the count of its nonce unless the new login
    /// has one already, as the proxy has seen the numbers. No proof does, and no rejection.
    pub fn answer(&self, Offer { asked, instance }: Offer) -> Answer {
        let mut known = self.lock();
        let offer = if Arc::ptr_eq(&instance.home, &known.home) {
            instance
        } else {
            known.issue(asked, Seen::default(), None).instance
        };
        // There is a preferred one wherever something was offered or rejected.
        let preferred = known.preferred.get_or_insert_with(|| Arc::clone(&offer));
        let used = if offer.is_live() { &offer } else { preferred };
        Answer {
            used: Arc::clone(used),
            generation: known.generation,
            renewed: known.renewal != Renewal::Available,
            seen: known.rejections,
            offer: Some(offer),
        }
    }
    /// A challenge to a request without a Digest answer. It says nothing about any
    /// nonce, and gives no new renewal.
    pub fn offered(&self, offer: Session, seen: Seen) -> Offer {
        let mut known = self.lock();
        let issued = known.issue(offer, seen, None);
        known
            .preferred
            .get_or_insert_with(|| Arc::clone(&issued.instance));
        issued
    }
    /// A challenge to this answer.
    ///
    /// Without `stale` it refuses the password, as RFC 7616 has it. Only a challenge that has worked
    /// counts as over instead, which is our own reading. The refusal holds also if the challenge was one that another connection got, and then a proxy that breaks
    /// the RFC can block a password that is right. Taking such a refusal for the end of a nonce would be
    /// worse: a proxy can let some requests through without a look at the password. Each of those
    /// successes would allow another renewal, so a wrong password would go out without end.
    pub fn challenged(&self, answer: &Answer, offer: Session, stale: bool) -> Stale {
        let mut known = self.lock();
        if !stale && !answer.used.is_proven() {
            return Stale::Refused;
        }
        // An answer from before the last success is about none of what came after.
        let charged = answer.generation == known.generation;
        if charged && answer.renewed {
            known.renewal = Renewal::Exhausted;
        } else if charged && known.renewal == Renewal::Available {
            // A late challenge to the original nonce cannot lift exhaustion.
            known.renewal = Renewal::Renewed;
        }
        let next = Seen(known.rejections.0 + 1);
        if answer.used.rejected.set(next).is_ok() {
            known.rejections = next;
        }
        // Before the offer is looked at, which must not lead back to it.
        known.preferred.take_if(|preferred| !preferred.is_live());
        let issued = known.issue(offer, answer.seen, Some(&answer.used));
        known
            .preferred
            .get_or_insert_with(|| Arc::clone(&issued.instance));
        if charged && answer.renewed {
            // Nobody goes on for now. If a success under way changes that, the nonce is over
            // all the same.
            return Stale::Exhausted;
        }
        Stale::Again(issued)
    }
    pub fn succeeded(&self, answer: &Answer) {
        let mut known = self.lock();
        answer.used.proven.store(true, Relaxed);
        known.generation.0 += 1;
        known.renewal = Renewal::Available;
        // One that works stays, so that heads that wait are not made again for nothing.
        if answer.used.is_live() && !known.preferred.as_ref().is_some_and(|p| p.is_proven()) {
            known.preferred = Some(Arc::clone(&answer.used));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::Challenges;

    fn offer(nonce: &str) -> Session {
        let text = format!("Digest realm=r, nonce={nonce}, qop=auth");
        Session::pick(&Challenges::new([text.as_bytes()]))
            .unwrap()
            .0
    }
    fn header(answer: &Answer) -> String {
        let login = Credentials::new("u", "p");
        let value = answer.authorization(&login, "GET", "/", &straumr_base::entropy::OsRng);
        value.unwrap().to_str().unwrap().to_owned()
    }
    fn uses(answer: &Answer, nonce: &str, count: u32) {
        let text = header(answer);
        assert!(
            text.contains(&format!("nonce=\"{nonce}\", nc={count:08x}")),
            "{text}"
        );
    }
    /// What is preferred is live, and each challenge and each nonce is known once.
    fn sound(nonces: &Nonces) {
        let known = nonces.lock();
        assert!(known.preferred.as_ref().is_none_or(|p| p.is_live()));
        for (i, one) in known.instances.iter().enumerate() {
            let mut rest = known.instances[i + 1..].iter();
            assert!(rest.all(|other| !one.session.is_same(&other.session)));
        }
    }
    /// The answer to a challenge that came with the end of another nonce.
    fn renewed(nonces: &Nonces, answer: &Answer, next: &str) -> Answer {
        let Stale::Again(offer) = stale(nonces, answer, next) else {
            panic!("no renewal")
        };
        nonces.answer(offer)
    }
    /// A login that worked with this nonce.
    fn proven(nonce: &str) -> Nonces {
        let nonces = Nonces::default();
        nonces.offered(offer(nonce), nonces.look());
        nonces.succeeded(&unasked(&nonces));
        nonces
    }
    fn unasked(nonces: &Nonces) -> Answer {
        nonces.unasked().expect("a challenge")
    }
    /// The other answer that a request without a follow-up has by now.
    fn anew(nonces: &Nonces, prepared: &mut Answer) -> Option<Answer> {
        nonces
            .refresh(prepared, FollowUp::None)
            .map(|opening| match opening {
                Opening::Digest(answer) => answer,
                Opening::Ask(_) | Opening::Unknown(_) => panic!("nobody can ask it"),
            })
    }
    fn stale(nonces: &Nonces, answer: &Answer, next: &str) -> Stale {
        let verdict = nonces.challenged(answer, offer(next), true);
        sound(nonces);
        verdict
    }

    #[test]
    fn a_renewal_is_one_whatever_asks_for_the_next_nonce() {
        let nonces = Nonces::default();
        assert!(!nonces.wants_digest());
        let next = nonces.offered(offer("a"), nonces.look());
        assert!(nonces.wants_digest(), "known before it is answered");
        let first = nonces.answer(next);
        uses(&first, "a", 1);
        assert!(matches!(stale(&nonces, &first, "b"), Stale::Again(_)));
        assert!(nonces.is_spent());
        // A connection that begins without a login brings the next challenge.
        let next = nonces.offered(offer("c"), nonces.look());
        let second = nonces.answer(next);
        uses(&second, "c", 1);
        assert!(matches!(stale(&nonces, &second, "d"), Stale::Exhausted));
        assert!(nonces.is_exhausted());
        assert!(matches!(stale(&nonces, &first, "e"), Stale::Again(_)));
        assert!(nonces.is_exhausted());
    }

    #[test]
    fn a_count_belongs_to_its_nonce() {
        let nonces = proven("a");
        uses(&unasked(&nonces), "a", 1);
        let next = nonces.offered(offer("a"), nonces.look());
        let answer = nonces.answer(next);
        uses(&answer, "a", 2);
        // Also if the proxy calls it stale and hands it out again.
        assert!(matches!(stale(&nonces, &answer, "a"), Stale::Again(_)));
        uses(&unasked(&nonces), "a", 3);
        // Or with another challenge around it.
        let text = b"Digest realm=other, nonce=a, qop=auth";
        let other = Session::pick(&Challenges::new([&text[..]])).unwrap().0;
        let answer = nonces.answer(nonces.offered(other, nonces.look()));
        uses(&answer, "a", 4);
        assert!(header(&answer).contains("realm=\"other\""));
    }

    /// Both answers with a nonce can meet its end. That is one renewal, and each goes on with
    /// its own challenge.
    #[test]
    fn requests_under_way_share_a_renewal() {
        let nonces = Nonces::default();
        drop(nonces.offered(offer("a"), nonces.look()));
        let (one, two) = (unasked(&nonces), unasked(&nonces));
        let (mut one, mut two) = (renewed(&nonces, &one, "b"), renewed(&nonces, &two, "c"));
        for (answer, nonce) in [(&mut one, "b"), (&mut two, "c")] {
            uses(answer, nonce, 1);
            assert!(anew(&nonces, answer).is_none());
        }
        uses(&unasked(&nonces), "b", 2);
        assert!(matches!(stale(&nonces, &two, "d"), Stale::Exhausted));
    }

    /// A proxy with a new nonce after every success makes a good password look
    /// stale twice. The success that was under way says better.
    #[test]
    fn a_success_under_way_lifts_an_exhausted_renewal() {
        let nonces = proven("n");
        let (one, two) = (unasked(&nonces), unasked(&nonces));
        assert!(matches!(stale(&nonces, &one, "m"), Stale::Again(_)));
        assert!(matches!(stale(&nonces, &two, "m"), Stale::Again(_)));
        let (one, two) = (unasked(&nonces), unasked(&nonces));
        assert!(matches!(stale(&nonces, &two, "p"), Stale::Exhausted));
        assert!(nonces.is_exhausted());
        nonces.succeeded(&one);
        assert!(!nonces.is_exhausted() && !nonces.is_spent());
        // And the nonce that was called stale is not used again.
        uses(&unasked(&nonces), "p", 1);
    }

    #[test]
    fn a_late_reply_does_not_use_up_a_later_renewal() {
        let nonces = proven("n");
        let (one, late) = (unasked(&nonces), unasked(&nonces));
        assert!(matches!(stale(&nonces, &one, "m"), Stale::Again(_)));
        nonces.succeeded(&unasked(&nonces));
        let again = renewed(&nonces, &late, "m");
        assert!(!nonces.is_spent());
        uses(&again, "m", 1);
        assert!(matches!(stale(&nonces, &again, "p"), Stale::Again(_)));
        uses(&unasked(&nonces), "p", 1);

        // Unless nobody has noticed the end of its nonce: then the offer is news.
        let nonces = proven("n");
        let (one, late) = (unasked(&nonces), unasked(&nonces));
        nonces.succeeded(&one);
        assert!(matches!(stale(&nonces, &late, "m"), Stale::Again(_)));
        assert!(!nonces.is_spent());
        uses(&unasked(&nonces), "m", 1);
    }

    /// A success while an answer waits for its socket allows another renewal. The answer that
    /// begins to go out after that can use it up, and one that had begun before cannot.
    #[test]
    fn an_answer_that_has_not_begun_is_as_new_as_its_first_byte() {
        for unsent in [false, true] {
            let nonces = proven("n");
            assert!(matches!(
                stale(&nonces, &unasked(&nonces), "m"),
                Stale::Again(_)
            ));
            let (one, mut waits) = (unasked(&nonces), unasked(&nonces));
            uses(&waits, "m", 1);
            nonces.succeeded(&one);
            if unsent {
                assert!(anew(&nonces, &mut waits).is_none());
            }
            assert!(matches!(stale(&nonces, &waits, "p"), Stale::Again(_)));
            assert_eq!(nonces.is_spent(), unsent);
            // That itself takes no count.
            uses(&waits, "m", 2);
        }
        let nonces = proven("n");
        let mut waits = unasked(&nonces);
        assert!(matches!(
            stale(&nonces, &unasked(&nonces), "m"),
            Stale::Again(_)
        ));
        let next = anew(&nonces, &mut waits).expect("another nonce");
        uses(&next, "m", 1);
        assert!(next.renewed && !waits.renewed);
        assert!(!nonces.is_exhausted(), "that is no renewal");
        // The same nonce in another challenge, or in the same one again.
        for realm in ["other", "r"] {
            let nonces = proven("a");
            let (one, mut waits) = (unasked(&nonces), unasked(&nonces));
            uses(&waits, "a", 1);
            let text = format!("Digest realm={realm}, nonce=a, qop=auth");
            let again = Session::pick(&Challenges::new([text.as_bytes()]))
                .unwrap()
                .0;
            assert!(matches!(
                nonces.challenged(&one, again, true),
                Stale::Again(_)
            ));
            let next = anew(&nonces, &mut waits).expect("another challenge");
            assert!(next.renewed);
            uses(&next, "a", 2);
            assert!(header(&next).contains(&format!("realm=\"{realm}\"")));
        }
    }

    /// An offer can be as old as the request that it answers.
    #[test]
    fn an_offer_from_before_its_rejection_is_not_taken_up() {
        // By the time of its reply.
        let nonces = proven("n");
        let seen = nonces.look();
        assert!(matches!(
            stale(&nonces, &unasked(&nonces), "m"),
            Stale::Again(_)
        ));
        nonces.succeeded(&unasked(&nonces));
        assert!(matches!(
            stale(&nonces, &unasked(&nonces), "p"),
            Stale::Again(_)
        ));
        let next = nonces.offered(offer("m"), seen);
        uses(&nonces.answer(next), "p", 1);

        // A success with another nonce says nothing about it.
        let nonces = proven("n");
        let next = nonces.offered(offer("m"), nonces.look());
        nonces.succeeded(&unasked(&nonces));
        uses(&nonces.answer(next), "m", 1);

        // While it waited for its turn.
        let nonces = proven("n");
        let next = nonces.offered(offer("n"), nonces.look());
        assert!(matches!(
            stale(&nonces, &unasked(&nonces), "m"),
            Stale::Again(_)
        ));
        let answer = nonces.answer(next);
        uses(&answer, "m", 1);
        assert!(answer.renewed);
    }

    /// What one connection was offered goes with it to the login that begins anew,
    /// and nothing else does.
    #[test]
    fn an_offer_outlives_cleared_refusals() {
        let old = proven("n");
        let next = old.offered(offer("m"), old.look());
        let new = Nonces::default();
        let answer = new.answer(next);
        uses(&answer, "m", 1);
        let next = old.offered(offer("n"), old.look());
        let new = Nonces::default();
        assert!(!new.answer(next).used.is_proven());
    }

    #[test]
    fn a_wrong_answer_is_refused_unless_its_nonce_has_worked() {
        let nonces = Nonces::default();
        drop(nonces.offered(offer("a"), nonces.look()));
        let answer = unasked(&nonces);
        let refused = nonces.challenged(&answer, offer("b"), false);
        assert!(matches!(refused, Stale::Refused));
        assert!(!nonces.is_spent());
        nonces.succeeded(&answer);
        let answer = unasked(&nonces);
        let again = nonces.challenged(&answer, offer("b"), false);
        assert!(matches!(again, Stale::Again(_)));
    }

    /// Who can answer a challenge of its own does not go out with an unproven one of another
    /// connection. It was proven when the head was made, or there was none.
    #[test]
    fn an_unproven_challenge_is_for_those_who_have_no_follow_up() {
        use FollowUp::{None as Last, Possible};
        let begins = |nonces: &Nonces, follow_up| match nonces.opening(follow_up) {
            Opening::Digest(answer) => Some(answer),
            Opening::Ask(_) => None,
            Opening::Unknown(_) => panic!("the proxy has asked for Digest"),
        };
        let nonces = Nonces::default();
        for follow_up in [Possible, Last] {
            assert!(matches!(nonces.opening(follow_up), Opening::Unknown(_)));
        }
        let first = nonces.answer(nonces.offered(offer("a"), nonces.look()));
        assert!(begins(&nonces, Possible).is_none());
        uses(&begins(&nonces, Last).unwrap(), "a", 1);
        nonces.succeeded(&first);
        let proven = begins(&nonces, Possible).unwrap();
        uses(&proven, "a", 2);

        // The nonce ends while heads wait, one of them with an offer that ends as well.
        let [mut can, mut cannot] = [Possible, Last].map(|f| begins(&nonces, f).unwrap());
        let mut asked = nonces.answer(nonces.offered(offer("a"), nonces.look()));
        let own = renewed(&nonces, &proven, "b");
        let changed = nonces.refresh(&mut can, Possible);
        assert!(matches!(changed, Some(Opening::Ask(_))));
        for (answer, follow_up) in [(&mut cannot, Last), (&mut asked, Possible)] {
            let Some(Opening::Digest(answer)) = nonces.refresh(answer, follow_up) else {
                panic!("it has nothing to go out with")
            };
            assert!(Arc::ptr_eq(&answer.used, &own.used));
        }
        nonces.succeeded(&own);
        assert!(begins(&nonces, Possible).is_some());

        // No more waiting for a login whose handshakes do not fit their limits. What is proven
        // has no part in that.
        drop(renewed(&nonces, &own, "c"));
        assert!(begins(&nonces, Possible).is_none());
        nonces.confine();
        uses(&begins(&nonces, Possible).unwrap(), "c", 1);
    }

    /// Equal challenges are one instance, whoever they came to, and whatever is preferred.
    #[test]
    fn a_success_counts_for_all_who_were_offered_the_same() {
        let nonces = proven("a");
        let [x, y, z] = [(); 3].map(|()| unasked(&nonces));
        drop(renewed(&nonces, &x, "b"));
        let (y, z) = (renewed(&nonces, &y, "c"), renewed(&nonces, &z, "c"));
        uses(&y, "c", 1);
        uses(&z, "c", 2);
        nonces.succeeded(&y);
        let again = nonces.challenged(&z, offer("d"), false);
        assert!(matches!(again, Stale::Again(_)));
        assert!(!nonces.is_spent());
    }

    /// Two nonces end, and the reply to the first brings the second, which had its end before.
    #[test]
    fn a_rejected_nonce_leads_to_one_that_was_not() {
        let nonces = proven("a");
        let x = unasked(&nonces);
        let y = nonces.answer(nonces.offered(offer("b"), nonces.look()));
        let y = renewed(&nonces, &y, "c");
        let mut x = renewed(&nonces, &x, "b");
        uses(&x, "c", 1);
        uses(&y, "c", 2);
        uses(&unasked(&nonces), "c", 3);
        // It was its own challenge that led there, and it still does.
        nonces.succeeded(&y);
        assert!(anew(&nonces, &mut x).is_none());
        drop(renewed(&nonces, &y, "d"));
        uses(&anew(&nonces, &mut x).expect("another nonce"), "d", 1);
    }

    /// The proxy hands out the challenge again that it has just rejected.
    #[test]
    fn a_late_reply_finds_the_new_instance_of_its_challenge() {
        for rejected in [false, true] {
            let nonces = proven("a");
            let (one, late) = (unasked(&nonces), unasked(&nonces));
            let second = renewed(&nonces, &one, "a");
            assert!(!second.used.is_proven());
            nonces.succeeded(&second);
            if rejected {
                drop(renewed(&nonces, &second, "b"));
            }
            let next = renewed(&nonces, &late, "a");
            uses(&next, if rejected { "b" } else { "a" }, 1);
            assert_eq!(next.used.is_proven(), !rejected);
        }
    }

    /// Only a request that began after the rejection knows that the proxy came back to it.
    #[test]
    fn a_nonce_can_come_back() {
        for before in [false, true] {
            let nonces = proven("a");
            uses(&unasked(&nonces), "a", 1);
            let old = nonces.look();
            let next = renewed(&nonces, &unasked(&nonces), "b");
            nonces.succeeded(&next);
            let seen = if before { old } else { nonces.look() };
            let answer = nonces.answer(nonces.offered(offer("a"), seen));
            sound(&nonces);
            if before {
                uses(&answer, "b", 1);
            } else {
                uses(&answer, "a", 2);
                assert!(!answer.used.is_proven());
            }
        }
    }

    #[test]
    fn only_idle_challenges_and_counts_are_forgotten() {
        let nonces = proven("n");
        let take = |text: &str| {
            let offer = Session::pick(&Challenges::new([text.as_bytes()]))
                .unwrap()
                .0;
            nonces.answer(nonces.offered(offer, nonces.look()))
        };
        let held = take("Digest realm=r, nonce=held, qop=auth");
        uses(&held, "held", 1);
        uses(&take("Digest realm=r, nonce=c, qop=auth"), "c", 1);
        // Many challenges, one nonce.
        for i in 0..=IDLE_NONCES {
            drop(take(&format!("Digest realm=r{i}, nonce=d, qop=auth")));
        }
        uses(&take("Digest realm=r, nonce=c, qop=auth"), "c", 2);
        for i in 0..3 * IDLE_NONCES {
            drop(take(&format!("Digest realm=r, nonce=d{i}, qop=auth")));
        }
        let known = nonces.lock();
        // With the preferred one, the one that is held and the last, which was in use.
        assert_eq!(known.instances.len(), IDLE_NONCES + 3);
        assert!(known.counts.len() <= known.instances.len() + IDLE_NONCES);
        drop(known);
        uses(&take("Digest realm=r, nonce=held, qop=auth"), "held", 2);
        uses(&take("Digest realm=r, nonce=c, qop=auth"), "c", 1);
        uses(&unasked(&nonces), "n", 1);
    }

    /// The challenge and its count go over to a login that begins anew, and nothing else.
    #[test]
    fn an_offer_is_judged_by_the_login_that_it_is_admitted_to() {
        // The old one has rejected it, and has another instead.
        let old = proven("a");
        uses(&unasked(&old), "a", 1);
        let seen = old.look();
        drop(renewed(&old, &unasked(&old), "b"));
        let next = old.offered(offer("a"), seen);
        let answer = Nonces::default().answer(next);
        uses(&answer, "a", 2);
        assert!(!answer.used.is_proven());

        // The new one has.
        let old = proven("m");
        let next = old.offered(offer("m"), old.look());
        let new = proven("m");
        drop(renewed(&new, &unasked(&new), "n"));
        uses(&new.answer(next), "n", 1);
        sound(&new);
    }
}
