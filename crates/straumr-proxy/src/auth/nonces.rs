//! What a login knows of its proxy's Digest nonces. One of these is shared by the
//! memory of the login and by every request made with it, so that a request that
//! waited, or had no turn yet, decides by what the others have learned since.
//!
//! Replies come in any order. A request therefore keeps what was known when it was
//! made, and its reply can neither use up nor undo what a later success or another
//! challenge has changed.
use super::digest::Session;
use crate::{Credentials, Result, locks::NoncesLock};
use std::sync::Arc;
use straumr_base::RankedGuard;
use straumr_crypto::rng::EntropySource;

#[derive(Default)]
pub(crate) struct Nonces(NoncesLock<Known>);

#[derive(Default)]
struct Known {
    current: Option<Arc<Session>>,
    renewal: Renewal,
    /// The number of successes.
    generation: u64,
}
#[derive(Default, PartialEq, Eq)]
enum Renewal {
    #[default]
    Available,
    Renewed,
    Exhausted,
}
impl Known {
    fn is_current(&self, session: &Arc<Session>) -> bool {
        (self.current.as_ref()).is_some_and(|current| Arc::ptr_eq(current, session))
    }
    fn publish(&mut self, offer: Session) {
        let offer = match &self.current {
            Some(current) => offer.counting_with(current),
            None => offer,
        };
        self.current = Some(Arc::new(offer));
    }
    fn answer(&self) -> Option<Answer> {
        Some(Answer {
            session: self.current.clone()?,
            generation: self.generation,
            renewed: self.renewal != Renewal::Available,
        })
    }
}

/// What was known when a request without a Digest answer was made.
#[derive(Clone)]
pub(crate) struct Seen {
    current: Option<Arc<Session>>,
    generation: u64,
}

/// The nonce that one request is answered with, and what was known then.
pub(crate) struct Answer {
    session: Arc<Session>,
    generation: u64,
    /// It is the one renewal.
    renewed: bool,
}
impl Answer {
    pub fn authorization(
        &self,
        login: &Credentials,
        method: &str,
        uri: &str,
        entropy: &dyn EntropySource,
    ) -> Result<http::HeaderValue> {
        self.session.authorization(login, method, uri, entropy)
    }
}

/// Which nonce to answer a challenge with, once it is this request's turn.
pub(crate) enum Next {
    /// The one that is known by then.
    Current,
    /// This one, if nothing has happened since the request that brought it, or if
    /// nothing is known, as after the refusals were cleared.
    Offer { session: Box<Session>, seen: Seen },
}

/// What a 407 says to a Digest answer.
pub(crate) enum Stale {
    Refused,
    Exhausted,
    Again,
}

impl Nonces {
    fn lock(&self) -> RankedGuard<'_, Known> {
        self.0.lock()
    }
    /// Whether the proxy has asked for Digest. Basic is not sent to it any more.
    pub fn wants_digest(&self) -> bool {
        self.lock().current.is_some()
    }
    /// A Basic head may have been prepared before a concurrent request
    /// learned that this proxy wants Digest. Check again at the write.
    pub fn allow_basic(&self) -> Result<()> {
        if self.wants_digest() {
            Err(crate::Error::AuthenticationRequired)
        } else {
            Ok(())
        }
    }
    /// The renewal is used up without a success. Forgetting that would allow another.
    pub fn is_spent(&self) -> bool {
        self.lock().renewal != Renewal::Available
    }
    pub fn is_exhausted(&self) -> bool {
        self.lock().renewal == Renewal::Exhausted
    }
    pub fn look(&self) -> Seen {
        let known = self.lock();
        Seen {
            current: known.current.clone(),
            generation: known.generation,
        }
    }
    /// For a request that goes out before the proxy asks.
    pub fn unasked(&self) -> Option<Answer> {
        self.lock().answer()
    }
    pub fn answer(&self, next: Next) -> Option<Answer> {
        let mut known = self.lock();
        if let Next::Offer { session, seen } = next {
            let untouched = known.generation == seen.generation
                && match (&known.current, &seen.current) {
                    (Some(now), Some(then)) => Arc::ptr_eq(now, then),
                    (None, None) => true,
                    _ => false,
                };
            let same = (known.current.as_ref()).is_some_and(|current| current.is_same(&session));
            if known.current.is_none() || (untouched && !same) {
                known.publish(*session);
            }
        }
        known.answer()
    }
    /// A challenge to a request without a Digest answer. It says nothing about any
    /// nonce, and gives no new renewal.
    pub fn offered(&self, session: Session, seen: &Seen) -> Next {
        let mut known = self.lock();
        if known.current.is_none() {
            known.publish(session.afresh());
        }
        Next::Offer {
            session: Box::new(session),
            seen: seen.clone(),
        }
    }
    /// A challenge to this answer.
    pub fn challenged(&self, answer: &Answer, offer: Session, stale: bool) -> Stale {
        let mut known = self.lock();
        if !stale && !answer.session.proven() {
            return Stale::Refused;
        }
        // An answer from before the last success is about none of what came after.
        if answer.generation == known.generation {
            if answer.renewed {
                known.renewal = Renewal::Exhausted;
                return Stale::Exhausted;
            }
            // A late challenge to the original nonce cannot lift exhaustion.
            if known.renewal == Renewal::Available {
                known.renewal = Renewal::Renewed;
            }
        }
        if known.current.is_none() || known.is_current(&answer.session) {
            known.publish(offer.counting_with(&answer.session));
        }
        Stale::Again
    }
    pub fn succeeded(&self, answer: &Answer) {
        let mut known = self.lock();
        answer.session.prove();
        known.generation += 1;
        known.renewal = Renewal::Available;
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
        let value = answer.authorization(&login, "GET", "/", &straumr_crypto::rng::OsRng);
        value.unwrap().to_str().unwrap().to_owned()
    }
    fn uses(answer: &Answer, nonce: &str, count: u32) {
        let text = header(answer);
        assert!(
            text.contains(&format!("nonce=\"{nonce}\", nc={count:08x}")),
            "{text}"
        );
    }
    /// A login that worked with this nonce.
    fn proven(nonce: &str) -> Nonces {
        let nonces = Nonces::default();
        nonces.offered(offer(nonce), &nonces.look());
        nonces.succeeded(&nonces.unasked().unwrap());
        nonces
    }
    fn stale(nonces: &Nonces, answer: &Answer, next: &str) -> Stale {
        nonces.challenged(answer, offer(next), true)
    }

    #[test]
    fn a_renewal_is_one_whatever_asks_for_the_next_nonce() {
        let nonces = Nonces::default();
        assert!(!nonces.wants_digest());
        let next = nonces.offered(offer("a"), &nonces.look());
        assert!(nonces.wants_digest(), "known before it is answered");
        let first = nonces.answer(next).unwrap();
        uses(&first, "a", 1);
        assert!(matches!(stale(&nonces, &first, "b"), Stale::Again));
        assert!(nonces.is_spent());
        // A connection that begins without a login brings the next challenge.
        let next = nonces.offered(offer("c"), &nonces.look());
        let second = nonces.answer(next).unwrap();
        uses(&second, "c", 1);
        assert!(matches!(stale(&nonces, &second, "d"), Stale::Exhausted));
        assert!(nonces.is_exhausted());
        assert!(matches!(stale(&nonces, &first, "e"), Stale::Again));
        assert!(nonces.is_exhausted());
    }

    #[test]
    fn a_count_belongs_to_its_nonce() {
        let nonces = proven("a");
        uses(&nonces.unasked().unwrap(), "a", 1);
        let next = nonces.offered(offer("a"), &nonces.look());
        let answer = nonces.answer(next).unwrap();
        uses(&answer, "a", 2);
        // Also if the proxy calls it stale and hands it out again.
        assert!(matches!(stale(&nonces, &answer, "a"), Stale::Again));
        uses(&nonces.unasked().unwrap(), "a", 3);
        // Or with another challenge around it.
        let text = b"Digest realm=other, nonce=a, qop=auth";
        let other = Session::pick(&Challenges::new([&text[..]])).unwrap().0;
        let answer = nonces
            .answer(nonces.offered(other, &nonces.look()))
            .unwrap();
        uses(&answer, "a", 4);
        assert!(header(&answer).contains("realm=\"other\""));
    }

    /// Both answers with a nonce can meet its end. That is one renewal.
    #[test]
    fn requests_under_way_share_a_renewal() {
        let nonces = Nonces::default();
        nonces.offered(offer("a"), &nonces.look());
        let (one, two) = (nonces.unasked().unwrap(), nonces.unasked().unwrap());
        assert!(matches!(stale(&nonces, &one, "b"), Stale::Again));
        assert!(matches!(stale(&nonces, &two, "c"), Stale::Again));
        let next = nonces.unasked().unwrap();
        uses(&next, "b", 1);
        assert!(matches!(stale(&nonces, &next, "d"), Stale::Exhausted));
    }

    /// A proxy with a new nonce after every success makes a good password look
    /// stale twice. The success that was under way says better.
    #[test]
    fn a_success_under_way_lifts_an_exhausted_renewal() {
        let nonces = proven("n");
        let (one, two) = (nonces.unasked().unwrap(), nonces.unasked().unwrap());
        assert!(matches!(stale(&nonces, &one, "m"), Stale::Again));
        assert!(matches!(stale(&nonces, &two, "m"), Stale::Again));
        let (one, two) = (nonces.unasked().unwrap(), nonces.unasked().unwrap());
        assert!(matches!(stale(&nonces, &two, "p"), Stale::Exhausted));
        assert!(nonces.is_exhausted());
        nonces.succeeded(&one);
        assert!(!nonces.is_exhausted() && !nonces.is_spent());
    }

    #[test]
    fn a_late_reply_does_not_use_up_a_later_renewal() {
        let nonces = proven("n");
        let (one, late) = (nonces.unasked().unwrap(), nonces.unasked().unwrap());
        assert!(matches!(stale(&nonces, &one, "m"), Stale::Again));
        nonces.succeeded(&nonces.unasked().unwrap());
        assert!(matches!(stale(&nonces, &late, "m"), Stale::Again));
        assert!(!nonces.is_spent());
        let again = nonces.answer(Next::Current).unwrap();
        uses(&again, "m", 1);
        assert!(matches!(stale(&nonces, &again, "p"), Stale::Again));
        uses(&nonces.unasked().unwrap(), "p", 1);

        // Unless nobody has noticed the end of its nonce: then the offer is news.
        let nonces = proven("n");
        let (one, late) = (nonces.unasked().unwrap(), nonces.unasked().unwrap());
        nonces.succeeded(&one);
        assert!(matches!(stale(&nonces, &late, "m"), Stale::Again));
        assert!(!nonces.is_spent());
        uses(&nonces.unasked().unwrap(), "m", 1);
    }

    /// An offer is as old as the request that it answers.
    #[test]
    fn an_offer_that_was_overtaken_is_not_taken_up() {
        // By the time of its reply.
        let nonces = proven("n");
        let seen = nonces.look();
        assert!(matches!(
            stale(&nonces, &nonces.unasked().unwrap(), "m"),
            Stale::Again
        ));
        nonces.succeeded(&nonces.unasked().unwrap());
        assert!(matches!(
            stale(&nonces, &nonces.unasked().unwrap(), "p"),
            Stale::Again
        ));
        let next = nonces.offered(offer("m"), &seen);
        uses(&nonces.answer(next).unwrap(), "p", 1);

        // By a success with the nonce that is still the current one.
        let nonces = proven("n");
        let next = nonces.offered(offer("m"), &nonces.look());
        nonces.succeeded(&nonces.unasked().unwrap());
        uses(&nonces.answer(next).unwrap(), "n", 1);

        // While it waited for its turn.
        let nonces = proven("n");
        let next = nonces.offered(offer("n"), &nonces.look());
        assert!(matches!(
            stale(&nonces, &nonces.unasked().unwrap(), "m"),
            Stale::Again
        ));
        let answer = nonces.answer(next).unwrap();
        uses(&answer, "m", 1);
        assert!(answer.renewed);
    }

    /// What one connection was offered goes with it to the login that begins anew,
    /// and nothing else does.
    #[test]
    fn an_offer_outlives_cleared_refusals() {
        let old = proven("n");
        let next = old.offered(offer("m"), &old.look());
        let new = Nonces::default();
        let answer = new.answer(next).unwrap();
        uses(&answer, "m", 1);
        let next = old.offered(offer("n"), &old.look());
        let new = Nonces::default();
        assert!(!new.answer(next).unwrap().session.proven());
    }

    #[test]
    fn a_wrong_answer_is_refused_unless_its_nonce_has_worked() {
        let nonces = Nonces::default();
        nonces.offered(offer("a"), &nonces.look());
        let answer = nonces.unasked().unwrap();
        let refused = nonces.challenged(&answer, offer("b"), false);
        assert!(matches!(refused, Stale::Refused));
        assert!(!nonces.is_spent());
        nonces.succeeded(&answer);
        let answer = nonces.unasked().unwrap();
        let again = nonces.challenged(&answer, offer("b"), false);
        assert!(matches!(again, Stale::Again));
    }
}
