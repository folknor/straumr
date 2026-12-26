//! Keeps a rejected password from being sent again until the account locks.
use crate::{
    Credentials, Error, Proxy, Result, Scheme,
    auth::{LoginVerdict, Nonces},
    proxy::ProxyAddress,
};
use async_lock::{Mutex as Gate, MutexGuardArc};
use std::{
    sync::{
        Arc, MutexGuard,
        atomic::{AtomicBool, Ordering::SeqCst},
    },
    task::Poll,
    time::Duration,
};
use straumr_base::Lock;
use straumr_http::{Clock, Cutoff};

#[derive(PartialEq, Eq)]
struct Key {
    address: ProxyAddress,
    login: Credentials,
}
/// Decided here, from memory.
const REMEMBERED: Error = Error::AuthenticationRejected { remembered: true };

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum State {
    /// Never seen to work. Attempts go one at a time.
    Unknown,
    /// Seen to work. Nobody waits for a turn or a backoff.
    Proven,
    Refused,
}
struct Login {
    state: State,
    /// Attempts in a row that sent the password and learned nothing.
    doubts: u32,
    not_before: Option<Cutoff>,
}
struct Entry {
    login: Lock<Login>,
    /// Has its own lock, under which one reply is judged as a whole. Whether the
    /// renewals are exhausted is there and nowhere else.
    nonces: Arc<Nonces>,
    gate: Arc<Gate<()>>,
}
impl Entry {
    fn lock(&self) -> MutexGuard<'_, Login> {
        self.login.lock()
    }
    /// The login, unless its credentials are not to be sent.
    fn usable(&self) -> Result<MutexGuard<'_, Login>> {
        let login = self.lock();
        if login.state == State::Refused || self.nonces.is_exhausted() {
            return Err(REMEMBERED);
        }
        Ok(login)
    }
    /// Forgetting it could send a rejected password again, or renew a nonce that
    /// had its renewal.
    ///
    /// For whoever has locked the list, so that nobody new gets hold of it. Those who
    /// have it come first: what they still change is seen after they have let go. And
    /// whoever has the entry can get at the nonces.
    fn is_needed(self: &Arc<Self>, now: std::time::Instant) -> bool {
        if Arc::strong_count(self) > 1 || Arc::strong_count(&self.nonces) > 1 {
            return true;
        }
        let login = self.lock();
        login.state == State::Refused
            || (login.not_before.as_ref()).is_some_and(|end| !end.end().passed(now))
            || self.nonces.is_spent()
    }
}

/// The credentials, if what becomes of them is remembered. Nothing does of the user
/// that SOCKS 4 sends: there is no password, and no reply says that it was right.
/// Attempts with one would take turns for ever.
fn remembered(proxy: &Proxy) -> Option<&Credentials> {
    if proxy.has_custom_authorization() || matches!(proxy.scheme, Scheme::Socks4 | Scheme::Socks4a)
    {
        return None;
    }
    proxy.credentials.as_ref()
}

pub(crate) struct Logins {
    /// Times every backoff. Each is made by one attempt and waited for by
    /// another, whose own clocks may differ.
    clock: Arc<dyn Clock>,
    list: Lock<Vec<(Key, Arc<Entry>)>>,
}
impl Logins {
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self {
            clock,
            list: Lock::default(),
        }
    }
    fn entry(&self, proxy: &Proxy) -> Result<Option<Arc<Entry>>> {
        let Some(login) = remembered(proxy) else {
            return Ok(None);
        };
        let key = Key {
            address: proxy.address(),
            login: login.clone(),
        };
        let now = self.clock.now();
        let mut list = self.list.lock();
        if let Some((_, entry)) = list.iter().find(|(k, _)| *k == key) {
            return Ok(Some(std::sync::Arc::<_>::clone(entry)));
        }
        if list.len() >= crate::tuning::LOGIN_SWEEP {
            // That a proxy wants Digest is worth keeping too, since Basic goes out
            // to one that is not known.
            list.retain(|(_, e)| e.is_needed(now) || e.nonces.wants_digest());
        }
        if list.len() >= crate::tuning::LOGIN_CAPACITY {
            list.retain(|(_, e)| e.is_needed(now));
        }
        if list.len() >= crate::tuning::LOGIN_CAPACITY {
            return Err(Error::LoginCapacity);
        }
        let entry = Arc::new(Entry {
            login: Lock::new(Login {
                state: State::Unknown,
                doubts: 0,
                not_before: None,
            }),
            nonces: Arc::default(),
            gate: Arc::default(),
        });
        list.push((key, std::sync::Arc::<_>::clone(&entry)));
        Ok(Some(entry))
    }
    pub fn refused(&self, proxy: &Proxy) -> bool {
        let Some(credentials) = remembered(proxy) else {
            return false;
        };
        self.list
            .lock()
            .iter()
            .find(|(key, _)| key.address.matches(proxy) && &key.login == credentials)
            .is_some_and(|(_, entry)| entry.usable().is_err())
    }
    pub fn refusal_count(&self) -> usize {
        self.list
            .lock()
            .iter()
            .filter(|(_, entry)| entry.usable().is_err())
            .count()
    }
    pub fn clear_refusal(&self, proxy: &Proxy) -> bool {
        let Some(login) = remembered(proxy) else {
            return false;
        };
        let mut list = self.list.lock();
        let Some(index) = list.iter().position(|(key, entry)| {
            key.address.matches(proxy) && &key.login == login && entry.usable().is_err()
        }) else {
            return false;
        };
        list.swap_remove(index);
        true
    }
    /// What is known of the proxy's nonces, for a login that has no turn to use the
    /// credentials yet, or needs none.
    pub fn nonces(&self, proxy: &Proxy) -> Arc<Nonces> {
        match self.entry(proxy) {
            Ok(Some(entry)) => Arc::clone(&entry.nonces),
            // If the table is full, the wait for a turn will say so.
            _ => Arc::default(),
        }
    }
    /// An attempt that began before this keeps its old entry, so a refusal it
    /// still receives cannot undo the clearing.
    pub fn clear(&self) {
        self.list.lock().clear();
    }
    /// Wait for permission to send the credentials of a proxy. None when it
    /// has none that need one.
    pub async fn admit(&self, proxy: &Proxy, max_backoff: Duration) -> Result<Option<Permit>> {
        loop {
            let Some(entry) = self.entry(proxy)? else {
                return Ok(None);
            };
            let permit = self.turn(&entry, max_backoff).await;
            // The refusals can have been cleared meanwhile. What was learned since is
            // in another entry, and another attempt may have its turn there.
            if self
                .entry(proxy)?
                .is_some_and(|now| Arc::ptr_eq(&now, &entry))
            {
                return permit.map(Some);
            }
        }
    }
    async fn turn(&self, entry: &Arc<Entry>, max_backoff: Duration) -> Result<Permit> {
        let open = |gate| {
            let login = entry.usable()?;
            Ok::<_, Error>((
                login.state,
                login.not_before.clone(),
                Permit {
                    entry: Arc::clone(entry),
                    clock: Arc::clone(&self.clock),
                    max_backoff,
                    gate,
                    pending: false,
                    watched: None,
                },
            ))
        };
        let (state, _, permit) = open(None)?;
        if state == State::Proven {
            return Ok(permit);
        }
        drop(permit);
        // The async gate admits one unproven password attempt at a time,
        // including its backoff. The state mutex is released before waiting.
        let gate = entry.gate.lock_arc().await;
        let (state, not_before, mut permit) = open(Some(gate))?;
        if state == State::Proven {
            // It was shown to work while this one waited. Those behind it need not
            // wait for this one's connection as well.
            permit.pass_turn();
        } else if let Some(end) = not_before {
            end.wait().await;
        }
        Ok(permit)
    }
}

/// Held for one route attempt. Dropping it while the proxy owes an answer to
/// a password that never worked makes the next attempt wait longer.
pub(crate) struct Permit {
    /// That of the list. The permit of a forwarded request ends in the task
    /// of its connection.
    clock: Arc<dyn Clock>,
    max_backoff: Duration,
    entry: Arc<Entry>,
    /// The turn, while nobody else may try this password.
    gate: Option<MutexGuardArc<()>>,
    /// The password was sent and nothing has come back yet.
    pending: bool,
    /// The same where somebody else writes it: whether the stream can have taken any of
    /// the request with the password in it.
    watched: Option<Arc<AtomicBool>>,
}
impl Permit {
    /// Asked right before the password goes out, as another attempt may have
    /// been refused since this one was admitted.
    pub fn check(&self) -> Result<()> {
        self.entry.usable().map(drop)
    }
    /// This attempt sends the password no more, or it is known to work.
    pub fn pass_turn(&mut self) {
        self.gate = None;
    }
    pub fn has_turn(&self) -> bool {
        self.gate.is_some()
    }
    /// Count the first byte of a message carrying the password. TLS reports
    /// accepted plaintext even when pushing the record out stalls or fails.
    pub fn poll_send(
        &mut self,
        write: impl FnOnce() -> Poll<Result<usize>>,
    ) -> Poll<Result<usize>> {
        self.check()?;
        // Stay conservative if the write unwinds. A poll that took nothing
        // cannot undo an earlier short write.
        let previous = std::mem::replace(&mut self.pending, true);
        let written = write();
        if !matches!(written, Poll::Ready(Ok(1..))) {
            self.pending = previous;
        }
        written
    }
    /// The password goes out on a stream that others write to. It is sent once `taken`
    /// is set.
    #[cfg(feature = "http-connector")]
    pub fn watch(&mut self, taken: Arc<AtomicBool>) {
        self.watched = Some(taken);
    }
    /// The proxy returned a complete reply. Even a reply which leaves the
    /// password unknown ends the wait for that particular request.
    pub fn answered(&mut self) {
        self.pending = false;
        self.watched = None;
    }
    pub fn record(&mut self, verdict: LoginVerdict) {
        match verdict {
            LoginVerdict::Accepted => self.accepted(),
            LoginVerdict::Refused => self.refused(),
            // The nonces know it already.
            LoginVerdict::Exhausted => {
                straumr_diagnostics::report!(straumr_diagnostics::Event::ProxyLoginExhausted);
            }
            LoginVerdict::Unknown => {}
        }
    }
    fn accepted(&mut self) {
        let mut login = self.entry.lock();
        if login.state == State::Unknown {
            login.state = State::Proven;
        }
        login.doubts = 0;
        login.not_before = None;
        drop(login);
        self.pass_turn();
    }
    fn refused(&self) {
        self.entry.lock().state = State::Refused;
        straumr_diagnostics::report!(straumr_diagnostics::Event::ProxyPasswordRefused);
    }
    pub fn nonces(&self) -> Arc<Nonces> {
        Arc::clone(&self.entry.nonces)
    }
}
impl Drop for Permit {
    fn drop(&mut self) {
        let taken = self
            .watched
            .as_ref()
            .is_some_and(|taken| taken.load(SeqCst));
        if self.pending || taken {
            let mut login = self.entry.lock();
            // A login that has worked is not in doubt: silence after it is that of a
            // slow origin, and must not hold up every other connection.
            if login.state != State::Unknown {
                return;
            }
            login.doubts = login.doubts.saturating_add(1);
            // Always finite, whatever the maximum: a login is slowed, never
            // shut out for good.
            let wait = self
                .max_backoff
                .min(Duration::from_secs(1 << login.doubts.min(63)));
            login.not_before = Some(Cutoff::after(Arc::clone(&self.clock), wait));
            drop(login);
            self.pass_turn();
            if !wait.is_zero() {
                straumr_diagnostics::report!(straumr_diagnostics::Event::ProxyPasswordBackoff {
                    wait
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tuning::{LOGIN_BACKOFF, LOGIN_CAPACITY, LOGIN_SWEEP};
    use futures_lite::future::{block_on, poll_once};
    use std::sync::Mutex;
    use straumr_http::Deadline;

    fn system() -> Logins {
        Logins::new(Arc::new(straumr_http::SystemClock))
    }
    impl Logins {
        async fn ask(&self, proxy: &Proxy) -> Result<Option<Permit>> {
            self.admit(proxy, LOGIN_BACKOFF).await
        }
    }

    fn send_byte(permit: &mut Permit) {
        assert!(matches!(
            permit.poll_send(|| Poll::Ready(Ok(1))),
            Poll::Ready(Ok(1))
        ));
    }

    #[test]
    fn caller_authorization_bypasses_stored_password_admission_and_refusal() {
        let logins = system();
        let proxy = Proxy::parse("http://u:p@p:1").unwrap();
        let custom = proxy
            .clone()
            .with_header("Proxy-Authorization", "Basic YTp6")
            .unwrap();
        block_on(async {
            let held = logins.ask(&proxy).await.unwrap().unwrap();
            assert!(matches!(
                poll_once(logins.ask(&custom)).await,
                Some(Ok(None))
            ));
            held.refused();
            drop(held);
            assert!(logins.refused(&proxy));
            assert!(!logins.refused(&custom));
            assert!(logins.ask(&custom).await.unwrap().is_none());
        });
    }

    #[test]
    fn one_unknown_password_at_a_time() {
        let logins = system();
        let proxy = Proxy::parse("http://u:p@p:1").unwrap();
        let other = Proxy::parse("http://u:q@p:1").unwrap();
        block_on(async {
            assert!(
                logins
                    .ask(&Proxy::parse("p").unwrap())
                    .await
                    .unwrap()
                    .is_none()
            );
            let first = logins.ask(&proxy).await.unwrap().unwrap();
            let mut second = Box::pin(logins.ask(&proxy));
            assert!(poll_once(&mut second).await.is_none());
            // Another password is another matter.
            assert!(logins.ask(&other).await.unwrap().is_some());
            first.refused();
            drop(first);
            assert!(matches!(
                second.await,
                Err(Error::AuthenticationRejected { remembered: true })
            ));
            assert!(logins.refused(&proxy) && !logins.refused(&other));

            logins.clear();
            let before = logins.ask(&proxy).await.unwrap().unwrap();
            logins.clear();
            before.refused();
            assert!(!logins.refused(&proxy), "the refusal came too late");

            // Whoever waited for its turn from before that is told of what came later.
            let old = logins.ask(&proxy).await.unwrap().unwrap();
            let mut waiting = Box::pin(logins.ask(&proxy));
            assert!(poll_once(&mut waiting).await.is_none());
            logins.clear();
            logins.ask(&proxy).await.unwrap().unwrap().refused();
            drop(old);
            assert!(matches!(
                waiting.await,
                Err(Error::AuthenticationRejected { remembered: true })
            ));
            logins.clear();

            let mut a = logins.ask(&proxy).await.unwrap().unwrap();
            a.accepted();
            let b = logins.ask(&proxy).await.unwrap().unwrap();
            let mut c = logins.ask(&proxy).await.unwrap().unwrap();
            b.refused();
            assert!(c.check().is_err(), "refused between admission and sending");
            assert!(matches!(
                c.poll_send(|| panic!("a refused password reached the transport")),
                Poll::Ready(Err(Error::AuthenticationRejected { remembered: true }))
            ));
            drop((b, c));
            assert!(logins.refused(&proxy));
        });
    }
    #[test]
    fn selective_clear_detaches_the_old_entry() {
        let logins = system();
        let proxy = Proxy::parse("http://u:p@p").unwrap();
        block_on(async {
            let old = logins.ask(&proxy).await.unwrap().unwrap();
            assert!(!logins.clear_refusal(&proxy));
            old.refused();
            assert!(logins.clear_refusal(&proxy));
            let new = logins.ask(&proxy).await.unwrap().unwrap();
            old.refused();
            assert!(new.check().is_ok());
            assert_eq!(logins.refusal_count(), 0);
        });
    }
    #[test]
    fn cleared_refusals_do_not_reach_waiters_on_the_old_gate() {
        let logins = system();
        let proxy = Proxy::parse("http://u:p@p").unwrap();
        block_on(async {
            let old = logins.ask(&proxy).await.unwrap().unwrap();
            let mut waiting = Box::pin(logins.ask(&proxy));
            assert!(poll_once(&mut waiting).await.is_none());
            logins.clear();
            old.refused();
            drop(old);
            assert!(waiting.await.unwrap().is_some());
        });
    }

    /// Whoever waited behind the first goes on with it, and not one after the other's
    /// connection.
    #[test]
    fn a_password_that_works_ends_the_queue() {
        let logins = system();
        let proxy = Proxy::parse("http://u:p@p").unwrap();
        block_on(async {
            let mut first = logins.ask(&proxy).await.unwrap().unwrap();
            let mut queue: Vec<_> = (0..3).map(|_| Box::pin(logins.ask(&proxy))).collect();
            for waiting in &mut queue {
                assert!(poll_once(waiting).await.is_none());
            }
            first.accepted();
            let mut held = Vec::new();
            for waiting in &mut queue {
                let permit = poll_once(waiting).await.expect("still in the queue");
                held.push(permit.unwrap().unwrap());
            }
            assert!(held.iter().all(|permit| !permit.has_turn()));
        });
    }

    /// The origin behind the proxy is slow, or the caller gave up. The password is
    /// known to work, so nobody else waits for that.
    #[test]
    fn silence_after_a_login_that_worked_slows_nobody() {
        let logins = system();
        let proxy = Proxy::parse("http://u:p@p").unwrap();
        block_on(async {
            logins.ask(&proxy).await.unwrap().unwrap().accepted();
            for _ in 0..3 {
                let mut silent = logins.ask(&proxy).await.unwrap().unwrap();
                send_byte(&mut silent);
                drop(silent);
                assert!(matches!(
                    poll_once(logins.ask(&proxy)).await,
                    Some(Ok(Some(_)))
                ));
            }
        });
    }

    #[test]
    fn a_socks4_user_takes_no_turns() {
        let logins = system();
        block_on(async {
            for scheme in ["socks4", "socks4a"] {
                let proxy = Proxy::parse(&format!("{scheme}://u@p")).unwrap();
                assert!(logins.ask(&proxy).await.unwrap().is_none());
                assert!(!logins.refused(&proxy));
            }
            let proxy = Proxy::parse("socks5h://u:p@p").unwrap();
            assert!(logins.ask(&proxy).await.unwrap().is_some());
        });
    }

    #[test]
    fn inconclusive_heads_leave_the_login_serialized_without_backoff() {
        let logins = system();
        let proxy = Proxy::parse("http://u:p@p:1").unwrap();
        block_on(async {
            for (status, sent) in [(403, true), (502, true), (302, true), (200, false)] {
                let mut permit = logins.ask(&proxy).await.unwrap().unwrap();
                if sent {
                    send_byte(&mut permit);
                }
                permit.answered();
                let nonces = permit.nonces();
                let (verdict, _) = LoginVerdict::judge(
                    straumr_http_core::Status::new(status).unwrap(),
                    if sent {
                        crate::auth::Sent::Credentials
                    } else {
                        crate::auth::Sent::Anonymous
                    },
                    &crate::auth::Challenges::default(),
                    &nonces,
                    &nonces.look(),
                );
                permit.record(verdict);
                assert!(permit.entry.lock().not_before.is_none());
                drop(permit);
                let held = poll_once(logins.ask(&proxy))
                    .await
                    .unwrap()
                    .unwrap()
                    .unwrap();
                assert!(poll_once(logins.ask(&proxy)).await.is_none());
                drop(held);
            }
        });
    }

    #[test]
    fn no_backoff_when_the_transport_took_nothing() {
        let logins = system();
        let proxy = Proxy::parse("http://u:p@p:1").unwrap();
        block_on(async {
            for result in [
                Poll::Pending,
                Poll::Ready(Ok(0)),
                Poll::Ready(Err(Error::Closed)),
            ] {
                let mut permit = logins.ask(&proxy).await.unwrap().unwrap();
                let entry = Arc::clone(&permit.entry);
                assert!(permit.poll_send(|| Poll::Pending).is_pending());
                drop(permit.poll_send(|| result));
                drop(permit);
                assert!(entry.lock().not_before.is_none());
            }
        });
    }
    #[test]
    fn silence_after_a_password_slows_the_next() {
        let logins = system();
        let proxy = Proxy::parse("http://u:p@p:1").unwrap();
        block_on(async {
            let mut permit = logins.ask(&proxy).await.unwrap().unwrap();
            send_byte(&mut permit);
            assert!(permit.poll_send(|| Poll::Pending).is_pending());
            drop(permit);
            let mut next = Box::pin(logins.ask(&proxy));
            assert!(poll_once(&mut next).await.is_none());
        });
    }
    /// Without a maximum the wait only doubles, and it still slows the next
    /// attempt once doubling has taken it past the end of the clock.
    #[test]
    fn a_backoff_without_a_maximum_stays_finite() {
        let logins = system();
        let proxy = Proxy::parse("http://u:p@p:1").unwrap();
        block_on(async {
            for doubts in [0, 200] {
                logins.clear();
                let mut permit = logins.admit(&proxy, Duration::MAX).await.unwrap().unwrap();
                let entry = Arc::clone(&permit.entry);
                entry.lock().doubts = doubts;
                send_byte(&mut permit);
                drop(permit);
                let end = entry.lock().not_before.clone().unwrap();
                assert!(end.end() < Deadline::NEVER);
                let left = end.left();
                if doubts == 0 {
                    assert!(left <= Duration::from_secs(2));
                } else {
                    assert!(left > Duration::from_secs(1 << 40));
                }
                assert!(poll_once(logins.ask(&proxy)).await.is_none());
            }
        });
    }
    /// The attempts can be on clocks of their own: the list has one. The
    /// permit is dropped on another thread, as that of a forwarded request.
    #[test]
    fn a_backoff_is_made_and_waited_for_on_the_clock_of_the_list() {
        use std::time::Instant;
        struct Manual(Mutex<Instant>);
        impl Clock for Manual {
            fn now(&self) -> Instant {
                *self.0.lock().unwrap()
            }
            fn sleep_until(&self, at: Instant) -> straumr_http::Sleep {
                if self.now() >= at {
                    return Box::pin(std::future::ready(()));
                }
                Box::pin(std::future::pending())
            }
        }
        let clock = Arc::new(Manual(Mutex::new(crate::tuning::monotonic_now())));
        let logins = Logins::new(Arc::<Manual>::clone(&clock));
        let proxy = Proxy::parse("http://u:p@p:1").unwrap();
        block_on(async {
            let mut permit = logins.ask(&proxy).await.unwrap().unwrap();
            send_byte(&mut permit);
            std::thread::spawn(move || drop(permit)).join().unwrap();
            assert!(poll_once(logins.ask(&proxy)).await.is_none());
            *clock.0.lock().unwrap() += Duration::from_secs(2);
            assert!(poll_once(logins.ask(&proxy)).await.is_some());
        });
    }

    #[test]
    fn new_logins_fail_closed_when_refusals_fill_the_table() {
        let logins = system();
        let proxy = |i| Proxy::parse(&format!("http://u:p{i}@p:1")).unwrap();
        block_on(async {
            for i in 0..LOGIN_CAPACITY {
                logins.ask(&proxy(i)).await.unwrap().unwrap().refused();
            }
            for i in LOGIN_CAPACITY..2 * LOGIN_CAPACITY {
                assert!(matches!(
                    logins.ask(&proxy(i)).await,
                    Err(Error::LoginCapacity)
                ));
            }
            assert!((0..LOGIN_CAPACITY).all(|i| logins.refused(&proxy(i))));
            assert_eq!(logins.refusal_count(), LOGIN_CAPACITY);
            let custom = proxy(0)
                .with_header("Proxy-Authorization", "other")
                .unwrap();
            assert!(!logins.clear_refusal(&custom));
            assert!(!logins.clear_refusal(&proxy(LOGIN_CAPACITY)));
            assert!(logins.clear_refusal(&proxy(0)));
            assert!(!logins.clear_refusal(&proxy(0)));
            assert_eq!(logins.refusal_count(), LOGIN_CAPACITY - 1);
            assert!(logins.ask(&proxy(LOGIN_CAPACITY)).await.unwrap().is_some());
            assert!(logins.refused(&proxy(1)));
            logins.clear();
            assert!(logins.ask(&proxy(LOGIN_CAPACITY)).await.unwrap().is_some());
        });
    }

    /// A renewal that was used up is never forgotten, and that a proxy wants Digest
    /// only if there is no other way to make room.
    #[test]
    fn what_is_known_of_nonces_survives_a_sweep() {
        use crate::auth::{Challenges, Sent};
        let logins = system();
        let proxy = |i| Proxy::parse(&format!("http://u:p{i}@p:1")).unwrap();
        let challenge = Challenges::new([&b"Digest realm=r, nonce=n, qop=auth, stale=true"[..]]);
        let challenged = |nonces: &Nonces, sent: Sent<'_>| {
            let status = straumr_http_core::status::PROXY_AUTHENTICATION_REQUIRED;
            LoginVerdict::judge(status, sent, &challenge, nonces, &nonces.look())
        };
        let (wants, spent) = (proxy(0), proxy(1));
        challenged(&logins.nonces(&wants), Sent::Anonymous);
        let nonces = logins.nonces(&spent);
        challenged(&nonces, Sent::Anonymous);
        challenged(&nonces, Sent::Digest(&nonces.unasked().unwrap()));
        drop(nonces);
        for i in 2..4 * LOGIN_SWEEP {
            logins.nonces(&proxy(i));
        }
        assert!(logins.list.lock().len() <= LOGIN_SWEEP);
        assert!(logins.nonces(&wants).wants_digest());
        assert!(logins.nonces(&spent).is_spent());
        for i in 4 * LOGIN_SWEEP..4 * LOGIN_SWEEP + LOGIN_CAPACITY {
            challenged(&logins.nonces(&proxy(i)), Sent::Anonymous);
        }
        assert!(logins.nonces(&spent).is_spent());
        assert!(!logins.nonces(&wants).wants_digest());
        assert!(!logins.clear_refusal(&spent));
        let nonces = logins.nonces(&spent);
        challenged(&nonces, Sent::Digest(&nonces.unasked().unwrap()));
        assert!(nonces.is_exhausted());
        assert_eq!(logins.refusal_count(), 1);
        assert!(logins.clear_refusal(&spent));
        assert_eq!(logins.refusal_count(), 0);
    }

    #[test]
    fn refusals_and_attempts_survive_a_full_table() {
        let logins = system();
        let proxy = |i| Proxy::parse(&format!("http://u:p{i}@p:1")).unwrap();
        block_on(async {
            let held = logins.ask(&proxy(1000)).await.unwrap().unwrap();
            for i in 0..2 * LOGIN_SWEEP {
                logins.ask(&proxy(i)).await.unwrap().unwrap().refused();
            }
            for i in 1..2 * LOGIN_SWEEP {
                logins.ask(&proxy(i + 2000)).await.unwrap();
            }
            assert!((0..2 * LOGIN_SWEEP).all(|i| logins.refused(&proxy(i))));
            let same = proxy(1000);
            let mut again = Box::pin(logins.ask(&same));
            assert!(poll_once(&mut again).await.is_none());
            drop(held);
            assert!(again.await.is_ok());
        });
    }
}
