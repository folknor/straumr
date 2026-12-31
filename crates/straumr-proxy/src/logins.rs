//! Keeps a rejected password from being sent again until the account locks.
use crate::{
    Credentials, HandshakeError as Error, HandshakeResult as Result, Proxy,
    auth::{LoginVerdict, Nonces},
    locks::LoginsLock,
    proxy::ProxyAddress,
    work::board::Board,
};
use std::{
    ops::ControlFlow::{Break, Continue},
    sync::{
        Arc, Weak,
        atomic::{AtomicBool, Ordering::SeqCst},
    },
    task::Poll,
    time::Duration,
};
use straumr_base::panics::contain;
use straumr_base::time::{Clock, Deadline};

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Key {
    address: ProxyAddress,
    login: Arc<Credentials>,
}

impl Key {
    #[cfg(feature = "http-connector")]
    pub fn into_credentials(self) -> Arc<Credentials> {
        self.login
    }
    pub fn new(address: &ProxyAddress, login: &Arc<Credentials>) -> Self {
        Self {
            address: address.clone(),
            login: Arc::clone(login),
        }
    }
    pub fn configured(proxy: &Proxy) -> Option<Self> {
        Some(Self::new(proxy.address(), proxy.login().password()?))
    }
}

/// What previous attempts established for this proxy and login.
enum Login {
    Unknown(Unknown),
    Proven,
    Refused,
}
#[derive(Default)]
struct Unknown {
    /// Attempts in a row that sent the password and learned nothing.
    doubts: u32,
    /// On the clock of the list. Nobody has this wait: each caller waits by itself.
    not_before: Option<Deadline>,
    /// The one attempt that may send a password which was never seen to work. Only its
    /// [`Permit`] ends that, also where the attempt itself cannot be found any more.
    holder: Option<Holder>,
    /// The number of the last turn.
    turns: u64,
}
#[derive(Clone)]
struct Holder {
    turn: TurnId,
    /// Not for a forwarded request, which the task of its connection sees to.
    attempt: Option<Weak<dyn Helped>>,
}
enum Admission {
    Proven,
    Held(Holder),
}
enum Acquisition<'a> {
    Forward,
    Helpable(&'a Weak<dyn Helped>),
}
impl Acquisition<'_> {
    fn take(&self, login: Option<&mut Unknown>) -> Admission {
        let Some(login) = login else {
            return Admission::Proven;
        };
        login.turns += 1;
        let holder = Holder {
            turn: TurnId(login.turns),
            attempt: match self {
                Self::Forward => None,
                Self::Helpable(attempt) => Some(Weak::clone(attempt)),
            },
        };
        login.holder = Some(holder.clone());
        Admission::Held(holder)
    }
}

use crate::work::grant::{Helped, Notify, Turn, TurnId};
impl Notify for Entry {
    fn call(&self) {
        self.login.call();
    }
}

struct Entry {
    login: Board<Login, crate::locks::Login>,
    /// Has its own lock, under which one reply is judged as a whole. Whether the
    /// renewals are exhausted is there and nowhere else.
    nonces: Arc<Nonces>,
}
impl Entry {
    /// The state of the login, unless its credentials are not to be sent.
    fn usable<'a>(&self, login: &'a mut Login) -> Result<Option<&'a mut Unknown>> {
        if matches!(login, Login::Refused) {
            return Err(Error::REMEMBERED);
        }
        if self.nonces.is_exhausted() {
            return Err(Error::DigestRenewalExhausted { remembered: true });
        }
        Ok(if let Login::Unknown(state) = login {
            Some(state)
        } else {
            None
        })
    }
    fn check(&self) -> Result<()> {
        self.login.with(|login| self.usable(login).map(|_| ()))
    }
    /// Forgetting it could send a rejected password again, or renew a nonce that
    /// had its renewal.
    ///
    /// For whoever has locked the list, so that nobody new gets hold of it. Those who
    /// have it come first: what they still change is seen after they have let go. Nobody can
    /// change it without having it, or its nonces, which are handed out by themselves. So
    /// the pointers know who is left, where a count kept beside them could be forgotten by
    /// somebody. [`Arc::get_mut`] also sees what the last one of them wrote, and takes a
    /// `Weak` for somebody who can come back. The entry comes before its nonces: who has
    /// the entry can take those from it and let go of it.
    fn is_needed(this: &mut Arc<Self>, now: straumr_base::time::Reading) -> bool {
        let Some(entry) = Arc::get_mut(this) else {
            return true;
        };
        if Arc::get_mut(&mut entry.nonces).is_none() {
            return true;
        }
        let waits = |login: &mut Login| match login {
            Login::Refused => true,
            Login::Proven => false,
            Login::Unknown(state) => state
                .not_before
                .is_some_and(|end| !end.passed(now).expect("one attempt clock")),
        };
        entry.login.with(waits) || entry.nonces.is_spent()
    }
}

pub(crate) struct Logins {
    /// Times every backoff. Each is made by one attempt and waited for by
    /// another, whose own clocks may differ.
    clock: Arc<dyn Clock>,
    list: LoginsLock<Vec<(Key, Arc<Entry>)>>,
}
impl Logins {
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self {
            clock,
            list: LoginsLock::default(),
        }
    }
    fn entry(&self, key: &Key) -> Result<Arc<Entry>> {
        let now = straumr_base::time::now(self.clock.as_ref());
        let mut list = self.list.lock();
        if let Some((_, entry)) = list.iter().find(|(k, _)| k == key) {
            return Ok(Arc::clone(entry));
        }
        if list.len() >= crate::tuning::login::LOGIN_SWEEP {
            // That a proxy wants Digest is worth keeping too, since Basic goes out
            // to one that is not known.
            list.retain_mut(|(_, e)| Entry::is_needed(e, now) || e.nonces.wants_digest());
        }
        if list.len() >= crate::tuning::login::LOGIN_CAPACITY {
            list.retain_mut(|(_, e)| Entry::is_needed(e, now));
        }
        if list.len() >= crate::tuning::login::LOGIN_CAPACITY {
            return Err(Error::LoginCapacity);
        }
        let entry = Arc::new(Entry {
            login: Board::new(Login::Unknown(Unknown::default())),
            nonces: Arc::default(),
        });
        list.push((key.clone(), Arc::clone(&entry)));
        Ok(entry)
    }
    pub fn blocked(&self, wanted: &Key) -> Option<Error> {
        self.list
            .lock()
            .iter()
            .find(|(key, _)| key == wanted)
            .and_then(|(_, entry)| entry.check().err())
    }
    pub fn refusal_count(&self) -> usize {
        self.list
            .lock()
            .iter()
            .filter(|(_, entry)| entry.check().is_err())
            .count()
    }
    pub fn clear_refusal(&self, proxy: &Proxy) -> bool {
        let Some(wanted) = Key::configured(proxy) else {
            return false;
        };
        let mut list = self.list.lock();
        let Some(index) = list
            .iter()
            .position(|(key, entry)| *key == wanted && entry.check().is_err())
        else {
            return false;
        };
        list.swap_remove(index);
        true
    }
    /// What is known of the proxy's nonces, for a login that has no turn to use the
    /// credentials yet, or needs none.
    pub fn nonces(&self, key: &Key) -> Result<Arc<Nonces>> {
        Ok(Arc::clone(&self.entry(key)?.nonces))
    }
    /// An attempt that began before this keeps its old entry, so a refusal it
    /// still receives cannot undo the clearing.
    pub fn clear(&self) {
        self.list.lock().clear();
    }
    /// Wait for permission to send these credentials. `attempt` is what others can poll while it has the turn.
    pub async fn admit(
        &self,
        route: crate::model::ProxyRoute,
        key: &Key,
        max_backoff: straumr_base::time::Timeout,
        attempt: Option<Weak<dyn Helped>>,
    ) -> Result<Permit> {
        loop {
            let entry = self.entry(key)?;
            let request = attempt
                .as_ref()
                .map_or(Acquisition::Forward, Acquisition::Helpable);
            let taken = self.wait(&entry, |login| request.take(login)).await;
            // First, so that a turn that is of no use is over.
            let permit = taken.map(|admission| {
                let holder = match admission {
                    Admission::Proven => None,
                    Admission::Held(holder) => {
                        if let Some(attempt) = holder.attempt.as_ref().and_then(Weak::upgrade) {
                            attempt.serve(Some(Turn {
                                board: Arc::<Entry>::clone(&entry),
                                number: holder.turn,
                            }));
                        }
                        Some(holder)
                    }
                };
                Permit {
                    route,
                    clock: Arc::clone(&self.clock),
                    max_backoff,
                    entry: Arc::clone(&entry),
                    holder,
                    delivery: Delivery::Local(AtomicBool::new(false)),
                }
            });
            if Arc::ptr_eq(&self.entry(key)?, &entry) {
                return permit;
            }
        }
    }
    /// Wait until nobody has the turn, without taking it: somebody else can by the time that
    /// it is asked for. Fails if the credentials are not to be sent.
    pub async fn free(&self, key: &Key) -> Result<()> {
        loop {
            let entry = self.entry(key)?;
            let free = self.wait(&entry, |_| ()).await;
            if Arc::ptr_eq(&self.entry(key)?, &entry) {
                return free;
            }
        }
    }
    /// One unproven password attempt at a time, and a pause after each that learned nothing.
    /// Observation returns unit. Acquisition records a holder unless the login is proven.
    ///
    /// Whoever waits here has nothing that others need, not even the next turn: that is taken
    /// by the poll that finds it free. So a caller that is not polled holds up nobody. The
    /// turn itself is another matter. Once the password is out, only the answer to it says
    /// whether the next one may send it. Then it is not taken from a caller that is not
    /// polled, but those who wait for it poll the attempt.
    async fn wait<T>(
        &self,
        entry: &Arc<Entry>,
        ready: impl Fn(Option<&mut Unknown>) -> T,
    ) -> Result<T> {
        enum Waits {
            For(TurnId, Option<Arc<dyn Helped>>),
            Until(Deadline),
        }
        let mut watch = entry.login.watch();
        let mut pause = straumr_base::time::Alarm::off(Arc::clone(&self.clock));
        std::future::poll_fn(|cx| {
            let mut helped = false;
            loop {
                // The clock is somebody else's, and not asked under the lock.
                let over = pause.poll(cx).is_ready().then(|| pause.cutoff().end());
                let found = watch.look(cx, |login| {
                    let login = match entry.usable(login) {
                        Ok(None) => return Break(Ok(ready(None))),
                        Ok(Some(state)) => state,
                        Err(refused) => return Break(Err(refused)),
                    };
                    if let Some(holder) = &login.holder {
                        let attempt = holder.attempt.as_ref().and_then(Weak::upgrade);
                        return Continue(Waits::For(holder.turn, attempt));
                    }
                    if let Some(end) = login.not_before
                        && over != Some(end)
                    {
                        return Continue(Waits::Until(end));
                    }
                    Break(Ok(ready(Some(login))))
                });
                match found {
                    Break(done) => return Poll::Ready(done),
                    Continue(Waits::Until(end)) if pause.cutoff().end() == end => {
                        return Poll::Pending;
                    }
                    Continue(Waits::Until(end)) => pause.set(end),
                    Continue(Waits::For(number, attempt)) => {
                        let entry = Arc::clone(entry);
                        let turn = Turn {
                            board: entry,
                            number,
                        };
                        // Once in each poll: if it can go on after that, this one was woken.
                        if std::mem::replace(&mut helped, true)
                            || !attempt.is_some_and(|attempt| attempt.help(&turn))
                        {
                            return Poll::Pending;
                        }
                    }
                }
            }
        })
        .await
    }
}

/// Held for one route attempt. Dropping it while the proxy owes an answer to
/// a password that never worked makes the next attempt wait longer.
pub(crate) struct Permit {
    route: crate::model::ProxyRoute,
    /// That of the list. The permit of a forwarded request ends in the task
    /// of its connection.
    clock: Arc<dyn Clock>,
    max_backoff: straumr_base::time::Timeout,
    entry: Arc<Entry>,
    /// The number of the turn, while nobody else may try this password.
    holder: Option<Holder>,
    delivery: Delivery,
}
enum Delivery {
    Local(AtomicBool),
    #[cfg(feature = "http-connector")]
    Forward(Arc<AtomicBool>),
}
impl Delivery {
    fn flag(&self) -> &AtomicBool {
        match self {
            Self::Local(flag) => flag,
            #[cfg(feature = "http-connector")]
            Self::Forward(flag) => flag,
        }
    }
}

/// A layer may take plaintext before failing or unwinding. Only pending
/// and an explicit zero establish that this poll took nothing. Neither
/// cancels evidence from a previous poll of the message.
pub(crate) fn sending<E>(
    flag: &AtomicBool,
    write: impl FnOnce() -> Poll<std::result::Result<usize, E>>,
) -> Poll<std::result::Result<usize, E>> {
    let previous = flag.swap(true, SeqCst);
    let written = write();
    if matches!(written, Poll::Pending | Poll::Ready(Ok(0))) {
        flag.store(previous, SeqCst);
    }
    written
}

impl Permit {
    /// Asked right before the password goes out, as another attempt may have
    /// been refused since this one was admitted.
    pub fn check(&self) -> Result<()> {
        self.entry.check()
    }
    /// This attempt sends the password no more, or it is known to work.
    pub fn pass_turn(&mut self) {
        if let Some(turn) = self.leave() {
            self.entry.login.change(|login| {
                login.release(turn);
            });
        }
    }
    /// The first half of that. From here on nobody polls the attempt for the turn, which
    /// ends with a change of the login.
    fn leave(&mut self) -> Option<TurnId> {
        let Holder { turn, attempt } = self.holder.take()?;
        if let Some(attempt) = attempt.and_then(|attempt| attempt.upgrade()) {
            attempt.serve(None);
        }
        Some(turn)
    }
    pub fn has_turn(&self) -> bool {
        self.holder.is_some()
    }
    /// Count the first byte of a message carrying the password. TLS reports
    /// accepted plaintext even when pushing the record out stalls or fails.
    pub fn poll_send(
        &mut self,
        write: impl FnOnce() -> Poll<crate::error::RouteResult<usize>>,
    ) -> Poll<crate::error::RouteResult<usize>> {
        self.check()?;
        sending(self.delivery.flag(), write)
    }
    /// Only this exchange owns the registration. Dropping or answering it
    /// invalidates the stream's weak reference before another can register.
    #[cfg(feature = "http-connector")]
    pub fn watch(&mut self, slot: &crate::forward::Writing) -> Result<()> {
        let mut current = slot.lock();
        if current.upgrade().is_some() {
            return Err(Error::Misuse(crate::Misuse::OutOfOrder));
        }
        let flag = Arc::new(AtomicBool::new(false));
        *current = Arc::downgrade(&flag);
        self.delivery = Delivery::Forward(flag);
        Ok(())
    }
    /// A complete reply settles this particular message.
    pub fn answered(&mut self) {
        self.delivery = Delivery::Local(AtomicBool::new(false));
    }
    pub fn record(&mut self, verdict: LoginVerdict) {
        match verdict {
            LoginVerdict::Accepted => self.accepted(),
            LoginVerdict::Refused => self.refused(),
            // The nonces know it already.
            LoginVerdict::Exhausted => {
                straumr_diagnostics::report!(crate::telemetry::Event::ProxyLoginExhausted {
                    route: self.route
                });
            }
            LoginVerdict::Unknown => {}
        }
    }
    fn accepted(&mut self) {
        self.leave();
        self.entry.login.change(|login| {
            if matches!(login, Login::Unknown(_)) {
                *login = Login::Proven;
            }
        });
    }
    fn refused(&self) {
        self.entry.login.change(|login| *login = Login::Refused);
        straumr_diagnostics::report!(crate::telemetry::Event::ProxyPasswordRefused {
            route: self.route
        });
    }
    pub fn nonces(&self) -> Arc<Nonces> {
        Arc::clone(&self.entry.nonces)
    }
}
impl Login {
    fn release(&mut self, turn: TurnId) -> Option<&mut Unknown> {
        let Self::Unknown(state) = self else {
            return None;
        };
        state.holder.take_if(|holder| holder.turn == turn)?;
        Some(state)
    }
    #[cfg(test)]
    fn unknown(&mut self) -> &mut Unknown {
        let Self::Unknown(state) = self else {
            panic!("expected an unproven login")
        };
        state
    }
}
impl Drop for Permit {
    fn drop(&mut self) {
        let pending = self.delivery.flag().load(SeqCst);
        // Ends the registration of a forwarded request before the turn is passed on.
        self.delivery = Delivery::Local(AtomicBool::new(false));
        if !pending {
            return self.pass_turn();
        }
        // The clock is somebody else's. It is not asked under the lock, and if it panics the
        // turn is over all the same.
        let mut now = None;
        contain(|| now = Some(straumr_base::time::now(self.clock.as_ref())));
        let turn = self.leave();
        // In one step with the end of the turn: nobody may find that without the pause.
        enum Pause {
            Armed(Duration),
            NoClock,
        }
        let paused = self.entry.login.change(|login| {
            // A login that has worked is not in doubt: silence after it is that of a
            // slow origin, and must not hold up every other connection.
            turn.and_then(|number| login.release(number)).map(|login| {
                login.doubts = login.doubts.saturating_add(1);
                let wait = crate::tuning::login::login_delay(login.doubts, self.max_backoff);
                login.not_before = now.map(|now| Deadline::after(now, wait));
                // A failed clock releases the turn without a deadline. Keep
                // the doubt for the next delay if the clock recovers.
                login
                    .not_before
                    .map_or(Pause::NoClock, |_| Pause::Armed(wait))
            })
        });
        use crate::telemetry::Event;
        use straumr_diagnostics::report;
        match paused {
            Some(Pause::Armed(wait)) if !wait.is_zero() => {
                report!(Event::ProxyPasswordBackoff {
                    route: self.route,
                    wait
                });
            }
            Some(Pause::NoClock) if !self.max_backoff.is_zero() => {
                report!(Event::ProxyPasswordBackoffSkipped { route: self.route });
            }
            _ => {}
        }
    }
}

#[cfg(test)]
pub(crate) fn test_route() -> crate::model::ProxyRoute {
    use crate::model::{ProxyRoute, ProxyScheme};
    use straumr_base::ids::{ClientConnection, ClientPurpose};
    ProxyRoute {
        connection: ClientConnection::next(ClientPurpose::Application),
        position: crate::model::RoutePosition::new(0, 1).unwrap(),
        proxy: Some(ProxyScheme::Http),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tuning::login::{LOGIN_BACKOFF, LOGIN_CAPACITY, LOGIN_SWEEP};
    use futures_lite::future::{block_on, poll_once};

    fn system() -> Logins {
        Logins::new(Arc::new(straumr_host::SystemClock))
    }
    impl Logins {
        fn refusal(&self, proxy: &Proxy) -> Option<Error> {
            self.blocked(&Key::configured(proxy)?)
        }
        fn history(&self, proxy: &Proxy) -> Result<Arc<Nonces>> {
            self.nonces(&Key::configured(proxy).unwrap())
        }
        async fn ask(&self, proxy: &Proxy) -> Result<Option<Permit>> {
            let Some(key) = Key::configured(proxy) else {
                return Ok(None);
            };
            self.admit(
                test_route(),
                &key,
                straumr_base::time::Timeout::After(LOGIN_BACKOFF),
                None,
            )
            .await
            .map(Some)
        }
    }

    fn send_byte(permit: &mut Permit) {
        assert!(matches!(
            permit.poll_send(|| Poll::Ready(Ok(1))),
            Poll::Ready(Ok(1))
        ));
    }

    #[test]
    fn mapped_and_plain_addresses_share_a_turn_nonces_and_refusal() {
        let logins = system();
        let plain = Proxy::parse("http://u:p@10.0.0.1").unwrap();
        let mapped = Proxy::parse("http://u:p@[::ffff:10.0.0.1]").unwrap();
        assert_eq!(mapped.address().host(), "::ffff:10.0.0.1");
        block_on(async {
            let held = logins.ask(&plain).await.unwrap().unwrap();
            assert!(poll_once(logins.ask(&mapped)).await.is_none());
            assert!(Arc::ptr_eq(
                &held.nonces(),
                &logins.history(&mapped).unwrap()
            ));
            held.refused();
            drop(held);
            assert!(logins.ask(&mapped).await.is_err());
            assert_eq!(logins.refusal_count(), 1);
            assert!(logins.clear_refusal(&mapped));
            assert!(logins.refusal(&plain).is_none());
        });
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
            assert!(logins.refusal(&proxy).is_some());
            assert!(logins.refusal(&custom).is_none());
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
            assert!(logins.refusal(&proxy).is_some() && logins.refusal(&other).is_none());

            logins.clear();
            let before = logins.ask(&proxy).await.unwrap().unwrap();
            logins.clear();
            before.refused();
            assert!(
                logins.refusal(&proxy).is_none(),
                "the refusal came too late"
            );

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
                Poll::Ready(Err(crate::RouteError::Handshake(
                    Error::AuthenticationRejected { remembered: true }
                )))
            ));
            drop((b, c));
            assert!(logins.refusal(&proxy).is_some());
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
                assert!(logins.refusal(&proxy).is_none());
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
                let sent = if sent {
                    crate::auth::Sent::Basic
                } else {
                    crate::auth::Sent::Anonymous
                };
                let verdict =
                    sent.response(straumr_http_core::Status::new(status).unwrap(), &nonces);
                permit.record(verdict);
                assert!(
                    permit
                        .entry
                        .login
                        .with(|login| login.unknown().not_before.is_none())
                );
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
            for result in [Poll::Pending, Poll::Ready(Ok(0))] {
                let mut permit = logins.ask(&proxy).await.unwrap().unwrap();
                let entry = Arc::clone(&permit.entry);
                assert!(permit.poll_send(|| Poll::Pending).is_pending());
                drop(permit.poll_send(|| result));
                drop(permit);
                assert!(
                    entry
                        .login
                        .with(|login| login.unknown().not_before.is_none())
                );
            }
        });
    }
    #[test]
    fn failed_or_unwinding_password_writes_are_in_doubt() {
        let proxy = Proxy::parse("http://u:p@p:1").unwrap();
        for unwind in [false, true] {
            let logins = system();
            let mut permit = block_on(logins.ask(&proxy)).unwrap().unwrap();
            assert!(permit.poll_send(|| Poll::Pending).is_pending());
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                permit.poll_send(|| {
                    assert!(!unwind, "writer panicked");
                    Poll::Ready(Err(Error::Closed.into()))
                })
            }));
            assert_eq!(result.is_err(), unwind);
            drop(permit);
            assert!(block_on(poll_once(logins.ask(&proxy))).is_none());
        }
    }

    #[test]
    fn clock_failure_releases_the_turn_without_promising_a_pause() {
        let fail = Arc::new(AtomicBool::new(false));
        let once = Arc::clone(&fail);
        let clock = straumr_test_support::HandClock::asked(move |_| {
            assert!(!once.swap(false, SeqCst), "clock failed");
        });
        let logins = Logins::new(clock.handle());
        let proxy = Proxy::parse("http://u:p@p:1").unwrap();
        let mut permit = block_on(logins.ask(&proxy)).unwrap().unwrap();
        send_byte(&mut permit);
        let mut next = straumr_test_support::when_woken(logins.ask(&proxy));
        assert!(block_on(poll_once(&mut next)).is_none());
        fail.store(true, SeqCst);
        let (_, events) = straumr_test_support::observed(|| drop(permit));
        use crate::telemetry::Event;
        assert!(
            events
                .iter()
                .any(|e| matches!(e.get(), Some(Event::ProxyPasswordBackoffSkipped { .. })))
        );
        assert!(
            !events
                .iter()
                .any(|e| matches!(e.get(), Some(Event::ProxyPasswordBackoff { .. })))
        );
        assert!(matches!(block_on(poll_once(next)), Some(Ok(Some(_)))));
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
                let mut permit = logins
                    .admit(
                        test_route(),
                        &Key::configured(&proxy).unwrap(),
                        straumr_base::time::Timeout::Off,
                        None,
                    )
                    .await
                    .unwrap();
                let entry = Arc::clone(&permit.entry);
                entry.login.with(|login| login.unknown().doubts = doubts);
                send_byte(&mut permit);
                drop(permit);
                let end = entry
                    .login
                    .with(|login| login.unknown().not_before)
                    .unwrap();
                assert!(end < Deadline::Never);
                let left = end
                    .left(
                        straumr_base::time::TimeBase::System
                            .reading(crate::testing::monotonic_now()),
                    )
                    .expect("one attempt clock");
                if doubts == 0 {
                    assert!(left <= straumr_base::time::Remaining::For(Duration::from_secs(2)));
                } else {
                    assert!(
                        left > straumr_base::time::Remaining::For(Duration::from_secs(1 << 40))
                    );
                }
                assert!(poll_once(logins.ask(&proxy)).await.is_none());
            }
        });
    }
    /// The attempts can be on clocks of their own: the list has one. The
    /// permit is dropped on another thread, as that of a forwarded request.
    #[test]
    fn a_backoff_is_made_and_waited_for_on_the_clock_of_the_list() {
        let clock = straumr_test_support::HandClock::new();
        let logins = Logins::new(clock.handle());
        let proxy = Proxy::parse("http://u:p@p:1").unwrap();
        block_on(async {
            let mut permit = logins.ask(&proxy).await.unwrap().unwrap();
            send_byte(&mut permit);
            std::thread::spawn(move || drop(permit)).join().unwrap();
            assert!(poll_once(logins.ask(&proxy)).await.is_none());
            clock.advance(Duration::from_secs(2));
            assert!(poll_once(logins.ask(&proxy)).await.is_some());
        });
    }

    #[test]
    fn guide_backoff_tracks_consecutive_doubts_and_saturates() {
        let clock = straumr_test_support::HandClock::new();
        let logins = Logins::new(clock.handle());
        let proxy = Proxy::parse("http://u:p@p:1").unwrap();
        block_on(async {
            for seconds in [2, 4, 8] {
                let mut permit = logins.ask(&proxy).await.unwrap().unwrap();
                send_byte(&mut permit);
                drop(permit);
                clock.advance(Duration::from_secs(seconds) - Duration::from_millis(1));
                assert!(poll_once(logins.ask(&proxy)).await.is_none());
                clock.advance(Duration::from_millis(1));
                assert!(poll_once(logins.ask(&proxy)).await.is_some());
            }
            let mut permit = logins.ask(&proxy).await.unwrap().unwrap();
            let entry = Arc::clone(&permit.entry);
            entry.login.with(|login| login.unknown().doubts = u32::MAX);
            send_byte(&mut permit);
            drop(permit);
            assert_eq!(entry.login.with(|login| login.unknown().doubts), u32::MAX);
            assert!(poll_once(logins.ask(&proxy)).await.is_none());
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
            assert!(matches!(
                logins.history(&proxy(LOGIN_CAPACITY)),
                Err(Error::LoginCapacity)
            ));
            for i in LOGIN_CAPACITY..2 * LOGIN_CAPACITY {
                assert!(matches!(
                    logins.ask(&proxy(i)).await,
                    Err(Error::LoginCapacity)
                ));
            }
            assert!((0..LOGIN_CAPACITY).all(|i| logins.refusal(&proxy(i)).is_some()));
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
            assert!(logins.refusal(&proxy(1)).is_some());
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
            sent.challenge(
                Arc::new(Credentials::new("u", "p")),
                &challenge,
                nonces,
                &nonces.look(),
            )
        };
        let (wants, spent) = (proxy(0), proxy(1));
        challenged(&logins.history(&wants).unwrap(), Sent::Anonymous);
        let nonces = logins.history(&spent).unwrap();
        challenged(&nonces, Sent::Anonymous);
        challenged(&nonces, Sent::Digest(&nonces.unasked().unwrap()));
        drop(nonces);
        for i in 2..4 * LOGIN_SWEEP {
            logins.history(&proxy(i)).unwrap();
        }
        assert!(logins.list.lock().len() <= LOGIN_SWEEP);
        assert!(logins.history(&wants).unwrap().wants_digest());
        assert!(logins.history(&spent).unwrap().is_spent());
        for i in 4 * LOGIN_SWEEP..4 * LOGIN_SWEEP + LOGIN_CAPACITY {
            challenged(&logins.history(&proxy(i)).unwrap(), Sent::Anonymous);
        }
        assert!(logins.history(&spent).unwrap().is_spent());
        assert!(!logins.history(&wants).unwrap().wants_digest());
        assert!(!logins.clear_refusal(&spent));
        let nonces = logins.history(&spent).unwrap();
        challenged(&nonces, Sent::Digest(&nonces.unasked().unwrap()));
        assert!(nonces.is_exhausted());
        assert_eq!(logins.refusal_count(), 1);
        assert!(logins.clear_refusal(&spent));
        assert_eq!(logins.refusal_count(), 0);
    }

    /// Whoever has them alone, as a request that is under way, changes them for the login that
    /// asks next.
    #[test]
    fn nonces_that_somebody_has_stay_those_of_their_login() {
        let logins = system();
        let proxy = |i| Proxy::parse(&format!("http://u:p{i}@p:1")).unwrap();
        let nonces = logins.history(&proxy(0)).unwrap();
        let sweep = |from: usize| {
            for i in from..from + 4 * LOGIN_SWEEP {
                logins.history(&proxy(i)).unwrap();
            }
        };
        sweep(1);
        assert!(Arc::ptr_eq(&nonces, &logins.history(&proxy(0)).unwrap()));
        // A `Weak` can come back, so that is somebody too.
        let weak = Arc::downgrade(&nonces);
        drop(nonces);
        sweep(1000);
        assert!(weak.upgrade().is_some());
        drop(weak);
        sweep(2000);
        let first = proxy(0);
        let is_first = |key: &Key| Some(&key.login) == first.login().password();
        assert!(!logins.list.lock().iter().any(|(key, _)| is_first(key)));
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
            assert!((0..2 * LOGIN_SWEEP).all(|i| logins.refusal(&proxy(i)).is_some()));
            let same = proxy(1000);
            let mut again = Box::pin(logins.ask(&same));
            assert!(poll_once(&mut again).await.is_none());
            drop(held);
            assert!(again.await.is_ok());
        });
    }
}
