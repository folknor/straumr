//! Keeps a rejected password from being sent again until the account locks.
use crate::{
    Credentials, Error, Proxy, Result,
    auth::{LoginVerdict, Session},
    proxy::ProxyAddr,
};
use async_lock::{Mutex as Gate, MutexGuardArc};
use std::{
    sync::{Arc, Mutex, MutexGuard},
    task::Poll,
    time::{Duration, Instant},
};
use straumr_http::Deadline;

#[derive(PartialEq, Eq)]
struct Key {
    address: ProxyAddr,
    login: Credentials,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    /// Never seen to work. Attempts go one at a time.
    Unknown,
    Proven,
    Refused,
}
struct Login {
    state: State,
    /// Attempts in a row that sent the password and learned nothing.
    doubts: u32,
    not_before: Option<Deadline>,
    /// The last Digest nonce the proxy handed out for this login.
    digest: Option<Arc<Session>>,
}
struct Entry {
    login: Mutex<Login>,
    gate: Arc<Gate<()>>,
}
impl Entry {
    fn lock(&self) -> MutexGuard<'_, Login> {
        crate::util::lock(&self.login)
    }
}

#[derive(Default)]
pub(crate) struct Logins(Mutex<Vec<(Key, Arc<Entry>)>>);
impl Logins {
    fn entry(&self, proxy: &Proxy, now: Instant) -> Result<Option<Arc<Entry>>> {
        if proxy.has_custom_authorization() {
            return Ok(None);
        }
        let Some(login) = &proxy.credentials else {
            return Ok(None);
        };
        let key = Key {
            address: proxy.address(),
            login: login.clone(),
        };
        let mut list = crate::util::lock(&self.0);
        if let Some((_, entry)) = list.iter().find(|(k, _)| *k == key) {
            return Ok(Some(std::sync::Arc::<_>::clone(entry)));
        }
        if list.len() >= crate::tuning::LOGIN_SWEEP {
            // Keep refusals and in-use entries so a full table cannot let
            // another attempt send a rejected password.
            list.retain(|(_, e)| {
                let login = e.lock();
                login.state == State::Refused
                    || login.not_before.is_some_and(|end| !end.passed(now))
                    || Arc::strong_count(e) > 1
            });
        }
        if list.len() >= crate::tuning::LOGIN_CAPACITY {
            return Err(Error::LoginCapacity);
        }
        let entry = Arc::new(Entry {
            login: Mutex::new(Login {
                state: State::Unknown,
                doubts: 0,
                not_before: None,
                digest: None,
            }),
            gate: Arc::default(),
        });
        list.push((key, std::sync::Arc::<_>::clone(&entry)));
        Ok(Some(entry))
    }
    pub fn refused(&self, proxy: &Proxy) -> bool {
        if proxy.has_custom_authorization() {
            return false;
        }
        let Some(credentials) = &proxy.credentials else {
            return false;
        };
        crate::util::lock(&self.0)
            .iter()
            .find(|(key, _)| key.address.matches(proxy) && &key.login == credentials)
            .is_some_and(|(_, entry)| entry.lock().state == State::Refused)
    }
    /// An attempt that began before this keeps its old entry, so a refusal it
    /// still receives cannot undo the clearing.
    pub fn clear(&self) {
        crate::util::lock(&self.0).clear();
    }
    /// Wait for permission to send the credentials of a proxy. None when it
    /// has no credentials.
    #[cfg(test)]
    async fn admit(&self, proxy: &Proxy) -> Result<Option<Permit>> {
        let clock: Arc<dyn straumr_http::Clock> = Arc::new(straumr_http::SystemClock);
        self.admit_with_clock(proxy, &clock, crate::tuning::LOGIN_BACKOFF)
            .await
    }

    pub async fn admit_with_clock(
        &self,
        proxy: &Proxy,
        clock: &Arc<dyn straumr_http::Clock>,
        max_backoff: Duration,
    ) -> Result<Option<Permit>> {
        let Some(entry) = self.entry(proxy, clock.now())? else {
            return Ok(None);
        };
        let open = |gate| {
            let login = entry.lock();
            match login.state {
                State::Refused => Err(Error::AuthenticationRejected),
                _ => Ok((
                    login.state,
                    login.not_before,
                    Permit {
                        entry: Arc::clone(&entry),
                        clock: Arc::clone(clock),
                        max_backoff,
                        _gate: gate,
                        pending: false,
                    },
                )),
            }
        };
        let (state, not_before, permit) = open(None)?;
        if state == State::Proven && not_before.is_none() {
            return Ok(Some(permit));
        }
        drop(permit);
        // The async gate admits one unproven password attempt at a time,
        // including its backoff. The state mutex is released before waiting.
        let gate = entry.gate.lock_arc().await;
        let (_, not_before, permit) = open(Some(gate))?;
        if let Some(end) = not_before {
            clock.wait_until(end).await;
        }
        Ok(Some(permit))
    }
}

/// Held for one route attempt. Dropping it while the proxy owes an answer to
/// the password makes the next attempt wait longer.
pub(crate) struct Permit {
    clock: Arc<dyn straumr_http::Clock>,
    max_backoff: Duration,
    entry: Arc<Entry>,
    _gate: Option<MutexGuardArc<()>>,
    /// The password was sent and nothing has come back yet.
    pending: bool,
}
impl Permit {
    /// Asked right before the password goes out, as another attempt may have
    /// been refused since this one was admitted.
    fn check(&self) -> Result<State> {
        match self.entry.lock().state {
            State::Refused => Err(Error::AuthenticationRejected),
            state => Ok(state),
        }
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
    #[cfg(feature = "http-connector")]
    pub fn forwarding(&mut self, sends_credentials: bool) -> Result<()> {
        // Silence after a proven login may just mean a slow origin.
        self.pending = self.check()? == State::Unknown && sends_credentials;
        Ok(())
    }
    /// The proxy returned a complete reply. Even a reply which leaves the
    /// password unknown ends the wait for that particular request.
    pub fn answered(&mut self) {
        self.pending = false;
    }
    pub fn record(&self, verdict: &LoginVerdict) {
        match verdict {
            LoginVerdict::Accepted => self.accepted(),
            LoginVerdict::Refused => self.refused(),
            LoginVerdict::Retry(session) => self.keep(Arc::clone(session)),
            LoginVerdict::Unknown => {}
        }
    }
    fn accepted(&self) {
        let mut login = self.entry.lock();
        if login.state == State::Unknown {
            login.state = State::Proven;
        }
        login.doubts = 0;
        login.not_before = None;
    }
    fn refused(&self) {
        let mut login = self.entry.lock();
        login.state = State::Refused;
        login.digest = None;
        drop(login);
        straumr_diagnostics::report!(straumr_diagnostics::Event::ProxyPasswordRefused);
    }
    /// The Digest nonce to answer with before the proxy asks.
    pub fn session(&self) -> Option<Arc<Session>> {
        self.entry.lock().digest.clone()
    }
    pub fn keep(&self, session: Arc<Session>) {
        let mut login = self.entry.lock();
        if login.state != State::Refused {
            login.digest = Some(session);
        }
    }
}
impl Drop for Permit {
    fn drop(&mut self) {
        if self.pending {
            let mut login = self.entry.lock();
            login.doubts = login.doubts.saturating_add(1);
            // Always finite, whatever the maximum: a login is slowed, never
            // shut out for good.
            let wait = self
                .max_backoff
                .min(Duration::from_secs(1 << login.doubts.min(63)));
            login.not_before = Some(Deadline::after(self.clock.now(), wait));
            drop(login);
            if !wait.is_zero() {
                straumr_diagnostics::report!(straumr_diagnostics::Event::ProxyPasswordBackoff);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tuning::{LOGIN_CAPACITY, LOGIN_SWEEP};
    use futures_lite::future::{block_on, poll_once};

    fn send_byte(permit: &mut Permit) {
        assert!(matches!(
            permit.poll_send(|| Poll::Ready(Ok(1))),
            Poll::Ready(Ok(1))
        ));
    }

    #[test]
    fn caller_authorization_bypasses_stored_password_admission_and_refusal() {
        let logins = Logins::default();
        let proxy = Proxy::parse("http://u:p@p:1").unwrap();
        let custom = proxy
            .clone()
            .with_header("Proxy-Authorization", "Basic YTp6")
            .unwrap();
        block_on(async {
            let held = logins.admit(&proxy).await.unwrap().unwrap();
            assert!(matches!(
                poll_once(logins.admit(&custom)).await,
                Some(Ok(None))
            ));
            held.refused();
            drop(held);
            assert!(logins.refused(&proxy));
            assert!(!logins.refused(&custom));
            assert!(logins.admit(&custom).await.unwrap().is_none());
        });
    }

    #[test]
    fn one_unknown_password_at_a_time() {
        let logins = Logins::default();
        let proxy = Proxy::parse("http://u:p@p:1").unwrap();
        let other = Proxy::parse("http://u:q@p:1").unwrap();
        block_on(async {
            assert!(
                logins
                    .admit(&Proxy::parse("p").unwrap())
                    .await
                    .unwrap()
                    .is_none()
            );
            let first = logins.admit(&proxy).await.unwrap().unwrap();
            let mut second = Box::pin(logins.admit(&proxy));
            assert!(poll_once(&mut second).await.is_none());
            // Another password is another matter.
            assert!(logins.admit(&other).await.unwrap().is_some());
            first.refused();
            drop(first);
            assert!(matches!(second.await, Err(Error::AuthenticationRejected)));
            assert!(logins.refused(&proxy) && !logins.refused(&other));

            logins.clear();
            let before = logins.admit(&proxy).await.unwrap().unwrap();
            logins.clear();
            before.refused();
            assert!(!logins.refused(&proxy), "the refusal came too late");

            let a = logins.admit(&proxy).await.unwrap().unwrap();
            a.accepted();
            let b = logins.admit(&proxy).await.unwrap().unwrap();
            let mut c = logins.admit(&proxy).await.unwrap().unwrap();
            b.refused();
            assert!(c.check().is_err(), "refused between admission and sending");
            assert!(matches!(
                c.poll_send(|| panic!("a refused password reached the transport")),
                Poll::Ready(Err(Error::AuthenticationRejected))
            ));
            drop((b, c));
            assert!(logins.refused(&proxy));
        });
    }
    #[test]
    fn inconclusive_heads_leave_the_login_serialized_without_backoff() {
        let logins = Logins::default();
        let proxy = Proxy::parse("http://u:p@p:1").unwrap();
        block_on(async {
            for (status, sent) in [(403, true), (502, true), (302, true), (200, false)] {
                let mut permit = logins.admit(&proxy).await.unwrap().unwrap();
                if sent {
                    send_byte(&mut permit);
                }
                permit.answered();
                permit.record(&LoginVerdict::judge(
                    straumr_http_core::Status::new(status).unwrap(),
                    if sent {
                        crate::auth::Sent::Credentials
                    } else {
                        crate::auth::Sent::Anonymous
                    },
                    &crate::auth::Challenges::default(),
                ));
                assert!(permit.entry.lock().not_before.is_none());
                drop(permit);
                let held = poll_once(logins.admit(&proxy))
                    .await
                    .unwrap()
                    .unwrap()
                    .unwrap();
                assert!(poll_once(logins.admit(&proxy)).await.is_none());
                drop(held);
            }
        });
    }

    #[test]
    fn no_backoff_when_the_transport_took_nothing() {
        let logins = Logins::default();
        let proxy = Proxy::parse("http://u:p@p:1").unwrap();
        block_on(async {
            for result in [
                Poll::Pending,
                Poll::Ready(Ok(0)),
                Poll::Ready(Err(Error::Timeout)),
            ] {
                let mut permit = logins.admit(&proxy).await.unwrap().unwrap();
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
        let logins = Logins::default();
        let proxy = Proxy::parse("http://u:p@p:1").unwrap();
        block_on(async {
            let mut permit = logins.admit(&proxy).await.unwrap().unwrap();
            send_byte(&mut permit);
            assert!(permit.poll_send(|| Poll::Pending).is_pending());
            drop(permit);
            let mut next = Box::pin(logins.admit(&proxy));
            assert!(poll_once(&mut next).await.is_none());
        });
    }
    /// Without a maximum the wait only doubles, and it still slows the next
    /// attempt once doubling has taken it past the end of the clock.
    #[test]
    fn a_backoff_without_a_maximum_stays_finite() {
        let logins = Logins::default();
        let proxy = Proxy::parse("http://u:p@p:1").unwrap();
        let clock: Arc<dyn straumr_http::Clock> = Arc::new(straumr_http::SystemClock);
        block_on(async {
            for doubts in [0, 200] {
                logins.clear();
                let mut permit = logins
                    .admit_with_clock(&proxy, &clock, Duration::MAX)
                    .await
                    .unwrap()
                    .unwrap();
                let entry = Arc::clone(&permit.entry);
                entry.lock().doubts = doubts;
                send_byte(&mut permit);
                drop(permit);
                let end = entry.lock().not_before.unwrap();
                assert!(end < Deadline::NEVER);
                let left = end.left(clock.now());
                if doubts == 0 {
                    assert!(left <= Duration::from_secs(2));
                } else {
                    assert!(left > Duration::from_secs(1 << 40));
                }
                assert!(poll_once(logins.admit(&proxy)).await.is_none());
            }
        });
    }
    #[test]
    fn new_logins_fail_closed_when_refusals_fill_the_table() {
        let logins = Logins::default();
        let proxy = |i| Proxy::parse(&format!("http://u:p{i}@p:1")).unwrap();
        block_on(async {
            for i in 0..LOGIN_CAPACITY {
                logins.admit(&proxy(i)).await.unwrap().unwrap().refused();
            }
            for i in LOGIN_CAPACITY..2 * LOGIN_CAPACITY {
                assert!(matches!(
                    logins.admit(&proxy(i)).await,
                    Err(Error::LoginCapacity)
                ));
            }
            assert!((0..LOGIN_CAPACITY).all(|i| logins.refused(&proxy(i))));
            logins.clear();
            assert!(
                logins
                    .admit(&proxy(LOGIN_CAPACITY))
                    .await
                    .unwrap()
                    .is_some()
            );
        });
    }

    #[test]
    fn refusals_and_attempts_survive_a_full_table() {
        let logins = Logins::default();
        let proxy = |i| Proxy::parse(&format!("http://u:p{i}@p:1")).unwrap();
        block_on(async {
            let held = logins.admit(&proxy(1000)).await.unwrap().unwrap();
            for i in 0..2 * LOGIN_SWEEP {
                logins.admit(&proxy(i)).await.unwrap().unwrap().refused();
            }
            for i in 1..2 * LOGIN_SWEEP {
                logins.admit(&proxy(i + 2000)).await.unwrap();
            }
            assert!((0..2 * LOGIN_SWEEP).all(|i| logins.refused(&proxy(i))));
            let same = proxy(1000);
            let mut again = Box::pin(logins.admit(&same));
            assert!(poll_once(&mut again).await.is_none());
            drop(held);
            assert!(again.await.is_ok());
        });
    }
}
