use super::*;
use crate::tuning::pool::EXCESS_TIME;
use RoutePartition::{Chosen, Shared};
use futures_lite::future::poll_once;
use std::time::Instant;
use straumr_test_support::paused;

fn key(host: &str) -> Arc<url::Origin> {
    Arc::new(Url::parse(&format!("https://{host}/")).unwrap().origin())
}

fn settings(cfg: &Config) -> Arc<Settings> {
    Arc::new(Settings::new(cfg.clone()).unwrap())
}
fn home() -> Home {
    Home::current(Driver::Tokio).unwrap()
}
fn two_ways() -> [RouteId; 2] {
    [(); 2].map(|()| RouteId::new())
}
/// With the slot too, which the dial would wait for.
async fn granted(checkout: impl Future<Output = Result<Checkout>>) -> Result<Checkout> {
    let checkout = checkout.await?;
    if let Checkout::Dial(ticket) = &checkout {
        ticket.lease.slot.wait().await?;
    }
    Ok(checkout)
}
fn deadline() -> Cutoff {
    Cutoff::after(Driver::Tokio.try_clock().unwrap(), Duration::from_secs(1))
}

mod eviction;
mod paths;
mod runtime;
mod scheduling;
mod teardown;

/// A connector's error can hold anything, also something that sends a
/// request to the same origin when it is dropped.
#[tokio::test]
async fn a_dial_error_drops_with_the_gate_open_as_soon_as_nobody_waits() {
    struct Late {
        pool: Arc<Pool>,
        key: Arc<url::Origin>,
        open: Arc<std::sync::OnceLock<bool>>,
    }
    impl std::fmt::Debug for Late {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("Late")
        }
    }
    impl std::fmt::Display for Late {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("late")
        }
    }
    impl std::error::Error for Late {}
    impl Drop for Late {
        fn drop(&mut self) {
            // The topology lock, the gate and the only slot must
            // all be free before the connector's error is dropped.
            self.open.get_or_init(|| {
                if self.pool.origins.try_lock().is_none() {
                    return false;
                }
                let home = home();
                let route = Wanted {
                    key: RouteKey(Shared, home.id()),
                    preferred: HttpProtocol::Http2,
                    after: None,
                };
                let entered = self.pool.enter(
                    &self.key,
                    route,
                    (Network::default(), None),
                    &home,
                    straumr_base::time::TimeBase::System.reading(Instant::now()),
                    &mut None,
                );
                matches!(entered, Ok(Entered::Ahead(Checkout::Dial(ticket))) if ticket.lease.slot.granted())
            });
        }
    }
    for replaced in [true, false] {
        let mut cfg = Config::default();
        cfg.limits.origins = crate::OriginCount::new(1).unwrap();
        cfg.limits.connections = crate::ConnectionCount::new(1).unwrap();
        let pool = Pool::new(&cfg, ClientPurpose::Application);
        let late = |key, open| Late {
            pool: Arc::clone(&pool),
            key,
            open,
        };
        let (a, b) = (key("a.test"), key("b.test"));
        let home = home();
        let end = deadline();
        let open = Arc::default();
        let next = if replaced { &a } else { &b };
        let Checkout::Dial(ticket) = pool
            .test_checkout(&a, HttpProtocol::Http2, Shared, &home, None, &end)
            .await
            .unwrap()
        else {
            panic!()
        };
        let error = Error::from(
            ConnectError::new(ConnectReason::Other)
                .with_source(late(Arc::clone(&a), Arc::clone(&open))),
        );
        let mut waiter =
            Box::pin(pool.test_checkout(&a, HttpProtocol::Http2, Shared, &home, None, &end));
        assert!(poll_once(&mut waiter).await.is_none());
        ticket.failed(error);
        assert!(open.get().is_none(), "the waiter still needs the error");
        let shared = waiter.await.err().unwrap();
        assert_eq!(shared.kind(), ErrorKind::Connect);
        drop(shared);
        // No subsequent failure or eviction should be needed to free it.
        assert_eq!(open.get(), Some(&true));
        let Checkout::Dial(ticket) = pool
            .test_checkout(next, HttpProtocol::Http2, Shared, &home, None, &end)
            .await
            .unwrap()
        else {
            panic!()
        };
        // Without a waiter the error must also outlive the gate.
        let open = Arc::default();
        let late = late(Arc::clone(next), Arc::clone(&open));
        ticket.failed(Error::from(
            ConnectError::new(ConnectReason::Other).with_source(late),
        ));
        assert_eq!(open.get(), Some(&true));
    }
}

impl Pool {
    /// Nobody waits, dials or has a place any more, and all that was counted for them is back.
    pub(in crate::client) fn assert_quiet(&self) {
        let all = crate::ClientLimits::default().pending_dials.0;
        assert_eq!(self.pending.available(), all, "permits to wait for a dial");
        for (key, origin) in self.lock().iter() {
            assert!(origin.evictable(), "{key:?} is still in use");
        }
    }
    fn test_checkout<'a>(
        self: &'a Arc<Self>,
        key: &'a Arc<url::Origin>,
        preferred: HttpProtocol,
        way: RoutePartition,
        home: &'a Home,
        after: Option<Stamp>,
        deadline: &'a Cutoff,
    ) -> impl Future<Output = Result<Checkout>> + 'a {
        self.checkout(
            preferred,
            Way::Recorded(Arc::clone(key), home.clone(), way),
            Network::default(),
            after,
            deadline,
        )
    }
}
#[test]
fn observing_the_pending_count_does_not_occupy_a_dial() {
    let mut origin = Origin::new(
        scheduler::Sequence::default().issue(),
        Some(NonZeroUsize::MIN),
    );
    let observer = Arc::clone(&origin.pending.0);
    let dial = origin.begin_dial();
    assert_eq!(origin.dialing(), 1);
    drop(dial);
    assert_eq!(origin.dialing(), 0);
    assert_eq!(observer.load(SeqCst), 0);
}
