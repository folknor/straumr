#[cfg(test)]
#[cfg(feature = "h2")]
mod defaults_tests;
pub(crate) mod dial;
mod policy;
mod repeat;
#[cfg(test)]
#[cfg(feature = "h2")]
use straumr_http_core::h2;
pub(crate) mod pool;

use super::*;
use crate::body::budget::{BodyBudget, BodyFailure};
use crate::limits::DEFAULT_REPRESENTATION_LIMIT;
use crate::tuning::body::CHUNK;
use crate::{
    body::Reader,
    held_to,
    scheduler::{
        Claim, Network, Stamp, Waiter, Waiting,
        slots::{Slot, Slots},
    },
    session::{self, Entry, Home, Reservation},
};
use dial::{Dialed, Dialing};
use futures_lite::AsyncRead;
#[cfg(feature = "blocking")]
use futures_lite::future::block_on;
pub use policy::{AdmissionFailure, ReservedHeader};
use policy::{RedirectPolicy, RedirectStep, RequestPolicy, Route};
use pool::{Checkout, Pool, Question, Recalled, RoutePartition, Way};
use repeat::repeats;
use std::{
    collections::HashMap,
    net::SocketAddr,
    num::NonZeroUsize,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering::SeqCst},
    },
    task::{Context, Poll},
};
use straumr_base::time::Alarm;

mod call;
mod config;
mod response;
mod timing;
#[cfg(all(test, feature = "tokio"))]
#[cfg(feature = "h2")]
use call::Connecting;
pub(crate) use config::Settings;
pub use config::{
    AddressPins, Config, IdlePool, ProtocolPolicy, Redirect, RedirectRefusal, Replay, SchemePolicy,
};
#[cfg(feature = "blocking")]
pub use response::BlockingResponse;
pub use response::Response;
use response::{Reading, ResponseBody};
use timing::{in_time, within_total};
mod history;
pub(crate) use history::History;

/// Pools its connections. One is used again only from the Tokio runtime it was
/// opened in, since that has to run for the connection to go on. A runtime
/// that is neither run nor shut down also keeps the places its connections
/// have in [`Config::limits`].
#[derive(Clone)]
pub struct Client {
    cfg: Arc<Settings>,
    pool: Arc<Pool>,
    driver: Driver,
}
#[cfg(feature = "blocking")]
/// Each connection runs on its own system thread with the default stack,
/// including while idle. Disabling reuse starts a thread per new connection.
#[derive(Clone)]
pub struct BlockingClient(Client);

impl Client {
    /// Construct a Tokio client after validating the configuration.
    #[cfg(feature = "tokio")]
    pub fn try_tokio(cfg: Config) -> Result<Self> {
        Self::new(cfg, Driver::Tokio)
    }
    fn new(cfg: Config, driver: Driver) -> Result<Self> {
        Self::for_purpose(cfg, driver, ClientPurpose::Application)
    }
    fn for_purpose(cfg: Config, driver: Driver, purpose: ClientPurpose) -> Result<Self> {
        #[cfg(feature = "blocking")]
        if matches!(driver, Driver::Blocking)
            && cfg
                .clock
                .as_deref()
                .is_some_and(|clock| !straumr_host::BlockingClock::supports(clock))
        {
            return Err(Error::context(ContextError::BlockingClock));
        }
        let cfg = Settings::new(cfg)?;
        Ok(Self {
            pool: Pool::new(&cfg, purpose),
            cfg: Arc::new(cfg),
            driver,
        })
    }

    /// Send a request and wait for the head of its response.
    ///
    /// Outside a Tokio runtime a client for Tokio returns
    /// [`ContextError::Runtime`].
    ///
    /// Enable time and I/O on the runtime and keep it running until the request ends.
    pub async fn send(&self, req: impl Into<resume::Outgoing>) -> Result<Response> {
        self.send_until(req.into(), None).await
    }

    /// Like [`Self::send`], with an outer deadline through the last body read.
    /// A timeout preserves the request's dispatch and processing evidence.
    /// Use [`Driver::try_clock`] in the same runtime, or clone the configured
    /// clock. Independent pausable clocks give [`ContextError::Clock`].
    ///
    /// Enable time and I/O on the runtime and keep it running until the request ends.
    pub async fn send_within(
        &self,
        req: impl Into<resume::Outgoing>,
        cutoff: &Cutoff,
    ) -> Result<Response> {
        self.send_until(req.into(), Some(cutoff)).await
    }
}

#[cfg(feature = "blocking")]
impl BlockingClient {
    /// Construct a blocking client after validating the configuration.
    pub fn try_new(config: Config) -> Result<Self> {
        Client::new(config, Driver::Blocking).map(Self)
    }
    /// As [`Self::try_new`], attributing connections to this purpose in diagnostics.
    #[doc(hidden)]
    pub fn for_purpose(config: Config, purpose: ClientPurpose) -> Result<Self> {
        Client::for_purpose(config, Driver::Blocking, purpose).map(Self)
    }
    pub fn send(&self, r: impl Into<resume::Outgoing>) -> Result<BlockingResponse> {
        block_on(self.0.send(r)).map(BlockingResponse)
    }

    /// The same as part of something that ends at `cutoff`, for a caller that
    /// cannot drop the request while it waits for it. The request ends there
    /// too, the last read of the body included, if its own timeout is not
    /// first. A timeout worked out from the time left would count again what
    /// passes until the request begins.
    ///
    /// The clocks must share a time base according to [`straumr_base::time::same_time`].
    /// Timers always run on the client's clock.
    pub fn send_within(
        &self,
        r: impl Into<resume::Outgoing>,
        cutoff: &Cutoff,
    ) -> Result<BlockingResponse> {
        block_on(self.0.send_within(r, cutoff)).map(BlockingResponse)
    }
}
#[cfg(feature = "blocking")]
impl Default for BlockingClient {
    fn default() -> Self {
        Self::try_new(Config::default()).expect("built-in HTTP defaults are valid")
    }
}
#[cfg(all(test, feature = "blocking"))]
mod body_tests;

#[cfg(all(test, feature = "blocking"))]
mod clock_tests;

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(all(test, feature = "blocking"))]
    #[test]
    fn every_client_purpose_checks_the_connector() {
        struct Rejected;
        impl Connector for Rejected {
            fn check(&self) -> ConnectResult<()> {
                Err(ConnectError::new(ConnectReason::InvalidSettings))
            }
            fn connect(&self, _: Target) -> Connect<'_> {
                panic!("invalid connector was dialed")
            }
        }
        let cfg = || Config {
            connector: straumr_base::Shared::new(Arc::new(Rejected)),
            ..Config::default()
        };
        assert_eq!(
            BlockingClient::for_purpose(cfg(), ClientPurpose::PacScript)
                .err()
                .unwrap()
                .kind(),
            ErrorKind::Invalid
        );
        assert_eq!(
            BlockingClient::try_new(cfg()).err().unwrap().kind(),
            ErrorKind::Invalid
        );
        #[cfg(feature = "tokio")]
        assert_eq!(
            Client::try_tokio(cfg()).err().unwrap().kind(),
            ErrorKind::Invalid
        );
    }
    #[cfg(all(test, feature = "tokio"))]
    #[tokio::test]
    async fn spent_outer_cutoff_preserves_dispatch() {
        let clock = Driver::Tokio.try_clock().unwrap();
        let spent = Cutoff::after(clock.clone(), Duration::ZERO);
        let client = Client::try_tokio(Config::default()).unwrap();
        let request = Request::get("http://127.0.0.1/").build().unwrap();
        let error = client.send_within(request, &spent).await.err().unwrap();
        assert_eq!(error.kind(), ErrorKind::TotalTimeout);
        assert_eq!(error.dispatch(), Some(crate::Dispatch::NotSent));
    }
    #[cfg(all(test, feature = "tokio"))]
    #[test]
    fn send_outside_tokio() {
        let client = Client::try_tokio(Config::default()).unwrap();
        let request = Request::get("http://example.org/").build().unwrap();
        let origin = request.url.origin();
        let result = futures_lite::future::block_on(client.send(request));
        let Err(error) = result else {
            panic!("request succeeded outside Tokio");
        };
        assert_eq!(error.kind(), ErrorKind::Invalid);
        assert_eq!(error.origin(), Some(&origin));
        assert_eq!(error.dispatch(), Some(crate::Dispatch::NotSent));
        assert!(error.unprocessed());
        let source = std::error::Error::source(&error).unwrap();
        assert_eq!(
            source.downcast_ref::<ContextError>(),
            Some(&ContextError::Runtime)
        );
    }
}
