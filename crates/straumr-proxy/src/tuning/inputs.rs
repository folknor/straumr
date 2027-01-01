//! What a script may be given in place of what this host says.
use std::{net::IpAddr, sync::Arc};
use straumr_base::time::Cutoff;
pub use straumr_host::dns::Unresolved as PacNameFailure;

/// The addresses of a name. None are there if it does not exist.
pub(crate) type Resolve = dyn Fn(&str) -> Result<Vec<IpAddr>, PacNameFailure> + Send + Sync;
type Probe = dyn Fn(std::net::SocketAddr) -> std::io::Result<Option<IpAddr>> + Send + Sync;
pub(crate) type HostName = dyn Fn(&Cutoff) -> std::io::Result<Option<String>> + Send + Sync;

/// External inputs of portable scripts. Defaults consult the host. Fetch
/// lookups are separate from the DNS answers visible to JavaScript.
#[derive(Clone, Default)]
pub struct PacInputs {
    pub(crate) dates: Option<Arc<DateSources>>,
    pub(crate) dns: Option<straumr_base::Shared<Resolve>>,
    pub(crate) probe: Option<straumr_base::Shared<Probe>>,
    pub(crate) host: Option<straumr_base::Shared<HostName>>,
    pub(crate) fetch: Option<straumr_base::Shared<dyn straumr_dial::Resolver>>,
}
impl std::fmt::Debug for PacInputs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PacInputs")
            .field("dates", &self.dates.is_some())
            .field("dns", &self.dns.is_some())
            .field("probe", &self.probe.is_some())
            .field("host", &self.host.is_some())
            .field("fetch", &self.fetch.is_some())
            .finish()
    }
}
impl PacInputs {
    /// JavaScript Date and the PAC date functions use these sources on load,
    /// on each call and on restart. They do not affect deadlines. By default
    /// Boa uses system time and zone, falling back to UTC for an unknown offset.
    /// Supply Unix milliseconds and offset east of UTC in seconds at Unix seconds.
    /// Boa also asks for offsets at local civil timestamps, so constructors and
    /// setters can disagree with getters at daylight saving transitions.
    pub fn dates(
        mut self,
        millis: impl Fn() -> i64 + Send + Sync + 'static,
        offset: impl Fn(i64) -> i32 + Send + Sync + 'static,
    ) -> Self {
        self.dates = Some(Arc::new(DateSources {
            millis: straumr_base::panics::Contained::new(Box::new(millis)),
            offset: straumr_base::panics::Contained::new(Box::new(offset)),
        }));
        self
    }
    pub fn dns(
        mut self,
        lookup: impl Fn(&str) -> Result<Vec<IpAddr>, PacNameFailure> + Send + Sync + 'static,
    ) -> Self {
        self.dns = Some(straumr_base::Shared::new(Arc::new(lookup)));
        self
    }
    /// Choose the source for the supplied probe destination, without sending traffic.
    pub fn probe(
        mut self,
        probe: impl Fn(std::net::SocketAddr) -> std::io::Result<Option<IpAddr>> + Send + Sync + 'static,
    ) -> Self {
        self.probe = Some(straumr_base::Shared::new(Arc::new(probe)));
        self
    }
    /// Qualified local name for domain discovery after the lease search.
    pub fn hostname(
        mut self,
        host: impl Fn(&Cutoff) -> std::io::Result<Option<String>> + Send + Sync + 'static,
    ) -> Self {
        self.host = Some(straumr_base::Shared::new(Arc::new(host)));
        self
    }
    // shared: Take the reference into Shared on entry.
    pub fn fetch_resolver(mut self, resolver: Arc<dyn straumr_dial::Resolver>) -> Self {
        self.fetch = Some(straumr_base::Shared::new(resolver));
        self
    }
}

pub(crate) struct DateSources {
    pub(crate) millis: straumr_base::panics::Contained<Box<dyn Fn() -> i64 + Send + Sync>>,
    pub(crate) offset: straumr_base::panics::Contained<Box<dyn Fn(i64) -> i32 + Send + Sync>>,
}
