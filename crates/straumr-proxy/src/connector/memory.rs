//! What a connector and its clones remember of logins and of proxies.
use crate::down::DownList;
use crate::logins::Logins;
use crate::network_change::{NetworkChanges, PerNetwork};
use std::sync::Arc;
use straumr_base::time::Clock;

/// Both lists keep the one clock they were made with. An attempt can be on
/// any other, which nobody else could compare with.
pub(super) struct ConnectorMemory {
    pub clock: straumr_base::Shared<dyn Clock>,
    pub logins: Logins,
    down: PerNetwork<DownList>,
}
impl ConnectorMemory {
    pub fn new(clock: straumr_base::Shared<dyn Clock>, network: NetworkChanges) -> Arc<Self> {
        Arc::new(Self {
            logins: Logins::new(clock.clone()),
            down: PerNetwork::new(network),
            clock,
        })
    }
    /// What is known of proxies on this network. Whoever tries some has the same list from
    /// before the first until the last is over, so nothing that was seen on one network is
    /// held against a proxy, or forgiven it, on the next.
    pub fn down(&self) -> DownList {
        self.down.get(|| DownList::new(self.clock.clone()))
    }
}
