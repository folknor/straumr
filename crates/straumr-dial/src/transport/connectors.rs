//! Built-in connectors.
use super::*;
/// Plain TCP only.
pub struct Tcp;
impl Connector for Tcp {
    fn connect(&self, target: Target) -> Connect<'_> {
        Box::pin(async move {
            let OriginPlan::Plain(protocol) = target.plan() else {
                return Err(ConnectError::new(ConnectReason::UnsupportedScheme));
            };
            let io = target.dial().await?;
            Ok(Transport::origin(io, protocol))
        })
    }
}

/// Direct HTTP and authenticated HTTPS, without proxy discovery.
#[derive(Default, Clone)]
pub struct Direct(pub TlsPolicy);
impl Connector for Direct {
    fn check(&self) -> ConnectResult<()> {
        check_policy(&self.0)
    }

    fn connect(&self, target: Target) -> Connect<'_> {
        Box::pin(async move {
            // First, so that a policy that cannot be used reaches nobody.
            let session = target.session(&self.0).await?;
            let io = target.dial().await?;
            target.start(session, io).await
        })
    }
}
/// Every connection goes to one Unix socket, such as a local daemon's API.
/// The URL still names the host, which the request carries in `Host`, and an
/// `https` URL still authenticates that host with the TLS policy. Timeouts
/// apply as over TCP. On Linux, output that waits for a server that has shut down
/// reading fails without one too. The socket path replaces the TCP address, and the
/// [options](DialContext::options) for lookups and TCP have no effect.
#[cfg(unix)]
#[derive(Clone)]
pub struct Unix {
    address: socket2::SockAddr,
    tls: TlsPolicy,
}
/// Without the path.
#[cfg(unix)]
impl std::fmt::Debug for Unix {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Unix(..)")
    }
}
#[cfg(unix)]
impl Unix {
    /// Prepare an absolute filesystem path or a Linux/Android abstract
    /// address starting with a zero byte. The listener need not exist yet.
    pub fn new(
        path: impl AsRef<std::path::Path>,
    ) -> std::result::Result<Self, crate::UnixPathError> {
        Ok(Self {
            address: socket::unix_address(path.as_ref())?,
            tls: TlsPolicy::default(),
        })
    }
    /// The policy for `https` URLs over the socket.
    pub fn with_tls(self, tls: TlsPolicy) -> Self {
        Self { tls, ..self }
    }
}
#[cfg(unix)]
impl Connector for Unix {
    fn allows_loopback_bypass(&self) -> bool {
        false
    }

    fn check(&self) -> ConnectResult<()> {
        check_policy(&self.tls)
    }

    fn connect(&self, target: Target) -> Connect<'_> {
        Box::pin(async move {
            let session = target.session(&self.tls).await?;
            let dial = async {
                socket::connect_unix(&self.address, target.driver)
                    .await
                    .map_err(|e| {
                        ConnectError::from_dial(ConnectorStage::Dial, e, target.deadline.end())
                    })
            };
            let io = target.phase(ConnectorStage::Dial, dial).await?;
            target.start(session, io).await
        })
    }
}
fn check_policy(policy: &TlsPolicy) -> ConnectResult<()> {
    policy.check().map_err(ConnectError::setup)
}
