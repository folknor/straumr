//! Local SOCKS resolution and address refusal policy.
use super::*;
use crate::host::Family;

pub(super) struct Destinations {
    pub current: Target,
    addresses: std::vec::IntoIter<SocketAddr>,
    rejected_family: Option<Family>,
    tried: usize,
    limit: usize,
}
impl Destinations {
    pub async fn prepare(
        connector: &ProxyConnector,
        means: &Means,
        seen: &AttemptProgress,
    ) -> Result<Self> {
        let (attempt, proxy, target) = (&seen.attempt, &seen.proxy, &seen.target);
        let mut addresses = Vec::new().into_iter();
        let current = if proxy.scheme().resolves_locally() && target.ip().is_none() {
            let peer = (&*target.host(), target.port());
            let (first, rest) = attempt
                .socks_destination(connector.network.as_ref(), peer, means)
                .await?
                .split();
            addresses = rest;
            attempt.start(ConnectStep::Login)?;
            let address = if matches!(proxy.scheme().protocol(), crate::proxy::Protocol::Socks4(_))
                && Family::of(first.ip()) != Family::V4
            {
                addresses
                    .find(|address| Family::of(address.ip()) == Family::V4)
                    .ok_or(Error::Unsupported(
                        crate::UnsupportedFeature::Ipv6ThroughSocks4,
                    ))?
            } else {
                first
            };
            target.at_address(address)?
        } else {
            target.clone()
        };

        Ok(Self {
            current,
            addresses,
            rejected_family: None,
            tried: 1,
            limit: connector.socks_addresses.get(),
        })
    }
    pub fn renew(&self, permit: Option<&Permit>) -> bool {
        self.tried > 1 && permit.is_some_and(|p| !p.has_turn())
    }
    pub fn retry(&mut self, reply: SocksReply, seen: &AttemptProgress) -> Result<()> {
        // SOCKS 4 has one refusal for everything.
        let SocksReply::V5(code) = reply else {
            return Err(Error::Socks(reply));
        };
        match code {
            Socks5Reply::NETWORK_UNREACHABLE
            | Socks5Reply::HOST_UNREACHABLE
            | Socks5Reply::CONNECTION_REFUSED
            | Socks5Reply::TTL_EXPIRED => {}
            // Only two families. A second such refusal rules out both.
            Socks5Reply::ADDRESS_TYPE_UNSUPPORTED if self.rejected_family.is_none() => {
                self.rejected_family = self.current.ip().map(Family::of);
            }
            _ => return Err(Error::Socks(reply)),
        }
        *seen.refusal.lock() = Some(reply);
        if self.tried == self.limit {
            return Err(Error::Socks(reply));
        }
        let Some(next) = self
            .addresses
            .find(|a| Some(Family::of(a.ip())) != self.rejected_family)
        else {
            return Err(Error::Socks(reply));
        };
        self.tried += 1;
        self.current = seen.target.at_address(next)?;

        Ok(())
    }
}
