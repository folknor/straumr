use ureq::unversioned::{
    resolver::{ResolvedSocketAddrs, Resolver},
    transport::NextTimeout,
};

/// Keep the requested TLS identity while dialing the IPv4 listener directly.
#[derive(Debug)]
pub(super) struct Loopback;

impl Resolver for Loopback {
    fn resolve(
        &self,
        uri: &ureq::http::Uri,
        _: &ureq::config::Config,
        _: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        let ip = match uri.host() {
            Some("localhost" | "127.0.0.1") => [127, 0, 0, 1],
            Some("127.0.0.2") => [127, 0, 0, 2],
            _ => panic!("unexpected test host in {uri}"),
        };
        let mut addresses = self.empty();
        addresses.push((ip, uri.port_u16().expect("listener port")).into());
        Ok(addresses)
    }
}
