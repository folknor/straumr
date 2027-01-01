//! Networks by their address and the length of their prefix.
use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Prefix {
    network: IpAddr,
    bits: u8,
}
impl Prefix {
    pub(crate) fn parse(network: IpAddr, length: &str) -> Option<Self> {
        if !length.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        Self::new(network, length.parse().ok()?)
    }
    pub(crate) fn new(network: IpAddr, bits: u8) -> Option<Self> {
        let width = if network.is_ipv4() { 32 } else { 128 };
        (bits <= width).then_some(Self { network, bits })
    }
    /// The network of one address.
    pub(crate) fn only(address: IpAddr) -> Self {
        let network = address.to_canonical();
        let bits = if network.is_ipv4() { 32 } else { 128 };
        Self { network, bits }
    }
    /// Bypass compares the canonical peer. Only a prefix confined to
    /// the mapped range can be converted to an IPv4 network.
    pub(crate) fn canonical(self) -> Self {
        let network = self.network.to_canonical();
        if self.network.is_ipv6() && network.is_ipv4() && self.bits >= 96 {
            let bits = self.bits - 96;
            return Self { network, bits };
        }
        self
    }
    /// Whether the address has no bits set beyond the prefix.
    pub(crate) fn is_base(self) -> bool {
        let bits = u32::from(self.bits);
        match self.network {
            IpAddr::V4(n) => n.to_bits().checked_shl(bits).unwrap_or(0) == 0,
            IpAddr::V6(n) => n.to_bits().checked_shl(bits).unwrap_or(0) == 0,
        }
    }
    /// PAC compares across families using the mapped representation,
    /// including IPv6 networks broader than the mapped range.
    #[cfg(any(feature = "pac", test))]
    pub(crate) fn contains_mapped(self, ip: IpAddr) -> bool {
        self.contains(match (ip, self.network) {
            (IpAddr::V4(v4), IpAddr::V6(_)) => v4.to_ipv6_mapped().into(),
            (_, IpAddr::V4(_)) => ip.to_canonical(),
            _ => ip,
        })
    }
    pub(crate) fn contains(self, address: IpAddr) -> bool {
        let Self { network, bits } = self;
        match (network, address) {
            (IpAddr::V4(n), IpAddr::V4(a)) => {
                let mask = u32::MAX.checked_shl(32 - u32::from(bits)).unwrap_or(0);
                (n.to_bits() ^ a.to_bits()) & mask == 0
            }
            (IpAddr::V6(n), IpAddr::V6(a)) => {
                let mask = u128::MAX.checked_shl(128 - u32::from(bits)).unwrap_or(0);
                (n.to_bits() ^ a.to_bits()) & mask == 0
            }
            _ => false,
        }
    }
}
