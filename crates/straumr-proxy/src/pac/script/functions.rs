//! The JavaScript functions provided to PAC scripts.
use super::{RUNTIME, fell_short};
use crate::model::ProxyPacShortage as Shortage;
use crate::tuning::pac as limits;
use std::net::{IpAddr, Ipv4Addr, UdpSocket};
/// The PAC reference's dotted quad: four groups of one to three digits, each
/// at most 255. Leading zeros are decimal, which `Ipv4Addr` refuses.
pub(super) fn reference_ipv4(text: &str) -> Option<Ipv4Addr> {
    let mut octets = [0u8; 4];
    let mut groups = text.split('.');
    for octet in &mut octets {
        let group = groups.next()?;
        if group.is_empty() || group.len() > 3 || !group.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        *octet = group.parse().ok()?;
    }
    groups.next().is_none().then_some(Ipv4Addr::from(octets))
}
/// The reference computes this with JS bitwise operators: each group is
/// coerced to a number (one that is not contributes 0) and the result is a
/// signed int32, so `255.255.255.255` is -1. Adapted from rama-pac under MIT.
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "the operand is finite and reduced to 0..2^32 first, as JS ToUint32 does"
)]
pub(super) fn convert_addr(text: &str) -> f64 {
    let mut groups = text.split('.');
    let mut bits = 0u32;
    for shift in [24u32, 16, 8, 0] {
        let octet = groups
            .next()
            .and_then(js_number)
            .filter(|n| n.is_finite())
            .map_or(0, |n| (n.trunc().rem_euclid(4_294_967_296.0) as u32) & 0xff);
        bits |= octet << shift;
    }
    f64::from(bits.cast_signed())
}
/// A group as JS `Number()` reads it, or None for NaN.
pub(super) fn js_number(group: &str) -> Option<f64> {
    let group = group.trim_matches(|c: char| c.is_whitespace() || c == '\u{feff}');
    if group.is_empty() {
        return Some(0.0);
    }
    let radix = |prefix: &str, upper: &str, radix: u32| {
        group
            .strip_prefix(prefix)
            .or_else(|| group.strip_prefix(upper))
            .map(|digits| u64::from_str_radix(digits, radix).ok().map(|v| v as f64))
    };
    if let Some(n) = radix("0x", "0X", 16)
        .or_else(|| radix("0o", "0O", 8))
        .or_else(|| radix("0b", "0B", 2))
    {
        return n;
    }
    // Rust accepts spellings JS does not, such as "inf" and "nan".
    if group
        .bytes()
        .any(|b| b.is_ascii_alphabetic() && !matches!(b, b'e' | b'E'))
        && !group.trim_start_matches(['+', '-']).starts_with("Infinity")
    {
        return None;
    }
    group.parse().ok()
}
/// Ask which source address the system would use for a documentation
/// address. A specific route can override the default. No packet is sent.
/// Only myIpAddress substitutes loopback when no address is available.
pub(super) fn own_address(v6: bool) -> Option<IpAddr> {
    let (bind, peer) = if v6 {
        limits::PROBE_V6
    } else {
        limits::PROBE_V4
    };
    let probe = RUNTIME.with_borrow(|r| r.tuning.inputs.probe.clone());
    if let Some(probe) = probe {
        return match probe(peer.parse().expect("fixed probe destination")) {
            Ok(Some(ip)) if ip.is_ipv6() == v6 => Some(ip),
            Ok(None) => None,
            _ => {
                fell_short(Shortage::OwnAddress);
                None
            }
        };
    }
    let ask = || {
        let socket = UdpSocket::bind(bind)?;
        socket.connect(peer)?;
        socket.local_addr()
    };
    use std::io::ErrorKind::{AddrNotAvailable, HostUnreachable, NetworkDown, NetworkUnreachable};
    match ask() {
        Ok(address) => Some(address.ip()),
        // There is no route, and so no address.
        Err(e)
            if matches!(
                e.kind(),
                AddrNotAvailable | HostUnreachable | NetworkDown | NetworkUnreachable
            ) =>
        {
            None
        }
        Err(e) if straumr_host::failure::no_family(&e) => None,
        // It is not known. A script that was loaded with this is not loaded again: where
        // sockets are forbidden that would never end.
        Err(_) => {
            fell_short(Shortage::OwnAddress);
            None
        }
    }
}
