//! The JavaScript functions provided to PAC scripts.
use super::{RUNTIME, fell_short, names::resolve, spend};
use crate::matching::{Prefix, glob_within};
use crate::model::ProxyPacShortage as Shortage;
use crate::tuning::pac as limits;
use boa_engine::{Context, JsArgs, JsResult, JsString, JsValue};
use std::net::{IpAddr, Ipv4Addr, UdpSocket};
pub(super) type Function = fn(&JsValue, &[JsValue], &mut Context) -> JsResult<JsValue>;
fn arg(args: &[JsValue], i: usize, context: &mut Context) -> JsResult<String> {
    Ok(args
        .get_or_undefined(i)
        .to_string(context)?
        .to_std_string_lossy())
}
fn string(text: &str) -> JsResult<JsValue> {
    Ok(JsString::from(text).into())
}
fn joined(list: &[IpAddr]) -> JsResult<JsValue> {
    let list: Vec<_> = list.iter().map(ToString::to_string).collect();
    string(&list.join(";"))
}
/// [`resolve`] for a host function.
fn addresses(host: &str, context: &Context) -> JsResult<Vec<IpAddr>> {
    resolve(host).map_err(|refused| refused.thrown(context))
}
pub(super) const FUNCTIONS: &[(&str, usize, Function)] = &[
    ("dnsResolve", 1, |_, a, c| {
        match addresses(&arg(a, 0, c)?, c)?.iter().find(|a| a.is_ipv4()) {
            Some(ip) => string(&ip.to_string()),
            None => Ok(JsValue::null()),
        }
    }),
    ("dnsResolveEx", 1, |_, a, c| {
        joined(&addresses(&arg(a, 0, c)?, c)?)
    }),
    ("isResolvable", 1, |_, a, c| {
        Ok(addresses(&arg(a, 0, c)?, c)?
            .iter()
            .any(IpAddr::is_ipv4)
            .into())
    }),
    ("isResolvableEx", 1, |_, a, c| {
        Ok((!addresses(&arg(a, 0, c)?, c)?.is_empty()).into())
    }),
    ("myIpAddress", 0, |_, _, _| {
        string(
            &own_address(false)
                .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST))
                .to_string(),
        )
    }),
    ("myIpAddressEx", 0, |_, _, _| {
        let own: Vec<_> = [true, false].into_iter().filter_map(own_address).collect();
        joined(&own)
    }),
    ("isInNet", 3, |_, a, c| {
        let (host, net, mask) = (arg(a, 0, c)?, arg(a, 1, c)?, arg(a, 2, c)?);
        let (Some(net), Some(mask)) = (reference_ipv4(&net), reference_ipv4(&mask)) else {
            return Ok(false.into());
        };
        let within = |ip: &IpAddr| match ip {
            IpAddr::V4(ip) => (ip.to_bits() ^ net.to_bits()) & mask.to_bits() == 0,
            IpAddr::V6(_) => false,
        };
        let host = match reference_ipv4(&host) {
            Some(ip) => vec![IpAddr::V4(ip)],
            None => addresses(&host, c)?,
        };
        Ok(host.iter().find(|a| a.is_ipv4()).is_some_and(within).into())
    }),
    ("isInNetEx", 2, |_, a, c| {
        let (ip, prefix) = (arg(a, 0, c)?, arg(a, 1, c)?);
        let parsed = prefix
            .split_once('/')
            .and_then(|(net, bits)| Prefix::parse(net.parse().ok()?, bits));
        Ok(parsed
            .zip(ip.parse().ok())
            .is_some_and(|(prefix, ip)| prefix.contains_mapped(ip))
            .into())
    }),
    ("sortIpAddressList", 1, |_, a, c| {
        let list = arg(a, 0, c)?;
        let parsed: Option<Vec<IpAddr>> = list
            .split(';')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.parse().ok())
            .collect();
        let Some(mut list) = parsed else {
            return Ok(false.into());
        };
        // Version 6 first, as the extension that defines this asks for.
        list.sort_by_key(|ip| (ip.is_ipv4(), *ip));
        joined(&list)
    }),
    ("getClientVersion", 0, |_, _, _| string("1.0")),
    // Every character but `*` and `?` is literal, where browsers turn the
    // pattern into a regex and leave the other metacharacters live. That is
    // on purpose: an unparenthesised `|` there anchors only one branch, so a
    // client can pick its own URL into a rule.
    ("shExpMatch", 2, |_, a, c| {
        let (text, pattern) = (arg(a, 0, c)?, arg(a, 1, c)?);
        let matches = spend(|b| glob_within(&pattern, &text, &mut b.meter()));
        Ok(matches.map_err(|refused| refused.thrown(c))?.into())
    }),
    ("isPlainHostName", 1, |_, a, c| {
        // As Chromium: an address literal is not plain, but `[::1]` is.
        let host = arg(a, 0, c)?;
        Ok((!host.contains('.') && host.parse::<IpAddr>().is_err()).into())
    }),
    // The argument is a literal suffix, including any dot supplied by the script.
    ("dnsDomainIs", 2, |_, a, c| {
        let (host, domain) = (arg(a, 0, c)?, arg(a, 1, c)?);
        Ok(host
            .to_ascii_lowercase()
            .ends_with(&domain.to_ascii_lowercase())
            .into())
    }),
    // The reference is `host == hostdom || hostdom.startsWith(host + ".")`, so
    // a partly qualified host matches too.
    ("localHostOrDomainIs", 2, |_, a, c| {
        let (host, full) = (arg(a, 0, c)?, arg(a, 1, c)?);
        let (h, f) = (host.as_bytes(), full.as_bytes());
        Ok((h.eq_ignore_ascii_case(f)
            || f.len() > h.len() && f[h.len()] == b'.' && f[..h.len()].eq_ignore_ascii_case(h))
        .into())
    }),
    ("isValidIpAddress", 1, |_, a, c| {
        Ok(reference_ipv4(&arg(a, 0, c)?).is_some().into())
    }),
    ("dnsDomainLevels", 1, |_, a, c| {
        Ok((arg(a, 0, c)?.matches('.').count() as f64).into())
    }),
    ("convert_addr", 1, |_, a, c| {
        Ok(convert_addr(&arg(a, 0, c)?).into())
    }),
    // The text is the script's and can hold the URL, which neither an error nor an
    // event may, so it goes nowhere.
    ("alert", 1, |_, _, _| Ok(JsValue::undefined())),
];

/// The PAC reference's dotted quad: four groups of one to three digits, each
/// at most 255. Leading zeros are decimal, which `Ipv4Addr` refuses.
fn reference_ipv4(text: &str) -> Option<Ipv4Addr> {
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
fn convert_addr(text: &str) -> f64 {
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
fn js_number(group: &str) -> Option<f64> {
    let group = group.trim_matches(|c: char| c.is_whitespace() || c == '\u{feff}');
    if group.is_empty() {
        return Some(0.0);
    }
    let radix = |prefix: &str, radix: u32| {
        group
            .strip_prefix(prefix)
            .or_else(|| group.strip_prefix(&prefix.to_ascii_uppercase()))
            .map(|digits| u64::from_str_radix(digits, radix).ok().map(|v| v as f64))
    };
    if let Some(n) = radix("0x", 16)
        .or_else(|| radix("0o", 8))
        .or_else(|| radix("0b", 2))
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
fn own_address(v6: bool) -> Option<IpAddr> {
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
