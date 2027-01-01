//! Native PAC predicates borrow charged strings. Address lists returned by
//! DNS have a separate fixed cap. Sorting script input uses charged storage.
use super::{List, Program, Run, Text, Value, dates, error, functions, limits};
use super::{resolve, spend};
use crate::error::ScriptPosition;
use crate::matching::{Prefix, glob_within};
use std::{
    fmt::Write,
    net::{IpAddr, Ipv4Addr},
};

pub(in crate::pac::script) const FUNCTIONS: &[(&str, usize)] = &[
    ("dnsResolve", 1),
    ("dnsResolveEx", 1),
    ("isResolvable", 1),
    ("isResolvableEx", 1),
    ("myIpAddress", 0),
    ("myIpAddressEx", 0),
    ("isInNet", 3),
    ("isInNetEx", 2),
    ("sortIpAddressList", 1),
    ("getClientVersion", 0),
    ("shExpMatch", 2),
    ("isPlainHostName", 1),
    ("dnsDomainIs", 2),
    ("localHostOrDomainIs", 2),
    ("isValidIpAddress", 1),
    ("dnsDomainLevels", 1),
    ("convert_addr", 1),
    ("alert", 0),
    ("dateRange", 7),
    ("timeRange", 7),
    ("weekdayRange", 3),
];
impl Program {
    fn joined(&self, list: &[IpAddr]) -> Run<Value> {
        Ok(Value::Str(self.heap.build(list.len() * 46, |s| {
            for (i, ip) in list.iter().enumerate() {
                if i > 0 {
                    s.push(';');
                }
                write!(s, "{ip}").expect("string");
            }
        })?))
    }
    pub(super) fn host(
        &mut self,
        name: &str,
        args: &[Value],
        count: usize,
        at: ScriptPosition,
    ) -> Run<Value> {
        use Value::{Bool, Num, Str};
        use functions::{own_address, reference_ipv4};
        spend(|_| Some(()))?;
        let mut texts = [const { Text::Static("undefined") }; 7];
        for (text, value) in texts.iter_mut().take(count).zip(args) {
            *text = self.string(value, at)?;
            if text.len() > limits::ARGUMENT_UNITS
                && text.encode_utf16().count() > limits::ARGUMENT_UNITS
            {
                return Err(error(at));
            }
        }
        let (a, b, c) = (&*texts[0], &*texts[1], &*texts[2]);
        Ok(match name {
            "dnsResolve" => {
                return match resolve(a)?.iter().find(|a| a.is_ipv4()) {
                    Some(ip) => self.joined(&[*ip]),
                    None => Ok(Value::Null),
                };
            }
            "dnsResolveEx" => return self.joined(&resolve(a)?),
            "isResolvable" => Bool(resolve(a)?.iter().any(IpAddr::is_ipv4)),
            "isResolvableEx" => Bool(!resolve(a)?.is_empty()),
            "myIpAddress" => {
                return self
                    .joined(&[own_address(false).unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST))]);
            }
            "myIpAddressEx" => {
                return match (own_address(true), own_address(false)) {
                    (Some(x), Some(y)) => self.joined(&[x, y]),
                    (Some(ip), None) | (None, Some(ip)) => self.joined(&[ip]),
                    _ => self.joined(&[]),
                };
            }
            "isInNet" => {
                let (Some(net), Some(mask)) = (reference_ipv4(b), reference_ipv4(c)) else {
                    return Ok(Bool(false));
                };
                let ip = if let Some(ip) = reference_ipv4(a) {
                    Some(ip)
                } else {
                    resolve(a)?.into_iter().find_map(|ip| match ip {
                        IpAddr::V4(v) => Some(v),
                        _ => None,
                    })
                };
                Bool(ip.is_some_and(|ip| (ip.to_bits() ^ net.to_bits()) & mask.to_bits() == 0))
            }
            "isInNetEx" => {
                let parsed = b
                    .split_once('/')
                    .and_then(|(net, bits)| Prefix::parse(net.parse().ok()?, bits));
                Bool(
                    parsed
                        .zip(a.parse().ok())
                        .is_some_and(|(prefix, ip)| prefix.contains_mapped(ip)),
                )
            }
            "sortIpAddressList" => {
                let mut list = List::<IpAddr>::default();
                for item in a.split(';').map(str::trim).filter(|s| !s.is_empty()) {
                    let Ok(ip) = item.parse() else {
                        return Ok(Bool(false));
                    };
                    list.push(&self.heap, ip)?;
                }
                list.sort_unstable_by_key(|ip| (ip.is_ipv4(), *ip));
                return self.joined(&list);
            }
            "getClientVersion" => Str(Text::Static("1.0")),
            // Only * and ? are special. An unparenthesised regex alternative
            // would let a client pick its own URL into a rule.
            "shExpMatch" => Bool(spend(|budget| glob_within(b, a, &mut budget.meter()))?),
            "isPlainHostName" => Bool(!a.contains('.') && a.parse::<IpAddr>().is_err()),
            "dnsDomainIs" => Bool(
                a.get(a.len().saturating_sub(b.len())..)
                    .is_some_and(|s| s.eq_ignore_ascii_case(b)),
            ),
            "localHostOrDomainIs" => Bool(
                a.eq_ignore_ascii_case(b)
                    || b.as_bytes().get(a.len()) == Some(&b'.')
                        && b.as_bytes()[..a.len()].eq_ignore_ascii_case(a.as_bytes()),
            ),
            "isValidIpAddress" => Bool(reference_ipv4(a).is_some()),
            "dnsDomainLevels" => Num(a.matches('.').count() as f64),
            "convert_addr" => Num(functions::convert_addr(a)),
            "alert" => Value::Undefined,
            _ => Bool(
                args.len() <= count && dates::range(name, &texts[..args.len()]).unwrap_or(false),
            ),
        })
    }
}
